"""Rate-limit-friendly, low-RAM vulnerability & exploitability enrichment.

Instead of parsing multi-megabyte JSON/CSV feeds into RAM in every scan worker,
bulk feeds are indexed once per 24 hours into a shared on-disk SQLite database
(`<cache_dir>/vuln_feeds.db`, WAL mode) and queried on-demand by exact CVE or
WordPress slug (~0 MB RAM per worker):

  1. CISA KEV (Known Exploited Vulnerabilities) — 1 bulk download / 24h.
  2. Exploit-DB (official GitLab files_exploits.csv) — 1 bulk download / 24h.
  3. Wordfence Intelligence (WordPress core/plugin/theme CVEs) — 1 bulk / 24h.
  4. FIRST.org EPSS — batched (<=100 CVEs/req), cached 7d in SQLite, <=2 req/s.
"""

import csv
import io
import json
import os
import re
import sqlite3
import time
import threading
import requests

from utils.fast_io import json_dumps, json_loads
from utils.fetcher import _request_verify, registry_session
from utils.net_guard import net_guard
from utils.logger import get_logger

log = get_logger()

_USER_AGENT = "ModuleFinder/2.5 (+https://github.com/module-finder)"
_FEED_TTL_SECONDS = 24 * 60 * 60
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EXPLOITDB_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
_WORDFENCE_FEED_URL = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/production"
_EPSS_API_URL = "https://api.first.org/data/v1/epss"

_db_lock = threading.Lock()
_feed_locks = {
    "kev": threading.Lock(),
    "exploitdb": threading.Lock(),
    "wordfence": threading.Lock(),
}


def _parse_version_tuple(ver: str) -> tuple[int, ...] | None:
    """Parse a dotted numeric version string into an integer tuple for comparisons."""
    if not ver or not isinstance(ver, str):
        return None
    cleaned = ver.strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def _version_in_range(version: str, from_ver: str, from_inc: bool, to_ver: str, to_inc: bool) -> bool:
    """Check whether *version* falls within a Wordfence affected_versions range."""
    vt = _parse_version_tuple(version)
    if vt is None:
        return False
    if from_ver and from_ver != "*":
        ft = _parse_version_tuple(from_ver)
        if ft is not None:
            if from_inc and vt < ft:
                return False
            if not from_inc and vt <= ft:
                return False
    if to_ver and to_ver != "*":
        tt = _parse_version_tuple(to_ver)
        if tt is not None:
            if to_inc and vt > tt:
                return False
            if not to_inc and vt >= tt:
                return False
    return True


def _fetch_text(url: str, timeout: int = 30) -> str | None:
    for attempt in range(2):
        try:
            net_guard.wait_for_connection()
            resp = registry_session().get(
                url,
                timeout=(10, timeout),
                verify=_request_verify(),
                headers={"User-Agent": _USER_AGENT},
            )
            if resp.status_code == 200:
                return resp.text
            log.debug(f"Feed {url} returned HTTP {resp.status_code}")
            if resp.status_code not in (429, 500, 502, 503, 504):
                return None
        except Exception as e:
            log.debug(f"Failed to fetch feed {url}: {e}")
        if attempt == 0:
            time.sleep(1.5)
    return None


class VulnEnricher:
    """Disk-indexed enricher for Wordfence WP CVEs, CISA KEV, Exploit-DB, and EPSS."""

    def __init__(self, cache_dir: str, registry_cache=None):
        self.cache_dir = cache_dir
        self.registry_cache = registry_cache
        self._db_path = os.path.join(cache_dir, "vuln_feeds.db")
        self._last_epss_call = 0.0
        self._conn = self._open_db()

    def _open_db(self) -> sqlite3.Connection:
        try:
            os.makedirs(self.cache_dir, exist_ok=True)
            conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except (OSError, sqlite3.Error):
            conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS feed_meta (
                name TEXT PRIMARY KEY,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kev (
                cve TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS exploitdb (
                cve TEXT NOT NULL,
                edb_id TEXT NOT NULL,
                PRIMARY KEY (cve, edb_id)
            );
            CREATE TABLE IF NOT EXISTS wordfence (
                sw_type TEXT NOT NULL,
                slug TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_wf_type_slug ON wordfence (sw_type, slug);
        """)
        conn.commit()
        return conn

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def _is_fresh(self, feed_name: str) -> bool:
        row = self._conn.execute("SELECT updated_at FROM feed_meta WHERE name = ?", (feed_name,)).fetchone()
        return row is not None and (time.time() - row[0]) < _FEED_TTL_SECONDS

    def _mark_fresh(self, feed_name: str) -> None:
        self._conn.execute(
            "INSERT INTO feed_meta (name, updated_at) VALUES (?, ?) "
            "ON CONFLICT(name) DO UPDATE SET updated_at = excluded.updated_at",
            (feed_name, int(time.time())),
        )

    # ── 1. CISA KEV (indexed on disk, 1 fetch / 24h) ──────────────────────

    def _ensure_kev(self) -> None:
        with _feed_locks["kev"]:
            with _db_lock:
                if self._is_fresh("kev"):
                    return
            raw = _fetch_text(_CISA_KEV_URL, timeout=25)
            if not raw:
                return
            try:
                data = json.loads(raw)
                rows = [
                    (str(item.get("cveID", "")).upper(),)
                    for item in (data.get("vulnerabilities") or [])
                    if item.get("cveID")
                ]
                with _db_lock:
                    with self._conn:
                        self._conn.execute("DELETE FROM kev")
                        self._conn.executemany("INSERT OR IGNORE INTO kev (cve) VALUES (?)", rows)
                        self._mark_fresh("kev")
            except Exception as e:
                log.debug(f"CISA KEV index error: {e}")

    # ── 2. Exploit-DB (streamed line-by-line into SQLite, 1 fetch / 24h) ──

    def _ensure_exploitdb(self) -> None:
        with _feed_locks["exploitdb"]:
            with _db_lock:
                if self._is_fresh("exploitdb"):
                    return
            resp = None
            try:
                net_guard.wait_for_connection()
                resp = registry_session().get(
                    _EXPLOITDB_CSV_URL,
                    timeout=(10, 45),
                    verify=_request_verify(),
                    headers={"User-Agent": _USER_AGENT},
                    stream=True,
                )
                if resp.status_code != 200:
                    log.debug(f"Exploit-DB CSV returned HTTP {resp.status_code}")
                    return
                deadline = time.monotonic() + 120.0

                def _bounded_lines():
                    for ln in resp.iter_lines(decode_unicode=True):
                        if time.monotonic() > deadline:
                            raise TimeoutError("Exploit-DB CSV stream exceeded 120s deadline")
                        if ln:
                            yield ln

                reader = csv.DictReader(_bounded_lines())
                rows = []
                for row in reader:
                    edb_id = (row.get("id") or "").strip()
                    codes = row.get("codes") or ""
                    if not edb_id or "CVE-" not in codes.upper():
                        continue
                    for cve in _CVE_RE.findall(codes):
                        rows.append((cve.upper(), edb_id))
                with _db_lock:
                    with self._conn:
                        self._conn.execute("DELETE FROM exploitdb")
                        for i in range(0, len(rows), 2000):
                            self._conn.executemany(
                                "INSERT OR IGNORE INTO exploitdb (cve, edb_id) VALUES (?, ?)",
                                rows[i:i + 2000],
                            )
                        self._mark_fresh("exploitdb")
            except Exception as e:
                log.debug(f"Exploit-DB index error: {e}")
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass

    # ── 3. Wordfence Intelligence (indexed on disk, 1 fetch / 24h) ────────

    def _ensure_wordfence(self) -> None:
        with _feed_locks["wordfence"]:
            with _db_lock:
                if self._is_fresh("wordfence"):
                    return
            raw = _fetch_text(_WORDFENCE_FEED_URL, timeout=60)
            if not raw:
                return
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    return
                rows = []
                for vid, vuln in data.items():
                    if not isinstance(vuln, dict):
                        continue
                    cve = (vuln.get("cve") or "").upper()
                    title = (vuln.get("title") or "")[:200]
                    cvss = vuln.get("cvss") or {}
                    rating = str(cvss.get("rating") or "").upper()
                    score = cvss.get("score")
                    sev = rating or (str(score) if score is not None else "UNKNOWN")
                    for sw in vuln.get("software") or []:
                        if not isinstance(sw, dict):
                            continue
                        sw_type = (sw.get("type") or "").lower()
                        slug = (sw.get("slug") or "").lower()
                        if not slug or sw_type not in ("plugin", "theme", "core"):
                            continue
                        ranges = []
                        for rng in (sw.get("affected_versions") or {}).values():
                            if isinstance(rng, dict):
                                ranges.append([
                                    str(rng.get("from_version") or "*"),
                                    bool(rng.get("from_inclusive", True)),
                                    str(rng.get("to_version") or "*"),
                                    bool(rng.get("to_inclusive", True)),
                                ])
                        payload = json.dumps({
                            "id": cve or f"WF-{vid}",
                            "aliases": [cve] if cve else [],
                            "summary": title,
                            "severity": sev,
                            "ranges": ranges,
                        })
                        rows.append((sw_type, slug, payload))
                with _db_lock:
                    with self._conn:
                        self._conn.execute("DELETE FROM wordfence")
                        self._conn.executemany(
                            "INSERT INTO wordfence (sw_type, slug, payload) VALUES (?, ?, ?)", rows
                        )
                        self._mark_fresh("wordfence")
            except Exception as e:
                log.debug(f"Wordfence index error: {e}")

    def lookup_wordpress(self, entry_type: str, slug: str, version: str) -> list[dict]:
        """Query the on-disk Wordfence index for one WordPress component + version."""
        type_map = {"wp_core": "core", "wp_plugin": "plugin", "wp_theme": "theme"}
        sw_type = type_map.get(entry_type)
        if not sw_type or not version:
            return []
        self._ensure_wordfence()
        target_slug = "wordpress" if sw_type == "core" else str(slug or "").lower()
        cur = self._conn.execute(
            "SELECT payload FROM wordfence WHERE sw_type = ? AND slug = ?",
            (sw_type, target_slug),
        )
        matches = []
        seen_ids = set()
        for (payload_json,) in cur:
            try:
                item = json.loads(payload_json)
            except ValueError:
                continue
            if any(_version_in_range(version, *rng) for rng in item.get("ranges", [])):
                vid = item["id"]
                if vid not in seen_ids:
                    seen_ids.add(vid)
                    matches.append({
                        "id": vid,
                        "summary": item["summary"],
                        "severity": item["severity"],
                        "aliases": list(item.get("aliases") or []),
                        "source": "wordfence",
                    })
        return matches

    def correlate_wordpress(self, entries: list[dict]) -> None:
        wp_entries = [
            e for e in entries
            if e.get("type") in ("wp_core", "wp_plugin", "wp_theme") and e.get("version")
        ]
        if not wp_entries:
            return
        for entry in wp_entries:
            hits = self.lookup_wordpress(entry["type"], entry.get("dependency", ""), str(entry.get("version") or "").strip())
            if not hits:
                continue
            existing = entry.setdefault("vulnerabilities", [])
            existing_ids = {v.get("id") for v in existing if isinstance(v, dict)}
            for h in hits:
                if h["id"] not in existing_ids:
                    existing_ids.add(h["id"])
                    existing.append(h)

    # ── 4. FIRST.org EPSS (rate-limited <=2 req/s, batched 100/req, cached)

    def _fetch_epss_batch(self, cves: list[str]) -> dict[str, dict]:
        out: dict[str, dict] = {}
        uncached: list[str] = []
        if self.registry_cache is not None:
            if hasattr(self.registry_cache, "bulk_get"):
                hits = self.registry_cache.bulk_get([("epss", c) for c in cves])
                for cve in cves:
                    cached = hits.get(f"epss:{cve}")
                    if isinstance(cached, dict):
                        out[cve] = cached
                    else:
                        uncached.append(cve)
            else:
                for cve in cves:
                    cached = self.registry_cache.get("epss", cve)
                    if isinstance(cached, dict):
                        out[cve] = cached
                    else:
                        uncached.append(cve)
        else:
            uncached = list(cves)

        if not uncached:
            return out

        to_cache: list[tuple[str, str, dict]] = []
        sess = registry_session()
        for i in range(0, len(uncached), 100):
            chunk = uncached[i:i + 100]
            elapsed = time.monotonic() - self._last_epss_call
            if elapsed < 0.5:
                time.sleep(0.5 - elapsed)
            for attempt in range(3):
                try:
                    net_guard.wait_for_connection()
                    self._last_epss_call = time.monotonic()
                    resp = sess.get(
                        _EPSS_API_URL,
                        params={"cve": ",".join(chunk)},
                        timeout=(5, 15),
                        verify=_request_verify(),
                        headers={"User-Agent": _USER_AGENT},
                    )
                    if resp.status_code == 429:
                        wait = min(int(resp.headers.get("Retry-After", 2 ** (attempt + 1))), 30)
                        time.sleep(wait)
                        continue
                    if resp.status_code != 200:
                        break
                    body = resp.json() or {}
                    returned: dict[str, dict] = {}
                    for row in body.get("data", []) or []:
                        cid = str(row.get("cve", "")).upper()
                        if cid:
                            returned[cid] = {
                                "epss": round(float(row.get("epss", 0.0)), 5),
                                "percentile": round(float(row.get("percentile", 0.0)), 5),
                            }
                    for cid in chunk:
                        val = returned.get(cid, {})
                        out[cid] = val
                        to_cache.append(("epss", cid, val))
                    break
                except Exception as e:
                    log.debug(f"EPSS batch lookup failed: {e}")
                    break

        if to_cache and self.registry_cache is not None:
            self.registry_cache.bulk_set(to_cache)
        return out

    def prewarm_all(self) -> None:
        """Concurrently warm CISA KEV, Exploit-DB, and Wordfence on-disk SQLite indexes."""
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futs = [
                pool.submit(self._ensure_kev),
                pool.submit(self._ensure_exploitdb),
                pool.submit(self._ensure_wordfence),
            ]
            for f in futs:
                try:
                    f.result()
                except Exception as e:
                    log.debug(f"Feed prewarm failed: {e}")

    def enrich_cve_list(self, vulns: list[dict]) -> None:
        """Stamp cisaKev, exploitDbIds/Urls, and EPSS on a list of vulnerability dicts using SQLite."""
        import concurrent.futures

        all_cves: set[str] = set()
        for v in vulns:
            if not isinstance(v, dict):
                continue
            for token in [v.get("id", ""), *(v.get("aliases") or [])]:
                if isinstance(token, str) and token.upper().startswith("CVE-"):
                    all_cves.add(token.upper())
        if not all_cves:
            return

        sorted_cves = sorted(all_cves)
        # Warm CISA KEV, Exploit-DB, and FIRST.org EPSS concurrently instead of sequentially.
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_kev = pool.submit(self._ensure_kev)
            f_edb = pool.submit(self._ensure_exploitdb)
            f_epss = pool.submit(self._fetch_epss_batch, sorted_cves)
            f_kev.result()
            f_edb.result()
            epss_index = f_epss.result()

        # Query only the CVEs actually present (in chunks of 500 for SQLite parameter limits).
        kev_hits: set[str] = set()
        edb_hits: dict[str, list[str]] = {}
        for i in range(0, len(sorted_cves), 500):
            chunk = sorted_cves[i:i + 500]
            placeholders = ",".join("?" for _ in chunk)
            for (cve,) in self._conn.execute(f"SELECT cve FROM kev WHERE cve IN ({placeholders})", chunk):
                kev_hits.add(cve)
            for cve, eid in self._conn.execute(
                f"SELECT cve, edb_id FROM exploitdb WHERE cve IN ({placeholders})", chunk
            ):
                bucket = edb_hits.setdefault(cve, [])
                if eid not in bucket and len(bucket) < 10:
                    bucket.append(eid)

        for v in vulns:
            if not isinstance(v, dict):
                continue
            cves = [
                token.upper()
                for token in [v.get("id", ""), *(v.get("aliases") or [])]
                if isinstance(token, str) and token.upper().startswith("CVE-")
            ]
            edb_ids: list[str] = []
            in_kev = False
            best_epss = 0.0
            best_pct = 0.0
            for cve in cves:
                if cve in kev_hits:
                    in_kev = True
                for eid in edb_hits.get(cve, []):
                    if eid not in edb_ids:
                        edb_ids.append(eid)
                ep = epss_index.get(cve) or {}
                if ep.get("epss", 0.0) > best_epss:
                    best_epss = ep["epss"]
                    best_pct = ep.get("percentile", 0.0)
            if in_kev:
                v["cisaKev"] = True
            if edb_ids:
                v["exploitDbIds"] = edb_ids
                v["exploitDbUrls"] = [f"https://www.exploit-db.com/exploits/{eid}" for eid in edb_ids]
            if best_epss > 0.0:
                v["epss"] = best_epss
                v["epssPercentile"] = best_pct

    def enrich_entries(self, entries: list[dict]) -> None:
        self.correlate_wordpress(entries)
        all_vulns = [
            v
            for entry in entries
            for v in (entry.get("vulnerabilities") or [])
            if isinstance(v, dict)
        ]
        if all_vulns:
            self.enrich_cve_list(all_vulns)
