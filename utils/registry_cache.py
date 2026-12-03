"""
utils/registry_cache.py

Thread-safe persistent disk cache for registry lookup results.
Maps (registry, package_name) -> a JSON-serializable value (bool or list) with a
configurable TTL.

Backed by SQLite in WAL mode (one row per key) instead of a single JSON file that
is read and rewritten whole on every flush. WAL mode lets multiple processes (one
per concurrently running scan) read and write the same database file safely
without external locking, and a crash mid-write never corrupts previously
committed rows the way a half-written JSON file could.
"""

import json
import os
import sqlite3
import threading
import time
from utils.fast_io import json_dumps, json_loads
from utils.logger import get_logger

log = get_logger()

# Default: 7 days
DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60


class RegistryCache:
    """Persistent SQLite-backed cache for registry lookup results.

    Thread-safe within one process (a lock serialises access to one connection);
    safe across processes because SQLite's WAL mode handles that directly.
    """

    def __init__(self, cache_dir: str, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        self._path = os.path.join(cache_dir, "registry_cache.db")
        self.persistent = True
        try:
            os.makedirs(cache_dir, exist_ok=True)
            # check_same_thread=False: callers already serialise through self._lock.
            self._conn = sqlite3.connect(self._path, check_same_thread=False, timeout=30)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        except (OSError, sqlite3.Error) as e:
            # A read-only/unwritable cache directory must not fail the scan —
            # registry lookups just aren't cached between runs.
            log.warning(f"Registry cache directory is not writable ({e}); caching in memory for this scan only.")
            self.persistent = False
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, ts INTEGER NOT NULL)"
        )
        self._conn.commit()
        if self.persistent:
            self._migrate_legacy_json()

    # ── Public API ────────────────────────────────────────────────────────

    def get(self, registry: str, name: str):
        """Return the cached value for (registry, name), or None if missing/expired."""
        key = f"{registry}:{name}"
        with self._lock:
            row = self._conn.execute("SELECT value, ts FROM cache WHERE key = ?", (key,)).fetchone()
            if row is None:
                return None
            value_json, ts = row
            if time.time() - ts > self._ttl:
                self._conn.execute("DELETE FROM cache WHERE key = ?", (key,))
                self._conn.commit()
                return None
            try:
                return json_loads(value_json)
            except ValueError:
                return None

    def bulk_get(self, pairs: list[tuple[str, str]]) -> dict[str, object]:
        """Batch-fetch cached values for `[(registry, name), ...]` in chunked SQL IN queries.
        Returns a mapping of `"registry:name" -> decoded_value` for non-expired hits."""
        if not pairs:
            return {}
        keys = list(dict.fromkeys(f"{r}:{n}" for r, n in pairs))
        now = time.time()
        out: dict[str, object] = {}
        expired: list[str] = []
        with self._lock:
            for i in range(0, len(keys), 500):
                chunk = keys[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                rows = self._conn.execute(
                    f"SELECT key, value, ts FROM cache WHERE key IN ({placeholders})", chunk
                ).fetchall()
                for k, val_json, ts in rows:
                    if now - ts > self._ttl:
                        expired.append(k)
                        continue
                    try:
                        out[k] = json_loads(val_json)
                    except ValueError:
                        pass
            if expired:
                for i in range(0, len(expired), 500):
                    chunk = expired[i:i + 500]
                    placeholders = ",".join("?" * len(chunk))
                    self._conn.execute(f"DELETE FROM cache WHERE key IN ({placeholders})", chunk)
                self._conn.commit()
        return out

    def set(self, registry: str, name: str, value) -> None:
        """Store a result, committed immediately (SQLite handles its own durability;
        there is no separate in-memory-dirty stage the way the old JSON cache had)."""
        key = f"{registry}:{name}"
        with self._lock:
            self._conn.execute(
                "INSERT INTO cache (key, value, ts) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, ts = excluded.ts",
                (key, json_dumps(value), int(time.time())),
            )
            self._conn.commit()

    def bulk_set(self, results) -> None:
        """Store multiple results at once: [(registry, name, value), ...]."""
        if not results:
            return
        now = int(time.time())
        rows = [(f"{registry}:{name}", json_dumps(value), now) for registry, name, value in results]
        with self._lock:
            self._conn.executemany(
                "INSERT INTO cache (key, value, ts) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, ts = excluded.ts",
                rows,
            )
            self._conn.commit()

    def flush(self) -> None:
        """No-op: every set()/bulk_set() already commits. Kept for API compatibility
        with callers that periodically flush a write-buffered cache."""
        pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── Internal ──────────────────────────────────────────────────────────

    def _migrate_legacy_json(self) -> None:
        """One-time import of the old registry_cache.json file, if present."""
        legacy_path = os.path.join(os.path.dirname(self._path), "registry_cache.json")
        if not os.path.exists(legacy_path):
            return
        try:
            with open(legacy_path, "r") as f:
                raw = json.load(f)
            now = time.time()
            rows = []
            for key, entry in raw.items():
                if not isinstance(entry, dict) or now - entry.get("ts", 0) > self._ttl:
                    continue
                rows.append((key, json.dumps(entry.get("isPublic")), int(entry.get("ts", now))))
            if rows:
                with self._lock:
                    self._conn.executemany(
                        "INSERT INTO cache (key, value, ts) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING",
                        rows,
                    )
                    self._conn.commit()
            os.rename(legacy_path, legacy_path + ".migrated")
            log.info(f"Migrated {len(rows)} entries from legacy {legacy_path} into SQLite cache.")
        except Exception as e:
            log.warning(f"Failed to migrate legacy registry cache (ignoring): {e}")
