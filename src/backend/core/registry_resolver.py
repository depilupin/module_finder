"""
src/backend/core/registry_resolver.py

Post-parsing enrichment engine that verifies whether each discovered dependency
is publicly available on its language's canonical package registry, triages
Dependency Confusion risk (PUBLIC, UNCLAIMED_PUBLIC, SCOPED_PRIVATE_UNCLAIMED_ORG,
SCOPED_PRIVATE_CLAIMED_ORG, STDLIB_OR_LOCAL), and correlates known vulnerabilities
via the OSV.dev batch API.

Architecture:
    1. Read JSONL → extract unique (registry, package_name) pairs
    2. Pre-filter stdlib / local references (zero network cost)
    3. Check persistent disk cache (zero network cost)
    4. Batch-verify uncached packages against registry APIs
    5. Check npm organization ownership for private scoped packages
    6. Correlate public versioned packages against OSV.dev batch API
    7. Rewrite JSONL with `isPublic`, `confusionRisk`, and `vulnerabilities` stamped on every entry
"""

import json
import os
import sys
import re
import time
import threading
import concurrent.futures
import requests
from utils.registry_cache import RegistryCache
from utils.fetcher import registry_check
from utils.net_guard import net_guard
from utils.logger import get_logger

log = get_logger()


# ── Token Bucket Rate Limiter ─────────────────────────────────────────────

class TokenBucket:
    """Thread-safe token-bucket rate limiter.

    Allows bursts up to *capacity* and refills at *rate* tokens/second.
    Calling acquire() blocks the caller until a token is available.
    """

    def __init__(self, rate: float, capacity: float):
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self):
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self.last_refill
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.last_refill = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
            time.sleep(0.05)


# ── Pre-filters & Canonical Mappings ─────────────────────────────────────

# Python standard library module names (Python 3.10+)
_PYTHON_STDLIB = getattr(sys, "stdlib_module_names", set())

# Java standard library prefixes
_JAVA_STDLIB_PREFIXES = ("java.", "javax.", "sun.", "com.sun.", "jdk.")

# Node.js built-in standard library core modules
NODEJS_CORE_MODULES = {
    "assert", "async_hooks", "buffer", "child_process", "cluster",
    "console", "constants", "crypto", "dgram", "diagnostics_channel",
    "dns", "domain", "events", "fs", "http", "http2", "https",
    "inspector", "module", "net", "os", "path", "perf_hooks",
    "process", "punycode", "querystring", "readline", "repl",
    "stream", "string_decoder", "timers", "tls", "trace_events",
    "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib"
}

# Python import-name to PyPI distribution name mapping (top ~90 common mismatches)
IMPORT_TO_PYPI_MAP = {
    "cv2": "opencv-python",
    "yaml": "pyyaml",
    "PIL": "pillow",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "sklearn": "scikit-learn",
    "Crypto": "pycryptodome",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "serial": "pyserial",
    "magic": "python-magic",
    "docx": "python-docx",
    "pptx": "python-pptx",
    "fitz": "pymupdf",
    "googleapiclient": "google-api-python-client",
    "psycopg2": "psycopg2-binary",
    "dns": "dnspython",
    "jose": "python-jose",
    "telegram": "python-telegram-bot",
    "OpenSSL": "pyopenssl",
    "attr": "attrs",
    "wx": "wxPython",
    "gi": "PyGObject",
    "OpenGL": "PyOpenGL",
    "usb": "pyusb",
    "git": "gitpython",
    "Bio": "biopython",
    "pylab": "matplotlib",
    "skimage": "scikit-image",
    "soundfile": "soundfile",
    "librosa": "librosa",
    "websocket": "websocket-client",
    "pg": "PyGreSQL",
    "MySQLdb": "mysqlclient",
    "redis": "redis",
    "sqlalchemy": "SQLAlchemy",
    "tornado": "tornado",
    "twisted": "twisted",
    "fabric": "fabric",
    "ansible": "ansible",
    "botocore": "botocore",
    "boto3": "boto3",
    "playwright": "playwright",
    "selenium": "selenium",
    "scapy": "scapy",
    "paramiko": "paramiko",
    "networkx": "networkx",
    "scipy": "scipy",
    "sympy": "sympy",
    "statsmodels": "statsmodels",
    "xgboost": "xgboost",
    "lightgbm": "lightgbm",
    "catboost": "catboost",
    "torch": "torch",
    "torchvision": "torchvision",
    "torchaudio": "torchaudio",
    "transformers": "transformers",
    "datasets": "datasets",
    "spacy": "spacy",
    "nltk": "nltk",
    "gensim": "gensim",
    "fastapi": "fastapi",
    "pydantic": "pydantic",
    "alembic": "alembic",
    "celery": "celery",
    "kombu": "kombu",
    "billiard": "billiard",
    "uvicorn": "uvicorn",
    "gunicorn": "gunicorn",
    "hypercorn": "hypercorn",
    "starlette": "starlette",
    "httpx": "httpx",
    "aiohttp": "aiohttp",
    "urllib3": "urllib3",
    "marshmallow": "marshmallow",
    "cerberus": "cerberus",
    "shapely": "shapely",
    "fiona": "fiona",
    "rasterio": "rasterio",
    "geopandas": "geopandas",
    "folium": "folium",
    "plotly": "plotly",
    "bokeh": "bokeh",
    "altair": "altair",
    "seaborn": "seaborn",
    "pyarrow": "pyarrow",
    "polars": "polars",
    "dask": "dask",
    "ray": "ray",
}


def _is_python_stdlib(name: str) -> bool:
    """Return True if *name* is a Python standard library module."""
    root = name.split(".")[0]
    return root in _PYTHON_STDLIB


def _is_java_stdlib(name: str) -> bool:
    """Return True if *name* is a Java standard library import."""
    return any(name.startswith(prefix) for prefix in _JAVA_STDLIB_PREFIXES)


def _is_nodejs_core(name: str) -> bool:
    """Return True if *name* is a built-in Node.js module."""
    if name.startswith("node:"):
        return True
    return name in NODEJS_CORE_MODULES


def _is_php_local(name: str) -> bool:
    """Return True if *name* looks like a local PHP file include (not a vendor namespace)."""
    if name.endswith(".php"):
        return True
    if name.startswith("App\\") or name.startswith("App/"):
        return True
    return False


def _infer_version_source(entry: dict) -> str:
    """Return the most likely source for a discovered version string."""
    e_type = entry.get("type")
    if e_type in {"package_json", "package_lock"}:
        return "manifest"
    if e_type == "map":
        return "source_map"
    if e_type in {"js", "source"}:
        return "runtime"
    if entry.get("filename", "").endswith(".map"):
        return "source_map"
    return "manifest" if entry.get("version") else "unknown"


def _risk_score(classification: str | None, is_public: bool | None = None) -> int:
    """Return a coarse numeric triage score for downstream dashboards."""
    risk = (classification or "").upper()
    if risk in {"PUBLIC", "KNOWN_PUBLIC"}:
        return 0
    if risk == "STDLIB_OR_LOCAL":
        return 15
    if risk == "UNCLAIMED_PUBLIC":
        return 75
    if risk == "SCOPED_PRIVATE_CLAIMED_ORG":
        return 80
    if risk == "SCOPED_PRIVATE_UNCLAIMED_ORG":
        return 90
    if is_public is False:
        return 60
    return 0


def _risk_reason(classification: str | None, is_public: bool | None = None) -> str:
    """Return a short human-readable explanation for the risk label."""
    risk = (classification or "").upper()
    if risk == "PUBLIC":
        return "public package confirmed in canonical registry"
    if risk == "STDLIB_OR_LOCAL":
        return "stdlib/local module or private local include"
    if risk == "UNCLAIMED_PUBLIC":
        return "package name exists publicly but ownership does not match expected private scope"
    if risk == "SCOPED_PRIVATE_CLAIMED_ORG":
        return "private scoped package claimed by org; namespace ownership does not match public registry"
    if risk == "SCOPED_PRIVATE_UNCLAIMED_ORG":
        return "private scoped package is unclaimed in public registry; high dependency confusion risk"
    if is_public is False:
        return "private or non-public dependency detected"
    return "default public classification"


def _risk_tier(score: int | float | None) -> str:
    """Convert a numeric triage score into a coarse risk tier."""
    try:
        score_value = int(score)
    except (TypeError, ValueError):
        return "LOW"
    if score_value >= 90:
        return "CRITICAL"
    if score_value >= 75:
        return "HIGH"
    if score_value >= 40:
        return "MEDIUM"
    return "LOW"


def _exact_version_for_osv(value: object) -> str | None:
    """Return a concrete version OSV can match, excluding version ranges."""
    if not isinstance(value, str):
        return None

    version = value.strip()
    if version.startswith("=="):
        version = version[2:]
    elif version.startswith("="):
        version = version[1:]

    if re.search(r"(?:^|\.)[xX*](?:$|\.)", version):
        return None

    if not re.fullmatch(
        r"[vV]?\d+(?:\.\d+)*(?:[A-Za-z][A-Za-z0-9.-]*|[-+._][A-Za-z0-9][A-Za-z0-9.+_-]*)?",
        version,
    ):
        return None

    return version[1:] if version[:1].lower() == "v" else version


# ── Registry URL builders ─────────────────────────────────────────────────

def _npm_url(name: str) -> str:
    """npm registry URL. Scoped packages use %2F encoding."""
    encoded = name.replace("/", "%2F")
    return f"https://registry.npmjs.org/{encoded}"


def _pypi_url(name: str) -> str:
    """PyPI JSON API URL. Normalise to lowercase with hyphens (PEP 503)."""
    mapped = IMPORT_TO_PYPI_MAP.get(name, name)
    normalised = re.sub(r"[-_.]+", "-", mapped).lower()
    return f"https://pypi.org/pypi/{normalised}/json"


def _packagist_url(name: str) -> str:
    """Packagist metadata URL. Requires vendor/package format or vendor query."""
    if "/" in name:
        return f"https://repo.packagist.org/p2/{name}.json"
    vendor = name.split("\\")[0].lower()
    return f"https://packagist.org/packages/list.json?vendor={vendor}"


def _maven_url(name: str) -> str:
    """Maven Central search API URL."""
    if ":" in name:
        group, artifact = name.split(":", 1)
        return (
            f"https://search.maven.org/solrsearch/select"
            f"?q=g:%22{group}%22+AND+a:%22{artifact}%22&rows=1&wt=json"
        )
    # Search fully-qualified class in Maven Central
    return f"https://search.maven.org/solrsearch/select?q=fc:%22{name}%22&rows=1&wt=json"


def _wp_plugin_url(slug: str) -> str:
    return f"https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]={slug}"


def _wp_theme_url(slug: str) -> str:
    return f"https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]={slug}"


# ── Type → Registry mapping ──────────────────────────────────────────────

TYPE_TO_REGISTRY = {
    "js":            ("npm",       _npm_url,       "HEAD", None),
    "source":        ("npm",       _npm_url,       "HEAD", None),
    "har":           ("npm",       _npm_url,       "HEAD", None),
    "package_json":  ("npm",       _npm_url,       "HEAD", None),
    "package_lock":  ("npm",       _npm_url,       "HEAD", None),
    "map":           ("npm",       _npm_url,       "HEAD", None),
    "python_package": ("pypi",     _pypi_url,      "HEAD", None),
    "java_package":  ("maven",     _maven_url,     "GET",  "_check_maven"),
    "wp_plugin":     ("wordpress", _wp_plugin_url,  "GET",  None),
    "wp_theme":      ("wordpress", _wp_theme_url,   "GET",  None),
    "wp_core":       (None,        None,            None,  None),  # always True
    "php_package":   ("packagist", _packagist_url,  "GET",  "_check_packagist"),
    "php_local_file": (None,       None,            None,  None),  # local include
}


# ── Main Resolver ─────────────────────────────────────────────────────────

class RegistryResolver:
    """Enriches a JSONL result file with `isPublic`, `confusionRisk`, and `vulnerabilities`
    by verifying dependencies against canonical package registries and OSV.dev."""

    # Per-registry rate limits (tokens/second, burst capacity)
    _RATE_LIMITS = {
        "npm":       (50, 50),
        "pypi":      (20, 20),
        "packagist": (20, 20),
        "maven":     (10, 10),
        "wordpress": (10, 10),
        "osv":       (20, 20),
    }

    MAX_RETRIES = 3
    MAX_WORKERS = 20

    def __init__(self, output_dir: str, config: dict):
        self.output_dir = output_dir
        self._private_output_lock = threading.Lock()
        self._private_output_lines = set()
        private_jsonl_path = os.path.join(output_dir, "private.jsonl")
        os.makedirs(output_dir, exist_ok=True)
        if not os.path.exists(private_jsonl_path):
            with open(private_jsonl_path, "w", encoding="utf-8"):
                pass
        else:
            with open(private_jsonl_path, "r", encoding="utf-8") as stream:
                self._private_output_lines.update(
                    line.rstrip("\n") for line in stream if line.strip()
                )
        project_root = os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        cache_dir = os.path.join(project_root, ".cache")

        ttl_days = config.get("enrichment", {}).get("cache_ttl_days", 7)
        self.cache = RegistryCache(cache_dir, ttl_seconds=ttl_days * 86400)

        self._buckets = {
            name: TokenBucket(rate, cap)
            for name, (rate, cap) in self._RATE_LIMITS.items()
        }
        self._semaphore = threading.Semaphore(self.MAX_WORKERS)
        self.deep_search = config.get("enrichment", {}).get("deep_search", False)

    def _persist_private_entries(self, entries):
        from src.backend.core.reporter import append_private_jsonl

        with self._private_output_lock:
            append_private_jsonl(
                self.output_dir, entries, seen_lines=self._private_output_lines
            )

    def enrich(self, result_file: str, on_progress=None):
        """Read *result_file* (JSONL), resolve isPublic, triage confusion, correlate OSV, rewrite."""
        if on_progress is None:
            on_progress = lambda done, total: None

        # 1. Read all entries
        entries = []
        with open(result_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        if not entries:
            return

        # 2. Extract unique (registry, dep_name) pairs and classify
        #    - resolved: already known -> (isPublic, confusionRisk)
        #    - to_lookup: need network verification
        resolved: dict[str, tuple[bool, str]] = {}
        to_lookup: list[tuple[str, str, str, str]] = []  # (registry, name, url, method)
        entries_by_cache_key: dict[str, list[dict]] = {}

        seen_keys = set()
        for entry in entries:
            dep = entry.get("dependency", "")
            entry_type = entry.get("type", "")

            if not dep or entry_type not in TYPE_TO_REGISTRY:
                continue

            reg_info = TYPE_TO_REGISTRY[entry_type]
            registry, url_fn, method, _ = reg_info

            # wp_core is always public
            if entry_type == "wp_core":
                resolved[f"_:{dep}"] = (True, "PUBLIC")
                continue

            # php_local_file is always STDLIB_OR_LOCAL
            if entry_type == "php_local_file":
                resolved[f"_:{dep}"] = (False, "STDLIB_OR_LOCAL")
                continue

            if registry is None:
                resolved[f"_:{dep}"] = (False, "STDLIB_OR_LOCAL")
                continue

            cache_key = f"{registry}:{dep}"
            entries_by_cache_key.setdefault(cache_key, []).append(entry)
            if cache_key in seen_keys:
                continue
            seen_keys.add(cache_key)

            # Pre-filter: known stdlib / local modules
            if registry == "npm" and _is_nodejs_core(dep):
                resolved[cache_key] = (False, "STDLIB_OR_LOCAL")
                continue
            if registry == "pypi" and _is_python_stdlib(dep):
                resolved[cache_key] = (False, "STDLIB_OR_LOCAL")
                continue
            if registry == "maven" and _is_java_stdlib(dep):
                resolved[cache_key] = (False, "STDLIB_OR_LOCAL")
                continue
            if registry == "packagist" and _is_php_local(dep):
                resolved[cache_key] = (False, "STDLIB_OR_LOCAL")
                continue

            # Packagist: if no '/' and deep_search not enabled, use optimistic fallback
            if registry == "packagist" and "/" not in dep and not getattr(self, "deep_search", False):
                resolved[cache_key] = (True, "PUBLIC")
                continue

            # Maven: if no ':' and deep_search not enabled, use optimistic fallback
            if registry == "maven" and ":" not in dep and not getattr(self, "deep_search", False):
                resolved[cache_key] = (True, "PUBLIC")
                continue

            # Check cache
            cached = self.cache.get(registry, dep)
            if cached is not None:
                if isinstance(cached, (list, tuple)) and len(cached) >= 2:
                    resolved[cache_key] = (bool(cached[0]), str(cached[1]))
                elif isinstance(cached, bool):
                    resolved[cache_key] = (cached, "PUBLIC" if cached else "UNCLAIMED_PUBLIC")
                continue

            url = url_fn(dep)
            if not url:
                resolved[cache_key] = (True, "PUBLIC")
                continue

            to_lookup.append((registry, dep, url, method))

        known_private = []
        for entry in entries:
            entry_type = entry.get("type", "")
            reg_info = TYPE_TO_REGISTRY.get(entry_type)
            if reg_info is None:
                continue
            registry = reg_info[0]
            dep = entry.get("dependency", "")
            cache_key = f"{registry}:{dep}" if registry is not None else f"_:{dep}"
            classification = resolved.get(cache_key)
            if classification and classification[0] is False:
                entry["isPublic"] = False
                known_private.append(entry)
        self._persist_private_entries(known_private)

        total_lookups = len(to_lookup)
        completed = 0
        on_progress(0, total_lookups)

        # 3. Batch-verify uncached packages
        if to_lookup:
            results_lock = threading.Lock()

            def _verify(registry, dep, url, method):
                nonlocal completed
                self._buckets[registry].acquire()
                with self._semaphore:
                    is_pub = self._check_with_backoff(registry, dep, url, method)
                    cache_key = f"{registry}:{dep}"

                    # Dependency Confusion Risk Triage
                    if is_pub:
                        risk = "PUBLIC"
                    else:
                        if registry == "npm":
                            if dep.startswith("@") and "/" in dep:
                                scope = dep[1:].split("/")[0]
                                scope_key = f"scope:{scope}"
                                scope_cached = self.cache.get("npm_scope", scope_key)
                                if scope_cached is not None:
                                    scope_claimed = scope_cached
                                else:
                                    scope_url = f"https://registry.npmjs.org/-/org/{scope}/package"
                                    scope_claimed = self._check_with_backoff("npm", scope, scope_url, "GET")
                                    self.cache.set("npm_scope", scope_key, scope_claimed)
                                
                                if scope_claimed:
                                    risk = "SCOPED_PRIVATE_CLAIMED_ORG"
                                else:
                                    risk = "SCOPED_PRIVATE_UNCLAIMED_ORG"
                            else:
                                risk = "UNCLAIMED_PUBLIC"
                        else:
                            risk = "UNCLAIMED_PUBLIC"

                    with results_lock:
                        resolved[cache_key] = (is_pub, risk)
                    if not is_pub:
                        self._persist_private_entries([
                            {**entry, "isPublic": False}
                            for entry in entries_by_cache_key.get(cache_key, [])
                        ])
                    self.cache.set(registry, dep, [is_pub, risk])
                    with results_lock:
                        nonlocal completed
                        completed += 1
                    on_progress(completed, total_lookups)

            with concurrent.futures.ThreadPoolExecutor(max_workers=self.MAX_WORKERS) as executor:
                futures = [
                    executor.submit(_verify, reg, dep, url, method)
                    for reg, dep, url, method in to_lookup
                ]
                for future in concurrent.futures.as_completed(futures):
                    try:
                        future.result()
                    except Exception as e:
                        log.warning(f"Registry check failed: {e}")

            self.cache.flush()

        # 4. Stamp isPublic & confusionRisk on every entry
        for entry in entries:
            dep = entry.get("dependency", "")
            entry_type = entry.get("type", "")
            reg_info = TYPE_TO_REGISTRY.get(entry_type)

            if reg_info is None:
                entry["isPublic"] = True
                entry["confusionRisk"] = "PUBLIC"
                continue

            registry = reg_info[0]

            if entry_type == "wp_core":
                entry["isPublic"] = True
                entry["confusionRisk"] = "PUBLIC"
            elif entry_type == "php_local_file":
                entry["isPublic"] = False
                entry["confusionRisk"] = "STDLIB_OR_LOCAL"
            elif registry is None:
                entry["isPublic"] = False
                entry["confusionRisk"] = "STDLIB_OR_LOCAL"
            else:
                cache_key = f"{registry}:{dep}"
                is_pub, risk = resolved.get(cache_key, (True, "PUBLIC"))
                entry["isPublic"] = is_pub
                entry["confusionRisk"] = risk

        # 5. Stamp version provenance, runtime evidence, and a canonical classification label.
        for entry in entries:
            version = str(entry.get("version", "") or "").strip()
            entry.setdefault("sourceEndpoint", entry.get("filename") or entry.get("url") or "unknown")
            entry.setdefault("versionSource", entry.get("versionSource") or _infer_version_source(entry))
            entry["runtimeObserved"] = entry.get("type") in {"js", "source", "map"}
            evidence = entry.get("evidence")
            if not isinstance(evidence, list):
                evidence = [evidence] if evidence else []
            if not evidence:
                evidence = [entry.get("type") or "unknown"]
            version_evidence = entry.get("versionSource") or "unknown"
            if version_evidence not in evidence:
                evidence.append(version_evidence)
            entry["evidence"] = evidence
            classification = entry.get("classification") or entry.get("confusionRisk") or (
                "PUBLIC" if entry.get("isPublic", True) else "UNCLAIMED_PUBLIC"
            )
            entry["classification"] = classification
            entry["riskScore"] = entry.get("riskScore", _risk_score(classification, entry.get("isPublic")))
            entry["riskReason"] = entry.get("riskReason") or _risk_reason(classification, entry.get("isPublic"))
            entry["riskTier"] = entry.get("riskTier") or _risk_tier(entry["riskScore"])
            entry["riskSummary"] = entry.get("riskSummary") or f"{entry['classification']} ({entry['riskTier']}): {entry['riskReason']}"
            entry["normalizedDependency"] = entry.get("normalizedDependency") or (dep if dep else entry.get("dependency"))
            if version:
                entry.setdefault("confidence", entry.get("confidence", 0.96 if entry.get("versionSource") != "manifest" else 1.0))
            else:
                entry.setdefault("confidence", entry.get("confidence", 0.0))

        # 6. OSV.dev Batch Vulnerability Correlation
        self.correlate_vulnerabilities(entries)
        self.cache.flush()

        # 7. Atomic rewrite JSONL
        tmp_path = result_file + ".tmp"
        with open(tmp_path, "w") as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")
        os.replace(tmp_path, result_file)

        log.info(
            f"Registry enrichment complete: {len(seen_keys)} unique deps, "
            f"{total_lookups} looked up, {len(resolved) - total_lookups} from cache/pre-filter"
        )

    def correlate_vulnerabilities(self, entries: list[dict]):
        """Query OSV.dev batch API for all public versioned packages."""
        ECOSYSTEM_MAP = {
            "js": "npm",
            "source": "npm",
            "package_json": "npm",
            "package_lock": "npm",
            "map": "npm",
            "python_package": "PyPI",
            "java_package": "Maven",
            "php_package": "Packagist",
        }

        candidates = []
        for idx, entry in enumerate(entries):
            entry["vulnerabilities"] = []
            if not entry.get("isPublic", False):
                continue
            ver = _exact_version_for_osv(entry.get("version"))
            if not ver:
                continue
            etype = entry.get("type", "")
            eco = ECOSYSTEM_MAP.get(etype)
            if not eco:
                continue
            name = entry.get("dependency", "")
            if eco == "PyPI":
                name = IMPORT_TO_PYPI_MAP.get(name, name)
            candidates.append((idx, eco, name, ver))

        if not candidates:
            return

        to_query = {}  # key -> [eco, name, ver, [indices]]
        cached_vulns = {}
        for idx, eco, name, ver in candidates:
            key = f"{eco}:{name}:{ver}"
            cached = self.cache.get("osv", key)
            if cached is not None:
                cached_vulns[idx] = cached
            else:
                if key not in to_query:
                    to_query[key] = [eco, name, ver, []]
                to_query[key][3].append(idx)

        if to_query:
            items = list(to_query.values())
            CHUNK_SIZE = 50
            for i in range(0, len(items), CHUNK_SIZE):
                chunk = items[i:i+CHUNK_SIZE]
                queries = [
                    {"package": {"name": name, "ecosystem": eco}, "version": ver}
                    for eco, name, ver, _ in chunk
                ]
                try:
                    self._buckets["osv"].acquire()
                    net_guard.wait_for_connection()
                    resp = requests.post(
                        "https://api.osv.dev/v1/querybatch",
                        json={"queries": queries},
                        timeout=15,
                        headers={"User-Agent": "ModuleFinder/2.5"}
                    )
                    if resp.status_code == 200:
                        results = resp.json().get("results", [])
                        for (eco, name, ver, indices), res in zip(chunk, results):
                            key = f"{eco}:{name}:{ver}"
                            vulns_data = []
                            for v in res.get("vulns", []):
                                vid = v.get("id", "")
                                summary = v.get("summary", "")
                                sev = v.get("database_specific", {}).get("severity", "")
                                if not sev and isinstance(v.get("severity"), list) and v.get("severity"):
                                    sev = v.get("severity")[0].get("score", "UNKNOWN")
                                vulns_data.append({
                                    "id": vid,
                                    "summary": summary,
                                    "severity": str(sev) if sev else "UNKNOWN"
                                })
                            self.cache.set("osv", key, vulns_data)
                            for idx in indices:
                                entries[idx]["vulnerabilities"] = vulns_data
                except Exception as e:
                    log.debug(f"OSV batch query failed: {e}")

        # Set cached vulns
        for idx, v_list in cached_vulns.items():
            entries[idx]["vulnerabilities"] = v_list

    def _check_with_backoff(self, registry: str, dep: str, url: str, method: str) -> bool:
        """Check a single package with exponential backoff on 429/503."""
        for attempt in range(self.MAX_RETRIES + 1):
            if registry == "maven":
                result = self._check_maven(url)
            elif registry == "packagist" and "list.json?vendor=" in url:
                result = self._check_packagist(url)
            else:
                result = registry_check(url, method=method, timeout=10)

            if result is not None:
                return result

            if attempt < self.MAX_RETRIES:
                backoff = min(2 ** attempt, 60)
                log.debug(f"Registry check for {dep} returned None, backing off {backoff}s (attempt {attempt + 1})")
                time.sleep(backoff)

        # Exhausted retries — optimistic default
        log.warning(f"Could not verify {registry}:{dep} after {self.MAX_RETRIES} retries, defaulting to isPublic=True")
        return True

    @staticmethod
    def _check_maven(url: str) -> bool | None:
        """Maven Central returns 200 with JSON body; check numFound > 0."""
        from utils.fetcher import in_memory_fetch
        data = in_memory_fetch(url, timeout=10, silent=True, as_json=True)
        if data is None:
            return None
        try:
            return data.get("response", {}).get("numFound", 0) > 0
        except Exception:
            return None

    @staticmethod
    def _check_packagist(url: str) -> bool | None:
        """Packagist vendor check: verify vendor packageNames list is non-empty."""
        from utils.fetcher import in_memory_fetch
        data = in_memory_fetch(url, timeout=10, silent=True, as_json=True)
        if data is None:
            return None
        try:
            return len(data.get("packageNames", [])) > 0
        except Exception:
            return None
