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
from urllib.parse import quote
from utils.registry_cache import RegistryCache
from utils.fetcher import registry_check, registry_get_json
from utils.net_guard import net_guard
from utils.logger import get_logger
from src.backend.core import risk as R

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
    "magic": "python-magic",
    "Levenshtein": "python-Levenshtein",
    "slugify": "python-slugify",
    "multipart": "python-multipart",
    "socketio": "python-socketio",
    "engineio": "python-engineio",
    "lxml": "lxml",
    "zmq": "pyzmq",
    "nacl": "pynacl",
    "jwt": "pyjwt",
    "ldap": "python-ldap",
    "win32api": "pywin32",
    "win32com": "pywin32",
    "pkg_resources": "setuptools",
    "google-protobuf": "protobuf",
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


# Evidence that only *suggests* a package name (license banners, runtime globals,
# bundler fingerprints, cdnjs ids, HAR heuristics, Python import names, PHP
# namespaces, Java class imports). A registry 404 for such a name is far more
# likely a mis-identification than a confusable dependency.
WEAK_EVIDENCE = {
    "LICENSE", "RUNTIME_VERSION", "RUNTIME", "BUNDLER_RUNTIME", "CDNJS_URL", "ASSET_URL",
    "HAR_RESPONSE_CONTENT", "IMPORT_PY", "PHP_IMPORT", "JAVA_IMPORT",
}

# Entry types whose names come straight from a dependency manifest/lockfile.
MANIFEST_TYPES = {"package_json", "package_lock"}
MANIFEST_EVIDENCE = {
    "PACKAGE_JSON", "PACKAGE_LOCK", "COMPOSER_JSON", "COMPOSER_LOCK", "REQUIREMENTS_TXT",
    "PYPROJECT_TOML", "POETRY_PYPROJECT", "POETRY_LOCK", "PIPFILE", "PIPFILE_LOCK",
    "ENVIRONMENT_YML", "POM_XML", "GRADLE_BUILD",
}

_NPM_VALID_NEW_NAME_RE = re.compile(r"(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*")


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
    return name.split("/", 1)[0] in NODEJS_CORE_MODULES


def _is_php_local(name: str) -> bool:
    """Return True if *name* looks like a local PHP file include (not a vendor namespace)."""
    if name.endswith(".php"):
        return True
    if name.startswith("App\\") or name.startswith("App/"):
        return True
    return False


def _npm_canonical(name: str) -> str:
    """Registry identity of an npm specifier: drop npm: prefix and subpaths."""
    name = name.strip()
    if name.startswith("npm:"):
        name = name[4:]
        at = name.rfind("@")
        if at > 0:
            name = name[:at]
    parts = name.split("/")
    if name.startswith("@"):
        return f"{parts[0]}/{parts[1]}" if len(parts) >= 2 and parts[1] else name
    return parts[0]


def _npm_registrable(name: str) -> bool:
    """True if a NEW package with this name could be published to npm today."""
    return len(name) <= 214 and bool(_NPM_VALID_NEW_NAME_RE.fullmatch(name)) and not name.startswith((".", "_"))


def _canonical_dependency(registry: str, dep: str) -> str:
    dep = (dep or "").strip()
    if registry == "npm":
        return _npm_canonical(dep)
    if registry == "packagist" and "/" in dep:
        return dep.lower()
    if registry == "wordpress":
        return dep.lower()
    return dep


def _entry_evidence(entry: dict) -> set:
    ev = entry.get("evidence")
    if isinstance(ev, str):
        ev = [ev]
    out = {str(e).upper() for e in (ev or []) if e}
    # Python AST imports use the generic "IMPORT" label; disambiguate them.
    if entry.get("type") == "python_package" and "IMPORT" in out:
        out.discard("IMPORT")
        out.add("IMPORT_PY")
    return out


def _is_weak_reference(registry: str, dep: str, entries: list) -> bool:
    """True when no entry for this dependency is a concrete package-manager reference."""
    if registry == "packagist" and "/" not in dep:
        return True  # PHP namespace, not a Composer package name
    if registry == "maven" and ":" not in dep:
        return True  # Java class import, not Maven coordinates
    for entry in entries:
        evidence = _entry_evidence(entry)
        if not evidence or evidence - WEAK_EVIDENCE:
            return False
    return True


def _is_manifest_reference(entries: list) -> bool:
    return any(_entry_evidence(e) & MANIFEST_EVIDENCE or e.get("type") in MANIFEST_TYPES for e in entries)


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


_risk_score = R.risk_score
_risk_reason = R.risk_reason
_risk_tier = R.risk_tier


def _exact_version_for_osv(value: object) -> str | None:
    """Return a concrete version OSV can match, excluding version ranges."""
    if not isinstance(value, str):
        return None

    version = value.strip()
    if version.startswith("==="):
        version = version[3:]
    elif version.startswith("=="):
        version = version[2:]
    elif version.startswith("="):
        version = version[1:]
    version = version.strip()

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
        return f"https://repo.packagist.org/p2/{name.lower()}.json"
    vendor = name.split("\\")[0].lower()
    return f"https://packagist.org/packages/list.json?vendor={quote(vendor)}"


def _maven_url(name: str) -> str:
    """Maven Central search API URL."""
    if ":" in name:
        group, artifact = name.split(":", 1)
        return (
            f"https://search.maven.org/solrsearch/select"
            f"?q=g:%22{quote(group)}%22+AND+a:%22{quote(artifact)}%22&rows=1&wt=json"
        )
    # Search fully-qualified class in Maven Central
    return f"https://search.maven.org/solrsearch/select?q=fc:%22{quote(name)}%22&rows=1&wt=json"


def _wp_plugin_url(slug: str) -> str:
    return f"https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]={quote(slug)}"


def _wp_theme_url(slug: str) -> str:
    return f"https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]={quote(slug)}"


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
    "wp_plugin":     ("wordpress", _wp_plugin_url,  "GET",  "_check_wordpress"),
    "wp_theme":      ("wordpress", _wp_theme_url,   "GET",  "_check_wordpress"),
    "wp_core":       (None,        None,            None,  None),  # always True
    "php_package":   ("packagist", _packagist_url,  "GET",  "_check_packagist"),
    "php_local_file": (None,       None,            None,  None),  # local include
}

OSV_ECOSYSTEMS = {
    "js": "npm",
    "source": "npm",
    "har": "npm",
    "package_json": "npm",
    "package_lock": "npm",
    "map": "npm",
    "python_package": "PyPI",
    "java_package": "Maven",
    "php_package": "Packagist",
    "wp_plugin": "WordPress",
}


# ── Main Resolver ─────────────────────────────────────────────────────────

class RegistryResolver:
    """Enriches a JSONL result file with `isPublic`, `confusionRisk`, and `vulnerabilities`
    by verifying dependencies against canonical package registries and OSV.dev.

    isPublic semantics: True = found on the public registry, False = not found
    (or stdlib/local), None = lookup inconclusive.
    """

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
    CACHE_FLUSH_EVERY = 200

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

    # Attributes below are created lazily so tests may build the resolver via __new__.
    def _scope_lock(self, scope):
        guard = self.__dict__.setdefault("_scope_locks_guard", threading.Lock())
        with guard:
            locks = self.__dict__.setdefault("_scope_locks", {})
            return locks.setdefault(scope, threading.Lock())

    def _persist_private_entries(self, entries):
        from src.backend.core.reporter import append_private_jsonl

        entries = [e for e in entries if R.is_private_finding(e)]
        if not entries:
            return
        with self._private_output_lock:
            append_private_jsonl(
                self.output_dir, entries, seen_lines=self._private_output_lines
            )

    def enrich(self, result_file: str, on_progress=None, on_finding=None):
        """Read *result_file* (JSONL), resolve isPublic, triage confusion, correlate OSV, rewrite.

        on_finding(risk, entry_count), when given, fires once per newly-resolved
        non-public dependency (live, from worker threads) so a caller can show
        "findings so far" while registry checks are still running.
        """
        if on_progress is None:
            on_progress = lambda done, total: None
        if on_finding is None:
            on_finding = lambda risk, entry_count: None

        # 1. Read all entries
        entries = []
        with open(result_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    entries.append(row)

        if not entries:
            return

        # 2. Group entries by canonical (registry, dependency)
        resolved: dict[str, tuple] = {}
        entries_by_key: dict[str, list[dict]] = {}
        key_info: dict[str, tuple[str, str]] = {}
        for entry in entries:
            dep = entry.get("dependency", "")
            entry_type = entry.get("type", "")
            if not dep or not isinstance(dep, str) or entry_type not in TYPE_TO_REGISTRY:
                continue
            registry = TYPE_TO_REGISTRY[entry_type][0]
            if registry is None:
                continue
            canonical = _canonical_dependency(registry, dep)
            if not canonical:
                continue
            key = f"{registry}:{canonical}"
            entry["_registry_key"] = key
            entries_by_key.setdefault(key, []).append(entry)
            key_info[key] = (registry, canonical)

        to_lookup: list[tuple[str, str, str, str]] = []  # (registry, name, url, method)
        cache_hits = 0
        prefiltered = 0
        for key, (registry, dep) in key_info.items():
            group = entries_by_key[key]
            from_manifest = _is_manifest_reference(group)

            # Pre-filter: known stdlib / local modules. Manifest entries are real
            # registry packages even when they share a stdlib name (npm "events",
            # PyPI "dataclasses" backports), so they are always looked up.
            if not from_manifest:
                if (registry == "npm" and _is_nodejs_core(dep)) \
                        or (registry == "pypi" and _is_python_stdlib(dep)) \
                        or (registry == "maven" and _is_java_stdlib(dep)) \
                        or (registry == "packagist" and _is_php_local(dep)):
                    resolved[key] = (False, R.STDLIB_OR_LOCAL)
                    prefiltered += 1
                    continue

            # Namespace / class imports without coordinates: optimistic unless deep search
            if not getattr(self, "deep_search", False) and (
                    (registry == "packagist" and "/" not in dep) or (registry == "maven" and ":" not in dep)):
                resolved[key] = (True, R.PUBLIC)
                prefiltered += 1
                continue

            cached = self.cache.get(registry, dep)
            if cached is not None:
                if isinstance(cached, (list, tuple)) and len(cached) >= 2 and isinstance(cached[0], bool):
                    resolved[key] = (cached[0], str(cached[1]))
                    cache_hits += 1
                    continue
                if isinstance(cached, bool):
                    resolved[key] = (cached, R.PUBLIC if cached else R.UNCLAIMED_PUBLIC)
                    cache_hits += 1
                    continue
                # Malformed cache entry: fall through to a fresh lookup

            url_fn, method = TYPE_TO_REGISTRY[group[0]["type"]][1], TYPE_TO_REGISTRY[group[0]["type"]][2]
            to_lookup.append((registry, dep, url_fn(dep), method))

        total_lookups = len(to_lookup)
        completed = 0
        on_progress(0, total_lookups)

        # 3. Batch-verify uncached packages
        if to_lookup:
            results_lock = threading.Lock()

            def _verify(registry, dep, url, method):
                nonlocal completed
                key = f"{registry}:{dep}"
                group = entries_by_key.get(key, [])
                self._buckets[registry].acquire()
                with self._semaphore:
                    is_pub = self._check_with_backoff(registry, dep, url, method)
                    cacheable = is_pub is not None

                    if is_pub is None:
                        risk = R.UNVERIFIED
                    elif is_pub:
                        risk = R.PUBLIC
                    elif registry == "npm" and not _npm_registrable(dep):
                        # Uppercase / invalid names cannot be published by anyone, so a
                        # 404 means a bundler alias or local module, not a takeover.
                        risk = R.STDLIB_OR_LOCAL
                    elif _is_weak_reference(registry, dep, group):
                        risk = R.NOT_FOUND_WEAK_EVIDENCE
                    elif registry == "npm" and dep.startswith("@") and "/" in dep:
                        scope = dep[1:].split("/")[0]
                        scope_claimed = self._check_npm_scope(scope)
                        if scope_claimed is None:
                            # Unknown scope ownership: report the lower-severity class.
                            risk = R.SCOPED_PRIVATE_CLAIMED_ORG
                            cacheable = False
                        elif scope_claimed:
                            risk = R.SCOPED_PRIVATE_CLAIMED_ORG
                        else:
                            risk = R.SCOPED_PRIVATE_UNCLAIMED_ORG
                    else:
                        risk = R.UNCLAIMED_PUBLIC

                with results_lock:
                    resolved[key] = (is_pub, risk)
                if is_pub is False:
                    self._persist_private_entries([
                        {**entry, "isPublic": False, "classification": risk, "confusionRisk": risk}
                        for entry in group
                    ])
                    on_finding(risk, len(group))
                # Never cache inconclusive results: a transient outage must not hide
                # findings on later runs.
                if cacheable:
                    self.cache.set(registry, dep, [is_pub, risk])
                with results_lock:
                    completed += 1
                    done = completed
                    if done % self.CACHE_FLUSH_EVERY == 0:
                        self.cache.flush()
                on_progress(done, total_lookups)

            executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.MAX_WORKERS)
            try:
                futures = {
                    executor.submit(_verify, reg, dep, url, method): (reg, dep)
                    for reg, dep, url, method in to_lookup
                }
                for future in concurrent.futures.as_completed(futures):
                    try:
                        future.result()
                    except Exception as e:
                        reg, dep = futures[future]
                        log.warning(f"Registry check failed for {reg}:{dep}: {e}")
                        resolved.setdefault(f"{reg}:{dep}", (None, R.UNVERIFIED))
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
                # Persist finished lookups even when interrupted.
                self.cache.flush()

        # 4. Stamp isPublic & confusionRisk on every entry
        for entry in entries:
            entry_type = entry.get("type", "")
            reg_info = TYPE_TO_REGISTRY.get(entry_type)
            key = entry.pop("_registry_key", None)

            if reg_info is None:
                entry["isPublic"] = True
                entry["confusionRisk"] = R.PUBLIC
            elif entry_type == "wp_core":
                entry["isPublic"] = True
                entry["confusionRisk"] = R.PUBLIC
            elif entry_type == "php_local_file" or reg_info[0] is None or key is None:
                entry["isPublic"] = False
                entry["confusionRisk"] = R.STDLIB_OR_LOCAL
            else:
                is_pub, risk = resolved.get(key, (None, R.UNVERIFIED))
                entry["isPublic"] = is_pub
                entry["confusionRisk"] = risk
            # Registry lookups decide the classification; stale upstream labels are replaced.
            entry["classification"] = entry["confusionRisk"]
            for stale in ("riskScore", "riskReason", "riskTier", "riskSummary"):
                entry.pop(stale, None)

        # 5. Stamp version provenance, runtime evidence, and a canonical classification label.
        for entry in entries:
            version = str(entry.get("version", "") or "").strip()
            dep = entry.get("dependency", "")
            entry.setdefault("sourceEndpoint", entry.get("filename") or entry.get("url") or "unknown")
            entry.setdefault("versionSource", entry.get("versionSource") or _infer_version_source(entry))
            entry["runtimeObserved"] = entry.get("type") in {"js", "source", "map", "har"}
            evidence = entry.get("evidence")
            if not isinstance(evidence, list):
                evidence = [evidence] if evidence else []
            if not evidence:
                evidence = [entry.get("type") or "unknown"]
            entry["evidence"] = evidence
            classification = entry["classification"]
            entry["riskScore"] = _risk_score(classification, entry.get("isPublic"))
            entry["riskReason"] = _risk_reason(classification, entry.get("isPublic"))
            entry["riskTier"] = _risk_tier(entry["riskScore"])
            entry["riskSummary"] = f"{classification} ({entry['riskTier']}): {entry['riskReason']}"
            entry["normalizedDependency"] = entry.get("normalizedDependency") or dep
            if version:
                entry.setdefault("confidence", 0.96 if entry.get("versionSource") != "manifest" else 1.0)
            else:
                entry.setdefault("confidence", 0.0)

        # 6. OSV.dev Batch Vulnerability Correlation
        try:
            self.correlate_vulnerabilities(entries)
        finally:
            self.cache.flush()

        # 7. Atomic rewrite JSONL
        tmp_path = result_file + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")
        os.replace(tmp_path, result_file)

        log.info(
            f"Registry enrichment complete: {len(key_info)} unique deps, "
            f"{total_lookups} looked up, {cache_hits} from cache, {prefiltered} pre-filtered"
        )

    def _check_npm_scope(self, scope: str):
        """Return True if an npm scope is owned by an org or user, False if unclaimed, None if unknown."""
        scope = scope.lower()
        with self._scope_lock(scope):
            cached = self.cache.get("npm_scope", f"scope:{scope}")
            if isinstance(cached, bool):
                return cached

            inconclusive = False
            for kind in ("org", "user"):
                self._buckets["npm"].acquire()
                found = self._check_with_backoff(
                    "npm", f"@{scope}", f"https://registry.npmjs.org/-/{kind}/{quote(scope)}/package", "GET",
                )
                if found:
                    self.cache.set("npm_scope", f"scope:{scope}", True)
                    return True
                if found is None:
                    inconclusive = True

            # Any published package in the scope also proves it is claimed.
            self._buckets["npm"].acquire()
            status, body = registry_get_json(
                f"https://registry.npmjs.org/-/v1/search?text=scope:{quote(scope)}&size=1", timeout=10)
            if status == 200 and isinstance(body, dict):
                if body.get("total", 0) > 0:
                    self.cache.set("npm_scope", f"scope:{scope}", True)
                    return True
            else:
                inconclusive = True

            if inconclusive:
                return None
            self.cache.set("npm_scope", f"scope:{scope}", False)
            return False

    def correlate_vulnerabilities(self, entries: list[dict]):
        """Query OSV.dev batch API for all public versioned packages."""
        candidates = []
        for idx, entry in enumerate(entries):
            entry["vulnerabilities"] = []
            if entry.get("isPublic") is not True:
                continue
            ver = _exact_version_for_osv(entry.get("version"))
            if not ver:
                continue
            eco = OSV_ECOSYSTEMS.get(entry.get("type", ""))
            if not eco:
                continue
            name = entry.get("dependency", "")
            if eco == "PyPI":
                name = IMPORT_TO_PYPI_MAP.get(name, name)
            elif eco == "npm":
                name = _npm_canonical(name)
            elif eco == "Packagist":
                name = name.lower()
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
            CHUNK_SIZE = 100
            details_cache: dict[str, dict] = {}
            for i in range(0, len(items), CHUNK_SIZE):
                chunk = items[i:i + CHUNK_SIZE]
                try:
                    vuln_lists = self._osv_querybatch(chunk)
                except Exception as e:
                    log.warning(f"OSV batch query failed ({len(chunk)} packages left uncorrelated): {e}")
                    continue
                for (eco, name, ver, indices), vulns in zip(chunk, vuln_lists):
                    key = f"{eco}:{name}:{ver}"
                    vulns_data = [self._osv_vuln_summary(v, details_cache) for v in vulns]
                    self.cache.set("osv", key, vulns_data)
                    for idx in indices:
                        entries[idx]["vulnerabilities"] = vulns_data

        # Set cached vulns
        for idx, v_list in cached_vulns.items():
            entries[idx]["vulnerabilities"] = v_list

    def _osv_querybatch(self, chunk):
        """Run one querybatch, following per-query pagination. Returns a list of vuln lists."""
        queries = [
            {"package": {"name": name, "ecosystem": eco}, "version": ver}
            for eco, name, ver, _ in chunk
        ]
        results = [[] for _ in queries]
        pending = list(range(len(queries)))
        page_tokens = {}
        for _ in range(10):  # pagination guard
            if not pending:
                break
            batch = []
            for qi in pending:
                q = dict(queries[qi])
                if qi in page_tokens:
                    q["page_token"] = page_tokens[qi]
                batch.append(q)
            self._buckets["osv"].acquire()
            net_guard.wait_for_connection()
            resp = requests.post(
                "https://api.osv.dev/v1/querybatch",
                json={"queries": batch},
                timeout=30,
                headers={"User-Agent": "ModuleFinder/2.5"},
            )
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}")
            body = resp.json().get("results", [])
            next_pending = []
            for qi, res in zip(pending, body):
                res = res or {}
                results[qi].extend(res.get("vulns", []) or [])
                token = res.get("next_page_token")
                if token:
                    page_tokens[qi] = token
                    next_pending.append(qi)
            pending = next_pending
        return results

    def _osv_vuln_summary(self, v, details_cache):
        """Normalise an OSV vuln; querybatch omits summary/severity, so fetch details when missing."""
        vid = v.get("id", "")
        summary = v.get("summary", "")
        sev = (v.get("database_specific") or {}).get("severity", "")
        if not summary and not sev and vid:
            details = details_cache.get(vid)
            if details is None:
                details = {}
                try:
                    self._buckets["osv"].acquire()
                    net_guard.wait_for_connection()
                    resp = requests.get(f"https://api.osv.dev/v1/vulns/{quote(vid)}", timeout=15,
                                        headers={"User-Agent": "ModuleFinder/2.5"})
                    if resp.status_code == 200:
                        details = resp.json() or {}
                except Exception as e:
                    log.debug(f"OSV detail lookup failed for {vid}: {e}")
                details_cache[vid] = details
            v = {**details, **{k: val for k, val in v.items() if val}}
            summary = v.get("summary", "") or (v.get("details", "") or "")[:200]
            sev = (v.get("database_specific") or {}).get("severity", "")
        if not sev and isinstance(v.get("severity"), list) and v.get("severity"):
            sev = v["severity"][0].get("score", "")
        return {
            "id": vid,
            "summary": summary,
            "severity": str(sev) if sev else "UNKNOWN",
            "aliases": v.get("aliases", []) or [],
        }

    def _check_with_backoff(self, registry: str, dep: str, url: str, method: str):
        """Check a single package with exponential backoff on 429/503.

        Returns True/False for definitive answers, None when every attempt was inconclusive.
        """
        for attempt in range(self.MAX_RETRIES + 1):
            if registry == "maven":
                result = self._check_maven(url)
            elif registry == "packagist" and "list.json?vendor=" in url:
                result = self._check_packagist(url)
            elif registry == "wordpress":
                result = self._check_wordpress(url)
            else:
                result = registry_check(url, method=method, timeout=10)

            if result is not None:
                return result

            if attempt < self.MAX_RETRIES:
                backoff = min(2 ** attempt, 60)
                log.debug(f"Registry check for {dep} returned None, backing off {backoff}s (attempt {attempt + 1})")
                time.sleep(backoff)

        log.warning(f"Could not verify {registry}:{dep} after {self.MAX_RETRIES} retries; marked UNVERIFIED")
        return None

    @staticmethod
    def _check_maven(url: str) -> bool | None:
        """Maven Central returns 200 with JSON body; check numFound > 0."""
        status, data = registry_get_json(url, timeout=15)
        if status != 200 or not isinstance(data, dict):
            return None
        try:
            return data.get("response", {}).get("numFound", 0) > 0
        except Exception:
            return None

    @staticmethod
    def _check_packagist(url: str) -> bool | None:
        """Packagist vendor check: verify vendor packageNames list is non-empty."""
        status, data = registry_get_json(url, timeout=10)
        if status != 200 or not isinstance(data, dict):
            return None
        try:
            return len(data.get("packageNames", [])) > 0
        except Exception:
            return None

    @staticmethod
    def _check_wordpress(url: str) -> bool | None:
        """wordpress.org API: 404 or an {"error": ...} body means the slug is not in the directory."""
        status, data = registry_get_json(url, timeout=10)
        if status == 404:
            return False
        if status != 200:
            return None
        if data is False or data is None or (isinstance(data, dict) and data.get("error")):
            return False
        return True
