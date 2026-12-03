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

import asyncio
import json
import os
import sys
import re
import time
import threading
import concurrent.futures
import requests
from urllib.parse import quote
from utils.fast_io import json_dumps, json_loads
from utils.registry_cache import RegistryCache
from utils import fetcher as _fetcher_mod
from utils.fetcher import (
    registry_check, registry_get_json, registry_session,
    make_async_registry_client, _request_verify,
)
_ORIG_REGISTRY_CHECK = registry_check
_ORIG_REGISTRY_GET_JSON = registry_get_json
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
        if self.rate <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self.last_refill
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.last_refill = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait_s = (1.0 - self.tokens) / self.rate
            time.sleep(min(max(wait_s, 0.005), 1.0))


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
    "Levenshtein": "python-Levenshtein",
    "slugify": "python-slugify",
    "multipart": "python-multipart",
    "socketio": "python-socketio",
    "engineio": "python-engineio",
    "lxml": "lxml",
    "zmq": "pyzmq",
    "nacl": "pynacl",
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
    "PACKAGE_JSON", "PACKAGE_LOCK", "YARN_LOCK", "PNPM_LOCK", "BUN_LOCK", "NPMRC",
    "COMPOSER_JSON", "COMPOSER_LOCK", "REQUIREMENTS_TXT",
    "PYPROJECT_TOML", "POETRY_PYPROJECT", "POETRY_LOCK", "PIPFILE", "PIPFILE_LOCK",
    "ENVIRONMENT_YML", "POM_XML", "GRADLE_BUILD",
    "GO_MOD", "GO_SUM", "CARGO_TOML", "CARGO_LOCK",
    "GEMFILE", "GEMFILE_LOCK", "CSPROJ", "PACKAGES_CONFIG", "PACKAGES_LOCK_JSON",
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
    if registry in ("wordpress", "wordpress_plugin", "wordpress_theme"):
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


def _version_for_osv(value: object) -> tuple[str | None, bool]:
    """Return (version, is_exact) for OSV correlation.

    Exact versions return (ver, True). Caret/tilde/lower-bound ranges like '^1.2.3',
    '~1.2.3', '>=1.2.3' return (lower_bound, False) so manifest dependencies are
    still correlated and tagged with versionMatch='range_lower_bound'.
    """
    exact = _exact_version_for_osv(value)
    if exact:
        return exact, True
    if not isinstance(value, str):
        return None, False
    text = value.strip()
    m = re.match(r"^(?:\^|~|~>|>=|==?)\s*[vV]?(\d+(?:\.\d+){1,2}(?:-[A-Za-z0-9.-]+)?)", text)
    if m:
        return m.group(1), False
    return None, False


def _go_url(name: str) -> str:
    # Go module proxy escapes uppercase letters as '!lower'
    escaped = "".join(f"!{c.lower()}" if c.isupper() else c for c in name)
    return f"https://proxy.golang.org/{quote(escaped, safe='/!')}/@v/list"


def _crates_url(name: str) -> str:
    return f"https://crates.io/api/v1/crates/{quote(name.lower(), safe='')}"


def _rubygems_url(name: str) -> str:
    return f"https://rubygems.org/api/v1/gems/{quote(name, safe='')}.json"


def _nuget_url(name: str) -> str:
    return f"https://api.nuget.org/v3-flatcontainer/{quote(name.lower(), safe='')}/index.json"


# ── Registry URL builders ─────────────────────────────────────────────────

def _npm_url(name: str) -> str:
    """npm registry URL. Scoped packages use %2F encoding (keep leading '@' unescaped)."""
    encoded = quote(name, safe="@")
    return f"https://registry.npmjs.org/{encoded}"


def _pypi_url(name: str) -> str:
    """PyPI JSON API URL. Normalise to lowercase with hyphens (PEP 503)."""
    mapped = IMPORT_TO_PYPI_MAP.get(name, name)
    normalised = re.sub(r"[-_.]+", "-", mapped).lower()
    return f"https://pypi.org/pypi/{quote(normalised, safe='')}/json"


def _packagist_url(name: str) -> str:
    """Packagist metadata URL. Requires vendor/package format or vendor query."""
    if "/" in name:
        vendor, pkg = name.lower().split("/", 1)
        return f"https://repo.packagist.org/p2/{quote(vendor, safe='')}/{quote(pkg, safe='')}.json"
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
    "java_package":  ("maven",            _maven_url,     "GET",  "_check_maven"),
    "wp_plugin":     ("wordpress_plugin", _wp_plugin_url,  "GET",  "_check_wordpress"),
    "wp_theme":      ("wordpress_theme",  _wp_theme_url,   "GET",  "_check_wordpress"),
    "wp_core":       (None,               None,            None,  None),  # always True
    "php_package":   ("packagist",        _packagist_url, "GET",  "_check_packagist"),
    "php_local_file": (None,              None,           None,   None),  # local include
    "go_package":    ("go",               _go_url,        "GET",  None),
    "rust_package":  ("crates",           _crates_url,    "GET",  None),
    "ruby_package":  ("rubygems",         _rubygems_url,  "HEAD", None),
    "nuget_package": ("nuget",            _nuget_url,     "HEAD", None),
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
    "go_package": "Go",
    "rust_package": "crates.io",
    "ruby_package": "RubyGems",
    "nuget_package": "NuGet",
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
        "go":        (15, 15),
        "crates":    (1, 2),    # crates.io crawling policy: <= 1 req/sec
        "rubygems":  (5, 5),
        "nuget":     (15, 15),
        "osv":       (10, 10),
    }

    MAX_RETRIES = 3
    MAX_WORKERS = 50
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
        self.cache_dir = cache_dir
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

        # 1. Pass 1 (streaming): collect unique package metadata AND candidate OSV/WP version
        #    tuples in a SINGLE read pass (eliminates the redundant second full-file scan).
        resolved: dict[str, tuple] = {}
        key_meta: dict[str, dict] = {}
        osv_candidates_by_reg_key: dict[str, set[tuple[str, str, str]]] = {}
        always_pub_osv_keys: set[tuple[str, str, str]] = set()
        unique_wp_keys: set[tuple[str, str, str]] = set()
        has_any_entries = False
        with open(result_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json_loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                has_any_entries = True
                dep = entry.get("dependency", "")
                entry_type = entry.get("type", "")
                if not dep or not isinstance(dep, str):
                    continue
                if entry_type in ("wp_core", "wp_plugin", "wp_theme") and entry.get("version"):
                    unique_wp_keys.add((entry_type, dep.lower(), str(entry.get("version")).strip()))
                reg_info = TYPE_TO_REGISTRY.get(entry_type)
                ver_osv, _ = _version_for_osv(entry.get("version"))
                eco = OSV_ECOSYSTEMS.get(entry_type)
                osv_tuple = None
                if ver_osv and eco:
                    qname = IMPORT_TO_PYPI_MAP.get(dep, dep) if eco == "PyPI" else (
                        _npm_canonical(dep) if eco == "npm" else (dep.lower() if eco == "Packagist" else dep)
                    )
                    osv_tuple = (eco, qname, ver_osv)

                if reg_info is None or entry_type == "wp_core":
                    if osv_tuple:
                        always_pub_osv_keys.add(osv_tuple)
                    continue
                registry = reg_info[0]
                if registry is None:
                    continue
                canonical = _canonical_dependency(registry, dep)
                if not canonical:
                    continue
                key = f"{registry}:{canonical}"
                if osv_tuple:
                    osv_candidates_by_reg_key.setdefault(key, set()).add(osv_tuple)
                ev = _entry_evidence(entry)
                is_manifest = bool(ev & MANIFEST_EVIDENCE or entry_type in MANIFEST_TYPES)
                is_strong = (not ev) or bool(ev - WEAK_EVIDENCE)
                if registry == "packagist" and "/" not in canonical:
                    is_strong = False
                if registry == "maven" and ":" not in canonical:
                    is_strong = False
                meta = key_meta.get(key)
                if meta is None:
                    meta = {
                        "registry": registry,
                        "dep": canonical,
                        "first_type": entry_type,
                        "from_manifest": is_manifest,
                        "has_strong": is_strong,
                        "count": 1,
                        "endpoints": [],
                    }
                    key_meta[key] = meta
                else:
                    meta["count"] += 1
                    if is_manifest:
                        meta["from_manifest"] = True
                    if is_strong:
                        meta["has_strong"] = True
                ep = entry.get("sourceEndpoint") or entry.get("filename") or entry.get("url")
                if ep and len(meta["endpoints"]) < 50 and ep not in meta["endpoints"]:
                    meta["endpoints"].append(str(ep))

        if not has_any_entries:
            return

        # Batch-read all non-prefiltered keys from SQLite cache in ~1-4 IN queries instead of N queries.
        cache_pairs = []
        prefiltered = 0
        non_prefiltered = []
        for key, meta in key_meta.items():
            registry, dep = meta["registry"], meta["dep"]
            from_manifest = meta["from_manifest"]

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

            non_prefiltered.append((key, meta))
            cache_pairs.append((registry, dep))

        cached_map = (
            self.cache.bulk_get(cache_pairs)
            if hasattr(self.cache, "bulk_get")
            else {f"{r}:{d}": self.cache.get(r, d) for r, d in cache_pairs}
        )

        to_lookup: list[tuple[str, str, str, str]] = []  # (registry, name, url, method)
        cache_hits = 0
        for key, meta in non_prefiltered:
            registry, dep = meta["registry"], meta["dep"]
            is_weak = not meta["has_strong"]
            cached = cached_map.get(key)
            if cached is not None:
                cached_pub = None
                cached_risk = None
                if isinstance(cached, (list, tuple)) and len(cached) >= 2 and isinstance(cached[0], bool):
                    cached_pub, cached_risk = cached[0], str(cached[1])
                elif isinstance(cached, bool):
                    cached_pub = cached
                if cached_pub is True:
                    resolved[key] = (True, R.PUBLIC)
                    cache_hits += 1
                    continue
                if cached_pub is False:
                    # Evidence strength is scan-specific: never let a cached weak-evidence
                    # 404 downgrade a manifest/strong-evidence finding (or vice versa).
                    if registry == "npm" and not _npm_registrable(dep):
                        resolved[key] = (False, R.STDLIB_OR_LOCAL)
                        cache_hits += 1
                        continue
                    if is_weak:
                        resolved[key] = (False, R.NOT_FOUND_WEAK_EVIDENCE)
                        cache_hits += 1
                        continue
                    if cached_risk and cached_risk != R.NOT_FOUND_WEAK_EVIDENCE:
                        resolved[key] = (False, cached_risk)
                        cache_hits += 1
                        continue
                    if registry == "npm" and dep.startswith("@") and "/" in dep:
                        pass  # fall through to lookup/scope check
                    else:
                        resolved[key] = (False, R.UNCLAIMED_PUBLIC)
                        cache_hits += 1
                        continue
                # Malformed cache entry or needs scope verification: fall through to lookup

            url_fn, method = TYPE_TO_REGISTRY[meta["first_type"]][1], TYPE_TO_REGISTRY[meta["first_type"]][2]
            to_lookup.append((registry, dep, url_fn(dep), method))

        total_lookups = len(to_lookup)
        completed = 0
        on_progress(0, total_lookups)
        log.info(
            f"[Phase 5] Registry verification starting: {len(key_meta)} unique dependencies "
            f"({total_lookups} uncached to query, {cache_hits} cached, {prefiltered} pre-filtered stdlib/local)"
        )

        # 3. Batch-verify uncached packages (never hold semaphore across backoff sleeps!)
        if to_lookup:
            results_lock = threading.Lock()
            pending_cache_writes = []

            def _flush_cache_batch():
                with results_lock:
                    if not pending_cache_writes:
                        return
                    batch = list(pending_cache_writes)
                    pending_cache_writes.clear()
                self.cache.bulk_set(batch)

            # When running live (no unit-test monkeypatch on registry_check/registry_get_json)
            # and httpx is installed, run all lookups via asyncio + HTTP/2 multiplexing first!
            use_async = (
                registry_check is _ORIG_REGISTRY_CHECK
                and registry_get_json is _ORIG_REGISTRY_GET_JSON
                and _fetcher_mod.registry_check is _ORIG_REGISTRY_CHECK
                and _fetcher_mod.registry_get_json is _ORIG_REGISTRY_GET_JSON
                and type(self)._check_with_backoff is RegistryResolver._check_with_backoff
                and len(to_lookup) >= 4
            )
            async_results = self._run_async_lookups(to_lookup) if use_async else None

            def _verify(registry, dep, url, method):
                nonlocal completed
                key = f"{registry}:{dep}"
                meta = key_meta.get(key) or {}
                is_weak = not meta.get("has_strong", True)
                if async_results is not None and key in async_results:
                    is_pub = async_results[key]
                else:
                    bucket_key = "wordpress" if registry.startswith("wordpress") else registry
                    bucket = self._buckets.get(bucket_key)
                    if bucket is not None:
                        bucket.acquire()
                    is_pub = self._check_with_backoff(registry, dep, url, method)
                cacheable = is_pub is not None
                cache_value = None

                if is_pub is None:
                    risk = R.UNVERIFIED
                elif is_pub:
                    risk = R.PUBLIC
                    cache_value = [True, R.PUBLIC]
                elif registry == "npm" and not _npm_registrable(dep):
                    risk = R.STDLIB_OR_LOCAL
                    cache_value = [False, R.STDLIB_OR_LOCAL]
                elif is_weak:
                    risk = R.NOT_FOUND_WEAK_EVIDENCE
                    cache_value = False
                elif registry == "npm" and dep.startswith("@") and "/" in dep:
                    scope = dep[1:].split("/")[0]
                    scope_claimed = self._check_npm_scope(scope)
                    if scope_claimed is None:
                        risk = R.SCOPED_PRIVATE_CLAIMED_ORG
                        cacheable = False
                    elif scope_claimed:
                        risk = R.SCOPED_PRIVATE_CLAIMED_ORG
                        cache_value = [False, risk]
                    else:
                        risk = R.SCOPED_PRIVATE_UNCLAIMED_ORG
                        cache_value = [False, risk]
                else:
                    risk = R.UNCLAIMED_PUBLIC
                    cache_value = [False, risk]

                with results_lock:
                    resolved[key] = (is_pub, risk)
                if is_pub is False:
                    if risk in R.TAKEOVER_CLASSES:
                        log.warning(
                            f"[Phase 5] [ALERT] Takeover candidate: {registry}:{dep} -> {risk} "
                            f"(endpoints={meta.get('endpoints', [])[:2]})"
                        )
                    stub_entries = [
                        {
                            "type": meta.get("first_type", ""),
                            "dependency": dep,
                            "sourceEndpoint": ep,
                            "isPublic": False,
                            "classification": risk,
                            "confusionRisk": risk,
                        }
                        for ep in (meta.get("endpoints") or ["unknown"])
                    ]
                    self._persist_private_entries(stub_entries)
                    on_finding(risk, meta.get("count", 1))
                should_flush = False
                with results_lock:
                    if cacheable and cache_value is not None:
                        pending_cache_writes.append((registry, dep, cache_value))
                    completed += 1
                    done = completed
                    if len(pending_cache_writes) >= self.CACHE_FLUSH_EVERY:
                        should_flush = True
                if done % 100 == 0 or done == total_lookups:
                    log.info(f"[Phase 5] Registry lookup progress: {done}/{total_lookups}")
                if should_flush:
                    _flush_cache_batch()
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
                _flush_cache_batch()
                self.cache.flush()

        # 4. Assemble unique OSV keys directly from Pass 1 metadata (zero extra disk scan!)
        unique_osv_keys: set[tuple[str, str, str]] = set(always_pub_osv_keys)
        for reg_key, osv_set in osv_candidates_by_reg_key.items():
            if resolved.get(reg_key, (None, R.UNVERIFIED))[0] is True:
                unique_osv_keys.update(osv_set)

        # 5. Correlate unique packages against OSV.dev + Wordfence CONCURRENTLY, then enrich CVEs
        osv_by_key: dict[tuple[str, str, str], list[dict]] = {}
        wp_by_key: dict[tuple[str, str, str], list[dict]] = {}
        try:
            enricher = None
            if getattr(self, "cache_dir", None):
                from src.backend.core.vuln_enrichment import VulnEnricher
                enricher = VulnEnricher(self.cache_dir, self.cache)

            try:
                def _run_osv():
                    if not unique_osv_keys:
                        return
                    log.info(f"[Phase 5] Correlating {len(unique_osv_keys)} versioned package(s) against OSV.dev...")
                    sorted_keys = sorted(unique_osv_keys)
                    dummy_entries = [
                        {"isPublic": True, "type": next(t for t, e in OSV_ECOSYSTEMS.items() if e == eco),
                         "dependency": qname, "version": ver}
                        for eco, qname, ver in sorted_keys
                    ]
                    self.correlate_vulnerabilities(dummy_entries)
                    for (eco, qname, ver), de in zip(sorted_keys, dummy_entries):
                        if de.get("vulnerabilities"):
                            osv_by_key[(eco, qname, ver)] = de["vulnerabilities"]
                    log.info(f"[Phase 5] OSV.dev correlation found vulnerabilities in {len(osv_by_key)} package(s)")

                def _run_wp():
                    if enricher is None or not unique_wp_keys:
                        return
                    log.info(f"[Phase 5] Checking {len(unique_wp_keys)} WordPress component(s) against Wordfence feed...")
                    for etype, slug, ver in unique_wp_keys:
                        hits = enricher.lookup_wordpress(etype, slug, ver)
                        if hits:
                            wp_by_key[(etype, slug, ver)] = hits

                if unique_osv_keys and unique_wp_keys and enricher is not None:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as vpool:
                        f1 = vpool.submit(_run_osv)
                        f2 = vpool.submit(_run_wp)
                        f1.result()
                        f2.result()
                else:
                    _run_osv()
                    _run_wp()

                if enricher is not None:
                    all_vulns = [
                        v for vlist in (*osv_by_key.values(), *wp_by_key.values()) for v in vlist
                    ]
                    if all_vulns:
                        log.info(
                            f"[Phase 5] Enriching {len(all_vulns)} vulnerability record(s) "
                            "with CISA KEV, Exploit-DB, and EPSS..."
                        )
                        enricher.enrich_cve_list(all_vulns)
            finally:
                if enricher is not None:
                    enricher.close()
        except Exception as e:
            log.warning(f"Vulnerability enrichment partial failure: {e}")
        finally:
            self.cache.flush()

        # 6. Pass 2 (streaming atomic rewrite): stamp every entry one line at a time (O(1) RAM).
        tmp_path = result_file + ".tmp"
        with open(result_file, "r", encoding="utf-8", errors="replace") as src, \
                open(tmp_path, "w", encoding="utf-8", buffering=65536) as dst:
            for line in src:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json_loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue

                entry_type = entry.get("type", "")
                dep = entry.get("dependency", "")
                reg_info = TYPE_TO_REGISTRY.get(entry_type)
                key = None
                if reg_info and reg_info[0] is not None and dep and isinstance(dep, str):
                    canonical = _canonical_dependency(reg_info[0], dep)
                    if canonical:
                        key = f"{reg_info[0]}:{canonical}"

                if reg_info is None or entry_type == "wp_core":
                    entry["isPublic"] = True
                    entry["confusionRisk"] = R.PUBLIC
                elif entry_type == "php_local_file" or reg_info[0] is None or key is None:
                    entry["isPublic"] = False
                    entry["confusionRisk"] = R.STDLIB_OR_LOCAL
                else:
                    is_pub, risk = resolved.get(key, (None, R.UNVERIFIED))
                    entry["isPublic"] = is_pub
                    entry["confusionRisk"] = risk

                entry["classification"] = entry["confusionRisk"]
                for stale in ("riskScore", "riskReason", "riskTier", "riskSummary"):
                    entry.pop(stale, None)

                version = str(entry.get("version", "") or "").strip()
                entry.setdefault("sourceEndpoint", entry.get("filename") or entry.get("url") or "unknown")
                entry.setdefault("versionSource", entry.get("versionSource") or _infer_version_source(entry))
                entry["runtimeObserved"] = entry_type in {"js", "source", "map", "har"}
                evidence = entry.get("evidence")
                if not isinstance(evidence, list):
                    evidence = [evidence] if evidence else []
                if not evidence:
                    evidence = [entry_type or "unknown"]
                entry["evidence"] = evidence
                classification = entry["classification"]
                entry["riskScore"] = _risk_score(classification, entry.get("isPublic"))
                entry["riskReason"] = _risk_reason(classification, entry.get("isPublic"))
                entry["riskTier"] = _risk_tier(entry["riskScore"])
                entry["normalizedDependency"] = entry.get("normalizedDependency") or dep
                if version:
                    entry.setdefault("confidence", 0.96 if entry.get("versionSource") != "manifest" else 1.0)
                else:
                    entry.setdefault("confidence", 0.0)

                vulns = []
                if entry.get("isPublic") is True:
                    ver, is_exact = _version_for_osv(entry.get("version"))
                    eco = OSV_ECOSYSTEMS.get(entry_type)
                    if ver and eco and isinstance(dep, str):
                        qname = IMPORT_TO_PYPI_MAP.get(dep, dep) if eco == "PyPI" else (
                            _npm_canonical(dep) if eco == "npm" else (dep.lower() if eco == "Packagist" else dep)
                        )
                        found_vulns = osv_by_key.get((eco, qname, ver)) or []
                        if is_exact:
                            vulns.extend(found_vulns)
                        else:
                            vulns.extend({**v, "versionMatch": "range_lower_bound"} for v in found_vulns)
                if entry_type in ("wp_core", "wp_plugin", "wp_theme") and version and isinstance(dep, str):
                    vulns.extend(wp_by_key.get((entry_type, dep.lower(), version)) or [])
                entry["vulnerabilities"] = vulns

                v_score, v_reason = R.vuln_risk_score(vulns)
                if v_score > entry["riskScore"]:
                    entry["riskScore"] = v_score
                    entry["riskTier"] = _risk_tier(v_score)
                    if v_reason:
                        entry["riskReason"] = v_reason
                entry["riskSummary"] = f"{classification} ({entry['riskTier']}): {entry['riskReason']}"

                dst.write(json_dumps(entry) + "\n")
        os.replace(tmp_path, result_file)

        log.info(
            f"Registry enrichment complete: {len(key_meta)} unique deps, "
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
            ver, is_exact = _version_for_osv(entry.get("version"))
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
            candidates.append((idx, eco, name, ver, is_exact))

        if not candidates:
            return

        # Batch-read OSV cache in chunked SQL IN queries instead of N individual SELECTs.
        osv_pairs = [("osv", f"{eco}:{name}:{ver}") for _, eco, name, ver, _ in candidates]
        cached_osv_map = (
            self.cache.bulk_get(osv_pairs)
            if hasattr(self.cache, "bulk_get")
            else {f"osv:{k}": self.cache.get("osv", k) for _, k in osv_pairs}
        )

        to_query = {}  # key -> [eco, name, ver, [(idx, is_exact)]]
        cached_vulns = {}
        for idx, eco, name, ver, is_exact in candidates:
            key = f"{eco}:{name}:{ver}"
            cached = cached_osv_map.get(f"osv:{key}")
            if cached is not None:
                cached_vulns[idx] = (cached, is_exact)
            else:
                if key not in to_query:
                    to_query[key] = [eco, name, ver, []]
                to_query[key][3].append((idx, is_exact))

        if to_query:
            items = list(to_query.values())
            # OSV /v1/querybatch supports up to 1,000 queries per request (10x fewer round trips).
            CHUNK_SIZE = 1000
            details_cache: dict[str, dict] = {}
            osv_cache_batch: list[tuple[str, str, object]] = []
            reg_sess = registry_session()

            def _fetch_vuln_detail(vid: str) -> tuple[str, dict]:
                try:
                    self._buckets["osv"].acquire()
                    net_guard.wait_for_connection()
                    resp = reg_sess.get(
                        f"https://api.osv.dev/v1/vulns/{quote(vid)}",
                        timeout=15,
                        verify=_request_verify(),
                        headers={"User-Agent": "ModuleFinder/2.5"},
                    )
                    if resp.status_code == 200:
                        return vid, resp.json() or {}
                except Exception as e:
                    log.debug(f"OSV detail lookup failed for {vid}: {e}")
                return vid, {}

            for i in range(0, len(items), CHUNK_SIZE):
                chunk = items[i:i + CHUNK_SIZE]
                try:
                    vuln_lists = self._osv_querybatch(chunk)
                except Exception as e:
                    if len(chunk) > 200:
                        log.warning(
                            f"OSV batch query ({len(chunk)} packages) failed ({e}); "
                            "retrying in 200-package sub-batches..."
                        )
                        vuln_lists = []
                        for j in range(0, len(chunk), 200):
                            sub = chunk[j:j + 200]
                            try:
                                vuln_lists.extend(self._osv_querybatch(sub))
                            except Exception as sub_e:
                                log.warning(f"OSV sub-batch failed ({len(sub)} packages left uncorrelated): {sub_e}")
                                vuln_lists.extend([[] for _ in sub])
                    else:
                        log.warning(f"OSV batch query failed ({len(chunk)} packages left uncorrelated): {e}")
                        continue
                # Prefetch missing OSV advisory details: check persistent SQLite cache first,
                # then fetch only uncached advisories concurrently over keep-alive connections.
                missing_vids = {
                    v.get("id", "")
                    for vulns in vuln_lists
                    for v in vulns
                    if v.get("id") and not v.get("summary") and not (v.get("database_specific") or {}).get("severity")
                    and v.get("id") not in details_cache
                }
                if missing_vids:
                    if hasattr(self.cache, "bulk_get"):
                        detail_hits = self.cache.bulk_get([("osv_detail", vid) for vid in missing_vids])
                        for vid in list(missing_vids):
                            hit = detail_hits.get(f"osv_detail:{vid}")
                            if isinstance(hit, dict):
                                details_cache[vid] = hit
                                missing_vids.discard(vid)
                    if missing_vids:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as dpool:
                            for vid, details in dpool.map(_fetch_vuln_detail, missing_vids):
                                details_cache[vid] = details
                                if details:
                                    slim = {
                                        "summary": details.get("summary", "") or (details.get("details", "") or "")[:200],
                                        "database_specific": details.get("database_specific") or {},
                                        "severity": details.get("severity") or [],
                                        "aliases": details.get("aliases") or [],
                                    }
                                    osv_cache_batch.append(("osv_detail", vid, slim))

                for (eco, name, ver, idx_pairs), vulns in zip(chunk, vuln_lists):
                    key = f"{eco}:{name}:{ver}"
                    vulns_data = [self._osv_vuln_summary(v, details_cache) for v in vulns]
                    osv_cache_batch.append(("osv", key, vulns_data))
                    for idx, is_exact in idx_pairs:
                        if is_exact:
                            entries[idx]["vulnerabilities"] = vulns_data
                        else:
                            entries[idx]["vulnerabilities"] = [
                                {**v, "versionMatch": "range_lower_bound"} for v in vulns_data
                            ]

            if osv_cache_batch:
                self.cache.bulk_set(osv_cache_batch)

        # Set cached vulns
        for idx, (v_list, is_exact) in cached_vulns.items():
            if is_exact:
                entries[idx]["vulnerabilities"] = v_list
            else:
                entries[idx]["vulnerabilities"] = [
                    {**v, "versionMatch": "range_lower_bound"} for v in v_list
                ]

    def _osv_querybatch(self, chunk):
        """Run one querybatch, following per-query pagination. Returns a list of vuln lists."""
        queries = [
            {"package": {"name": name, "ecosystem": eco}, "version": ver}
            for eco, name, ver, _ in chunk
        ]
        results = [[] for _ in queries]
        pending = list(range(len(queries)))
        page_tokens = {}
        reg_sess = registry_session()
        for _ in range(10):  # pagination guard
            if not pending:
                break
            batch = []
            for qi in pending:
                q = dict(queries[qi])
                if qi in page_tokens:
                    q["page_token"] = page_tokens[qi]
                batch.append(q)
            resp = None
            last_err = None
            for attempt in range(3):
                self._buckets["osv"].acquire()
                net_guard.wait_for_connection()
                try:
                    resp = reg_sess.post(
                        "https://api.osv.dev/v1/querybatch",
                        json={"queries": batch},
                        timeout=45,
                        verify=_request_verify(),
                        headers={"User-Agent": "ModuleFinder/2.5"},
                    )
                    if resp.status_code == 200:
                        break
                    last_err = RuntimeError(f"HTTP {resp.status_code}")
                    if resp.status_code not in (429, 500, 502, 503, 504):
                        raise last_err
                except Exception as exc:
                    last_err = exc
                    if isinstance(exc, RuntimeError) and not str(exc).startswith(("HTTP 429", "HTTP 5")):
                        raise
                if attempt < 2:
                    time.sleep(min(2 ** attempt, 5))
            if resp is None or resp.status_code != 200:
                raise last_err or RuntimeError("OSV querybatch failed")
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
                    resp = registry_session().get(f"https://api.osv.dev/v1/vulns/{quote(vid)}", timeout=15,
                                                  verify=_request_verify(),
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

    def _run_async_lookups(self, to_lookup: list[tuple[str, str, str, str]]) -> dict[str, bool | None] | None:
        """Execute registry existence checks concurrently using `asyncio` + `httpx.AsyncClient(http2=True)`.
        Returns a mapping `f"{registry}:{dep}" -> True|False|None`, or None to fall back to sync threads."""
        client = make_async_registry_client()
        if client is None:
            return None

        async def _runner() -> dict[str, bool | None]:
            out: dict[str, bool | None] = {}
            sem = asyncio.Semaphore(80)
            # Async per-registry spacing intervals matching _RATE_LIMITS
            next_at: dict[str, float] = {}
            loop = asyncio.get_running_loop()

            async def _pace(reg_key: str):
                rate = self._RATE_LIMITS.get(reg_key, (20, 20))[0]
                if rate <= 0:
                    return
                interval = 1.0 / rate
                now = loop.time()
                slot = max(now, next_at.get(reg_key, 0.0))
                next_at[reg_key] = slot + interval
                if slot > now:
                    await asyncio.sleep(slot - now)

            async def _one(registry: str, dep: str, url: str, method: str):
                bucket_key = "wordpress" if registry.startswith("wordpress") else registry
                res = None
                had_transport_err = False
                for attempt in range(self.MAX_RETRIES + 1):
                    if not net_guard.is_online:
                        await asyncio.to_thread(net_guard.wait_for_connection)
                    await _pace(bucket_key)
                    retry_after_s = None
                    async with sem:
                        try:
                            resp = await asyncio.wait_for(
                                client.request(method, url, timeout=12.0),
                                timeout=18.0,
                            )
                            if resp.status_code in (429, 503):
                                ra = resp.headers.get("Retry-After")
                                if ra:
                                    try:
                                        retry_after_s = min(max(float(ra), 1.0), 30.0)
                                    except ValueError:
                                        retry_after_s = None
                            if registry == "maven":
                                if resp.status_code == 200:
                                    data = json_loads(resp.content)
                                    res = (data.get("response", {}).get("numFound", 0) > 0) if isinstance(data, dict) else None
                                else:
                                    res = None
                            elif registry == "packagist" and "list.json?vendor=" in url:
                                if resp.status_code == 200:
                                    data = json_loads(resp.content)
                                    res = (len(data.get("packageNames", [])) > 0) if isinstance(data, dict) else None
                                else:
                                    res = None
                            elif registry.startswith("wordpress"):
                                if resp.status_code == 404:
                                    res = False
                                elif resp.status_code != 200:
                                    res = None
                                else:
                                    data = json_loads(resp.content)
                                    if data is False or data is None or (isinstance(data, dict) and data.get("error")):
                                        res = False
                                    else:
                                        res = True
                            else:
                                if resp.status_code == 200:
                                    res = True
                                elif resp.status_code == 404:
                                    res = False
                                else:
                                    res = None
                        except Exception:
                            had_transport_err = True
                            res = None
                    if res is not None:
                        break
                    if attempt < self.MAX_RETRIES:
                        wait_s = retry_after_s if retry_after_s is not None else min(2 ** attempt, 30)
                        if retry_after_s is not None:
                            cooldown_until = loop.time() + wait_s
                            if cooldown_until > next_at.get(bucket_key, 0.0):
                                next_at[bucket_key] = cooldown_until
                        # Sleep OUTSIDE `sem` so sleeping retries never block other registries!
                        await asyncio.sleep(wait_s)
                # Leave transport/HTTP2 protocol errors out of `out` so `_verify()` falls back
                # cleanly to the sync HTTP/1.1 `requests` client instead of marking UNVERIFIED.
                if res is not None or not had_transport_err:
                    out[f"{registry}:{dep}"] = res

            overall_timeout = max(300.0, len(to_lookup) * 1.5)
            try:
                async with client:
                    await asyncio.wait_for(
                        asyncio.gather(*(_one(r, d, u, m) for r, d, u, m in to_lookup)),
                        timeout=overall_timeout,
                    )
            except asyncio.TimeoutError:
                log.warning(f"[Phase 5] Async registry lookups reached {overall_timeout:.0f}s ceiling; remaining entries fall back.")
            except Exception:
                pass
            return out

        try:
            return asyncio.run(_runner())
        except Exception as e:
            log.debug(f"Async HTTP/2 registry lookup fallback to sync pool: {e}")
            return None

    def _check_with_backoff(self, registry: str, dep: str, url: str, method: str):
        """Check a single package with exponential backoff on 429/503.

        Returns True/False for definitive answers, None when every attempt was inconclusive.
        """
        for attempt in range(self.MAX_RETRIES + 1):
            if registry == "maven":
                result = self._check_maven(url)
            elif registry == "packagist" and "list.json?vendor=" in url:
                result = self._check_packagist(url)
            elif registry.startswith("wordpress"):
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
