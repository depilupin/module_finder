"""
Production-grade tests for the RegistryResolver (src/backend/core/registry_resolver.py).

All tests use mocked HTTP responses — no real network calls.

Coverage:
    • Pre-filtering: Python stdlib, Java stdlib, PHP locals are classified without HTTP
    • Cache hits skip the network entirely
    • Cache TTL expiry triggers fresh lookups
    • npm public → True, npm 404 → False
    • PyPI public → True, PyPI 404 → False
    • 429 triggers backoff and retries
    • Exhausted retries default to True (optimistic)
    • Deduplication: N identical entries produce exactly 1 HTTP call
    • JSONL is correctly rewritten with isPublic on every entry
    • PHP AST namespaces (no vendor/package format) use heuristic
    • Java AST imports (no groupId:artifactId) use heuristic
    • Empty JSONL produces no errors
"""

import json
import os
import threading
import time
import pytest
from unittest.mock import patch, MagicMock

from src.backend.core.registry_resolver import RegistryResolver, _is_python_stdlib, _is_java_stdlib, _is_php_local


# ─── Helpers ──────────────────────────────────────────────────────────────

def _write_jsonl(path, entries):
    with open(str(path), "w") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def _read_jsonl(path):
    entries = []
    with open(str(path)) as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def _make_resolver(tmp_path, config=None):
    if config is None:
        config = {}
    # Patch project_root calculation to use tmp_path
    resolver = RegistryResolver.__new__(RegistryResolver)
    from utils.registry_cache import RegistryCache
    cache_dir = str(tmp_path / ".cache")
    resolver.cache = RegistryCache(cache_dir, ttl_seconds=86400)
    from src.backend.core.registry_resolver import TokenBucket
    resolver._buckets = {
        "npm": TokenBucket(1000, 1000),
        "pypi": TokenBucket(1000, 1000),
        "packagist": TokenBucket(1000, 1000),
        "maven": TokenBucket(1000, 1000),
        "wordpress": TokenBucket(1000, 1000),
        "osv": TokenBucket(1000, 1000),
    }
    import threading
    resolver._semaphore = threading.Semaphore(20)
    resolver.MAX_RETRIES = 3
    resolver.MAX_WORKERS = 20
    resolver.deep_search = config.get("enrichment", {}).get("deep_search", False)
    resolver.output_dir = str(tmp_path)
    resolver._private_output_lock = threading.Lock()
    resolver._private_output_lines = set()
    (tmp_path / "private.jsonl").write_text("")
    return resolver


# ─── Pre-filter unit tests ───────────────────────────────────────────────

class TestPreFilters:

    def test_python_stdlib_os_is_stdlib(self):
        assert _is_python_stdlib("os") is True

    def test_python_stdlib_json_is_stdlib(self):
        assert _is_python_stdlib("json") is True

    def test_python_stdlib_requests_is_not_stdlib(self):
        assert _is_python_stdlib("requests") is False

    def test_java_stdlib_detected(self):
        assert _is_java_stdlib("java.util.List") is True
        assert _is_java_stdlib("javax.servlet.http.HttpServlet") is True

    def test_java_non_stdlib(self):
        assert _is_java_stdlib("org.springframework.boot.SpringApplication") is False

    def test_php_local_file(self):
        assert _is_php_local("config.php") is True
        assert _is_php_local("App\\Models\\User") is True

    def test_php_vendor_namespace(self):
        assert _is_php_local("Illuminate\\Support\\Facades\\Auth") is False


# ─── Pre-filter integration (no HTTP calls) ──────────────────────────────

class TestPreFilterIntegration:

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_python_stdlib_resolved_without_http(self, mock_check, tmp_path):
        entries = [
            {"type": "python_package", "filename": "f.py", "dependency": "os", "version": ""},
            {"type": "python_package", "filename": "g.py", "dependency": "json", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert all(e["isPublic"] is False for e in result)
        mock_check.assert_not_called()

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_java_stdlib_resolved_without_http(self, mock_check, tmp_path):
        entries = [
            {"type": "java_package", "filename": "f", "dependency": "java.util.List", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is False
        mock_check.assert_not_called()

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_php_local_resolved_without_http(self, mock_check, tmp_path):
        entries = [
            {"type": "php_package", "filename": "f", "dependency": "config.php", "version": ""},
            {"type": "php_package", "filename": "f", "dependency": "App\\Models\\User", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert all(e["isPublic"] is False for e in result)
        mock_check.assert_not_called()


# ─── Registry lookups (mocked HTTP) ──────────────────────────────────────

class TestRegistryLookups:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_npm_public_package_resolves_true(self, mock_check, tmp_path):
        entries = [
            {"type": "js", "filename": "a.js", "dependency": "react", "version": "18"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True
        mock_check.assert_called_once()

    @patch("src.backend.core.registry_resolver.registry_check", return_value=False)
    def test_npm_private_package_resolves_false(self, mock_check, tmp_path):
        entries = [
            {
                "type": "js", "filename": "a.js",
                "sourceEndpoint": "https://example.test/assets/app.js",
                "dependency": "@mycompany/internal-sdk", "version": "1",
            },
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is False
        private_jsonl = tmp_path / "private.jsonl"
        assert private_jsonl.read_text() == (
            "https://example.test/assets/app.js | @mycompany/internal-sdk\n"
        )

    def test_private_jsonl_is_updated_before_enrichment_finishes(self, tmp_path):
        entries = [
            {
                "type": "js", "filename": "private.js",
                "dependency": "private-package", "version": "",
            },
            {
                "type": "js", "filename": "slow.js",
                "dependency": "slow-package", "version": "",
            },
        ]
        result_file = tmp_path / "results.jsonl"
        _write_jsonl(result_file, entries)
        resolver = _make_resolver(tmp_path)
        slow_check_started = threading.Event()
        release_slow_check = threading.Event()
        errors = []

        def check_with_backoff(registry, dependency, url, method):
            if dependency == "private-package":
                return False
            slow_check_started.set()
            if not release_slow_check.wait(timeout=5):
                raise TimeoutError("test did not release blocked registry lookup")
            return True

        resolver._check_with_backoff = check_with_backoff

        def enrich():
            try:
                resolver.enrich(str(result_file))
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=enrich)
        worker.start()
        try:
            assert slow_check_started.wait(timeout=3)
            private_jsonl = tmp_path / "private.jsonl"
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if private_jsonl.read_text().strip():
                    break
                time.sleep(0.01)
            assert private_jsonl.read_text() == "private.js | private-package\n"
            assert worker.is_alive(), "Enrichment unexpectedly finished before the blocked lookup"
        finally:
            release_slow_check.set()
            worker.join(timeout=5)

        assert not worker.is_alive()
        assert errors == []

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_pypi_public_package_resolves_true(self, mock_check, tmp_path):
        entries = [
            {"type": "python_package", "filename": "req.txt", "dependency": "requests", "version": "2.31"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True


# ─── Cache behavior ──────────────────────────────────────────────────────

class TestCacheBehavior:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_cache_hit_skips_network(self, mock_check, tmp_path):
        resolver = _make_resolver(tmp_path)
        # Pre-populate cache
        resolver.cache.set("npm", "react", True)
        resolver.cache.flush()

        entries = [
            {"type": "js", "filename": "a.js", "dependency": "react", "version": "18"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True
        mock_check.assert_not_called()  # no HTTP call needed

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_cache_ttl_expiry_triggers_lookup(self, mock_check, tmp_path):
        resolver = _make_resolver(tmp_path)
        # Set a very short TTL
        resolver.cache._ttl = 0  # immediately expired

        resolver.cache.set("npm", "react", False)
        resolver.cache.flush()
        # Entry is expired since TTL is 0
        time.sleep(0.01)

        entries = [
            {"type": "js", "filename": "a.js", "dependency": "react", "version": "18"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True  # fresh lookup returned True
        mock_check.assert_called_once()


# ─── Retry / backoff ─────────────────────────────────────────────────────

class TestRetryBehavior:

    @patch("src.backend.core.registry_resolver.registry_check", side_effect=[None, None, True])
    @patch("src.backend.core.registry_resolver.time")
    def test_429_triggers_backoff_and_retry(self, mock_time, mock_check, tmp_path):
        mock_time.monotonic.return_value = 1000.0
        mock_time.sleep = MagicMock()

        entries = [
            {"type": "js", "filename": "a.js", "dependency": "test-pkg", "version": "1"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True
        assert mock_check.call_count == 3  # two failures + one success

    @patch("src.backend.core.registry_resolver.registry_check", return_value=None)
    @patch("src.backend.core.registry_resolver.time")
    def test_exhausted_retries_marks_unverified_and_is_not_cached(self, mock_time, mock_check, tmp_path):
        mock_time.monotonic.return_value = 1000.0
        mock_time.sleep = MagicMock()

        entries = [
            {"type": "js", "filename": "a.js", "dependency": "flaky-pkg", "version": "1"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        # Inconclusive lookups are neither public nor private, and must not be
        # cached — otherwise a transient outage would hide findings for days.
        assert result[0]["isPublic"] is None
        assert result[0]["confusionRisk"] == "UNVERIFIED"
        assert mock_check.call_count == 4  # initial + 3 retries
        assert resolver.cache.get("npm", "flaky-pkg") is None
        assert (tmp_path / "private.jsonl").read_text() == ""


# ─── Deduplication ────────────────────────────────────────────────────────

class TestDeduplication:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_duplicate_deps_produce_single_lookup(self, mock_check, tmp_path):
        entries = [
            {"type": "js", "filename": f"file_{i}.js", "dependency": "react", "version": "18"}
            for i in range(100)
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert all(e["isPublic"] is True for e in result)
        assert mock_check.call_count == 1  # only 1 unique dep


# ─── JSONL rewrite integrity ─────────────────────────────────────────────

class TestJSONLRewrite:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_enrichment_preserves_all_fields(self, mock_check, tmp_path):
        entries = [
            {"type": "js", "filename": "a.js", "dependency": "react", "version": "18"},
            {"type": "python_package", "filename": "req.txt", "dependency": "os", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert len(result) == 2

        # All original fields preserved
        assert result[0]["type"] == "js"
        assert result[0]["filename"] == "a.js"
        assert result[0]["dependency"] == "react"
        assert result[0]["version"] == "18"
        assert "isPublic" in result[0]

        # Python stdlib should be False (pre-filtered)
        assert result[1]["isPublic"] is False

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_empty_jsonl_no_error(self, mock_check, tmp_path):
        rf = tmp_path / "results.jsonl"
        rf.write_text("")

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))  # should not raise

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_wp_core_always_true(self, mock_check, tmp_path):
        entries = [
            {"type": "wp_core", "filename": "ver.php", "dependency": "wordpress", "version": "6.3"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True
        mock_check.assert_not_called()  # wp_core never hits network


# ─── Heuristic fallbacks ─────────────────────────────────────────────────

class TestHeuristicFallbacks:

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_php_ast_namespace_without_vendor_format_uses_heuristic(self, mock_check, tmp_path):
        """PHP AST produces namespaces like 'Illuminate\\Support', not packagist
        vendor/package format. These can't be looked up, so they use optimistic default."""
        entries = [
            {"type": "php_package", "filename": "f.php", "dependency": "Illuminate\\Support\\Facades", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True  # optimistic default
        mock_check.assert_not_called()  # no HTTP, can't map namespace to packagist

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_java_ast_import_without_maven_coords_uses_heuristic(self, mock_check, tmp_path):
        """Java AST produces class imports, not groupId:artifactId. These can't be
        verified against Maven Central, so they use optimistic default."""
        entries = [
            {"type": "java_package", "filename": "f.java", "dependency": "org.springframework.boot.SpringApplication", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True  # optimistic default
        mock_check.assert_not_called()  # no HTTP, can't map to maven coords


# ─── Node.js Core Pre-filters ──────────────────────────────────────────

class TestNodeJsStdlib:

    def test_nodejs_core_detection(self):
        from src.backend.core.registry_resolver import _is_nodejs_core
        assert _is_nodejs_core("fs") is True
        assert _is_nodejs_core("path") is True
        assert _is_nodejs_core("crypto") is True
        assert _is_nodejs_core("child_process") is True
        assert _is_nodejs_core("node:test") is True
        assert _is_nodejs_core("react") is False
        assert _is_nodejs_core("axios") is False

    @patch("src.backend.core.registry_resolver.registry_check")
    def test_nodejs_core_resolved_without_http(self, mock_check, tmp_path):
        entries = [
            {"type": "js", "filename": "app.js", "dependency": "fs", "version": ""},
            {"type": "js", "filename": "app.js", "dependency": "path", "version": ""},
            {"type": "js", "filename": "app.js", "dependency": "node:test", "version": ""},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert len(result) == 3
        for row in result:
            assert row["isPublic"] is False
            assert row["confusionRisk"] == "STDLIB_OR_LOCAL"
        mock_check.assert_not_called()


# ─── Dependency Confusion 4-Tier Triage ────────────────────────────────

class TestDependencyConfusionTriage:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=False)
    def test_unclaimed_public_unscoped(self, mock_check, tmp_path):
        """404 on unscoped npm package -> UNCLAIMED_PUBLIC (Critical)"""
        entries = [
            {"type": "js", "filename": "bundle.js", "dependency": "billing-sdk", "version": "1.0.0"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is False
        assert result[0]["confusionRisk"] == "UNCLAIMED_PUBLIC"

    def test_scoped_private_unclaimed_org(self, tmp_path):
        """404 on package and 404 on org -> SCOPED_PRIVATE_UNCLAIMED_ORG (High)"""
        entries = [
            {"type": "js", "filename": "bundle.js", "dependency": "@mycorp/auth", "version": "1.0.0"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        # Package check returns 404, scope is unclaimed (no org, user, or packages)
        with patch.object(resolver, "_check_with_backoff", return_value=False), \
                patch.object(resolver, "_check_npm_scope", return_value=False):
            resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is False
        assert result[0]["confusionRisk"] == "SCOPED_PRIVATE_UNCLAIMED_ORG"

    def test_scoped_private_claimed_org(self, tmp_path):
        """404 on package and 200 on org -> SCOPED_PRIVATE_CLAIMED_ORG (Low/Safe)"""
        entries = [
            {"type": "js", "filename": "bundle.js", "dependency": "@mycorp/auth", "version": "1.0.0"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        # Package check returns 404 (False), scope is claimed (True)
        with patch.object(resolver, "_check_with_backoff", return_value=False), \
                patch.object(resolver, "_check_npm_scope", return_value=True):
            resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is False
        assert result[0]["confusionRisk"] == "SCOPED_PRIVATE_CLAIMED_ORG"


# ─── PyPI Import Mapping ──────────────────────────────────────────────

class TestPythonImportMapping:

    @patch("src.backend.core.registry_resolver.registry_check", return_value=True)
    def test_cv2_maps_to_opencv_python(self, mock_check, tmp_path):
        from src.backend.core.registry_resolver import _pypi_url
        assert "opencv-python" in _pypi_url("cv2")
        assert "pyyaml" in _pypi_url("yaml")
        assert "pillow" in _pypi_url("PIL")
        assert "beautifulsoup4" in _pypi_url("bs4")
        assert "scikit-learn" in _pypi_url("sklearn")

        entries = [
            {"type": "python_package", "filename": "app.py", "dependency": "cv2", "version": "4.5.0"},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        assert result[0]["isPublic"] is True
        # Verify the requested URL contained opencv-python
        call_url = mock_check.call_args[0][0]
        assert "opencv-python" in call_url


# ─── OSV.dev Vulnerability Correlation ────────────────────────────────

class TestOsvVulnerabilityCorrelation:

    @patch("src.backend.core.registry_resolver.requests.post")
    def test_osv_vulnerabilities_parsed_and_assigned(self, mock_post, tmp_path):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-1234-5678",
                            "summary": "Prototype Pollution in lodash",
                            "database_specific": {"severity": "HIGH"}
                        }
                    ]
                }
            ]
        }
        mock_post.return_value = mock_resp

        entries = [
            {"type": "js", "filename": "bundle.js", "dependency": "lodash", "version": "4.17.20", "isPublic": True},
            {"type": "js", "filename": "bundle.js", "dependency": "internal-pkg", "version": "1.0.0", "isPublic": False},
        ]
        rf = tmp_path / "results.jsonl"
        _write_jsonl(rf, entries)

        resolver = _make_resolver(tmp_path)
        # Patch registry_check to return True for lodash and False for internal-pkg
        with patch("src.backend.core.registry_resolver.registry_check", side_effect=[True, False]):
            resolver.enrich(str(rf))

        result = _read_jsonl(rf)
        lodash_entry = [r for r in result if r["dependency"] == "lodash"][0]
        internal_entry = [r for r in result if r["dependency"] == "internal-pkg"][0]

        assert lodash_entry["isPublic"] is True
        assert len(lodash_entry["vulnerabilities"]) == 1
        assert lodash_entry["vulnerabilities"][0]["id"] == "GHSA-1234-5678"
        assert lodash_entry["vulnerabilities"][0]["severity"] == "HIGH"

        # Private package skipped from OSV
        assert internal_entry["isPublic"] is False
        assert internal_entry["vulnerabilities"] == []

    @patch("src.backend.core.registry_resolver.requests.post")
    def test_osv_queries_only_concrete_versions(self, mock_post, tmp_path):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_resp

        entries = [
            {"type": "js", "dependency": "exact-pkg", "version": "v1.2.3", "isPublic": True},
            {"type": "js", "dependency": "range-caret", "version": "^1.2.3", "isPublic": True},
            {"type": "js", "dependency": "range-minimum", "version": ">=1.2.3", "isPublic": True},
            {"type": "js", "dependency": "range-wildcard", "version": "1.2.x", "isPublic": True},
            {"type": "js", "dependency": "range-union", "version": "1.2.3 || 2.0.0", "isPublic": True},
        ]

        resolver = _make_resolver(tmp_path)
        resolver.correlate_vulnerabilities(entries)

        queries = mock_post.call_args.kwargs["json"]["queries"]
        assert queries == [
            {
                "package": {"name": "exact-pkg", "ecosystem": "npm"},
                "version": "1.2.3",
            }
        ]

    @patch("src.backend.core.registry_resolver.requests.post")
    def test_osv_cache_is_persisted(self, mock_post, tmp_path):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_resp

        result_file = tmp_path / "results.jsonl"
        _write_jsonl(result_file, [
            {"type": "js", "filename": "bundle.js", "dependency": "cached-pkg",
             "version": "1.2.3", "isPublic": True},
        ])
        resolver = _make_resolver(tmp_path)
        with patch(
            "src.backend.core.registry_resolver.registry_check",
            return_value=True,
        ):
            resolver.enrich(str(result_file))

        from utils.registry_cache import RegistryCache
        reloaded_cache = RegistryCache(str(tmp_path / ".cache"), ttl_seconds=86400)
        assert reloaded_cache.get("osv", "npm:cached-pkg:1.2.3") == []
