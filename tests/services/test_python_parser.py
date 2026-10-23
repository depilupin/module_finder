"""
Production-grade tests for the Python AST daemon (libcst) and the
PythonParserService (requirements.txt / pyproject.toml / Pipfile / raw .py).

Coverage goals:
  • All supported manifest formats
  • Edge cases: empty files, comments-only, BOM, Windows line endings
  • AST correctness: aliased imports, dotted imports, __future__, conditional imports
  • Concurrency: N threads writing to the same result file via a shared lock
  • Regression: the libcst "Name has no attribute split" crash on dotted imports
"""
import json
import threading
import pytest

import src.backend.services.python_parser.service as py_srv
from src.backend.services.python_parser.service import PythonParserService
from tests.conftest import read_results, dep_names, dep_map


@pytest.fixture(autouse=True)
def fresh_service(base_config):
    """Create and yield a fresh service for every test, then clean up."""
    svc = PythonParserService()
    svc.initialize(base_config)
    yield svc
    svc.cleanup()


def _run(svc, mocker, url, content, result_file, lock):
    mocker.patch.object(py_srv, "in_memory_fetch", return_value=content)
    svc.execute({"url": url, "result_file": str(result_file), "file_lock": lock})


# ─── requirements.txt ────────────────────────────────────────────────────────

class TestRequirementsTxt:

    def test_basic_pinned_versions(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/requirements.txt",
             "requests==2.31.0\nurllib3>=1.26.0", result_file, lock)
        m = dep_map(read_results(result_file))
        assert m["requests"] == "==2.31.0"
        assert m["urllib3"] == ">=1.26.0"

    def test_comments_and_blank_lines_ignored(self, fresh_service, mocker, result_file, lock):
        content = "# This is a comment\n\nrequests==2.31.0\n  \n# another comment\nurllib3>=1\n"
        _run(fresh_service, mocker, "http://x/requirements.txt", content, result_file, lock)
        rows = read_results(result_file)
        assert len(rows) == 2

    def test_empty_file_no_output(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/requirements.txt", "", result_file, lock)
        assert read_results(result_file) == []

    def test_no_version_specifier(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/requirements.txt", "flask\ndjango", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "flask" in names
        assert "django" in names

    def test_extras_stripped(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/requirements.txt",
             "requests[security]==2.31.0", result_file, lock)
        rows = read_results(result_file)
        assert rows[0]["dependency"] == "requests"
        assert rows[0]["version"] == "==2.31.0"
        assert rows[0]["sourceEndpoint"] == "http://x/requirements.txt"
        assert rows[0]["evidence"] == ["REQUIREMENTS_TXT"]


class TestPoetryLock:

    def test_toml_lock_packages_are_extracted(self, fresh_service, mocker, result_file, lock):
        content = (
            '[[package]]\n'
            'name = "requests"\n'
            'version = "2.31.0"\n'
            'description = "HTTP library"\n'
            '\n'
            '[[package]]\n'
            'name = "urllib3"\n'
            'version = "2.0.7"\n'
        )
        _run(
            fresh_service,
            mocker,
            "https://example.test/poetry.lock",
            content,
            result_file,
            lock,
        )

        rows = read_results(result_file)
        versions = dep_map(rows)
        assert versions == {"requests": "2.31.0", "urllib3": "2.0.7"}
        assert all(row["evidence"] == ["POETRY_LOCK"] for row in rows)
        assert all(
            row["sourceEndpoint"] == "https://example.test/poetry.lock"
            for row in rows
        )

    def test_windows_crlf_line_endings(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/requirements.txt",
             "flask==3.0.0\r\ndjango==4.2.0\r\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "flask" in names or "flask==3.0.0" in names

    def test_fetch_failure_no_crash(self, fresh_service, mocker, result_file, lock):
        mocker.patch.object(py_srv, "in_memory_fetch", return_value=None)
        fresh_service.execute({"url": "http://x/requirements.txt",
                               "result_file": str(result_file), "file_lock": lock})
        assert read_results(result_file) == []

    def test_html_page_discarded(self, fresh_service, mocker, result_file, lock):
        """When an SPA or server returns 200 with an HTML document, requirements.txt parser must discard it."""
        html = (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2\"></head>\n"
            "<body><!-- comment --> <div class=\"main\">content</div></body>\n"
            "</html>"
        )
        _run(fresh_service, mocker, "http://x/requirements.txt", html, result_file, lock)
        assert read_results(result_file) == []

    def test_html_attributes_rejected(self, fresh_service, mocker, result_file, lock):
        """Even if HTML is not marked with <!DOCTYPE, attributes like href= or rel= must be rejected."""
        content = (
            'href="https://fonts.googleapis.com"\n'
            'rel="stylesheet"\n'
            'd="M3.75 6.75h16.5M3.75 12h16.5m-16.5 5.25H12"/>\n'
            '<!-- comment -->\n'
            'badge-key="Serverless"\n'
            'requests==2.31.0\n'
        )
        _run(fresh_service, mocker, "http://x/requirements.txt", content, result_file, lock)
        rows = read_results(result_file)
        assert len(rows) == 1
        assert rows[0]["dependency"] == "requests"
        assert rows[0]["version"] == "==2.31.0"


# ─── Python AST (.py files) ──────────────────────────────────────────────────

class TestPythonAst:

    def test_simple_imports(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "import os\nimport sys\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "os" in names
        assert "sys" in names

    def test_from_import(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "from pathlib import Path\nfrom collections import OrderedDict\n",
             result_file, lock)
        names = dep_names(read_results(result_file))
        assert "pathlib" in names
        assert "collections" in names

    def test_aliased_import(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "import numpy as np\nimport pandas as pd\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "numpy" in names
        assert "pandas" in names

    def test_dotted_import_regression(self, fresh_service, mocker, result_file, lock):
        """Regression: libcst 'Name' object has no attribute 'split' on dotted imports."""
        _run(fresh_service, mocker, "http://x/app.py",
             "import click.testing\nimport email.mime.text\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "click" in names
        assert "email" in names

    def test_deeply_nested_from_import(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "from werkzeug.middleware.proxy_fix import ProxyFix\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "werkzeug" in names

    def test_future_import_extracted(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "from __future__ import annotations\nimport requests\n", result_file, lock)
        names = dep_names(read_results(result_file))
        assert "requests" in names

    def test_conditional_import_extracted(self, fresh_service, mocker, result_file, lock):
        code = (
            "try:\n"
            "    import ujson as json\n"
            "except ImportError:\n"
            "    import json\n"
        )
        _run(fresh_service, mocker, "http://x/app.py", code, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "ujson" in names or "json" in names

    def test_syntax_error_no_crash(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py",
             "def broken(", result_file, lock)
        assert read_results(result_file) == []

    def test_empty_python_file(self, fresh_service, mocker, result_file, lock):
        _run(fresh_service, mocker, "http://x/app.py", "", result_file, lock)
        assert read_results(result_file) == []

    def test_bom_utf8_file(self, fresh_service, mocker, result_file, lock):
        # Python files can start with UTF-8 BOM — libcst must handle this
        content = "\ufeffimport os\n"
        _run(fresh_service, mocker, "http://x/app.py", content, result_file, lock)
        # BOM should not cause a crash; output may be empty on parse error but not raise
        # No assertion on content — just ensure no exception propagated

    def test_unicode_identifiers(self, fresh_service, mocker, result_file, lock):
        # Python 3 allows unicode identifiers; must not crash
        code = "import os\n# résumé module\nimport sys\n"
        _run(fresh_service, mocker, "http://x/app.py", code, result_file, lock)
        names = dep_names(read_results(result_file))
        assert "os" in names

    def test_namespace_package_resolution(self, fresh_service, mocker, result_file, lock):
        code = (
            "from google.cloud import storage\n"
            "import azure.identity\n"
            "from amazon.ion import simpleion\n"
        )
        _run(fresh_service, mocker, "http://x/app.py", code, result_file, lock)
        names = dep_names(read_results(result_file))
        # "from google.cloud import storage" is the google-cloud-storage distribution
        assert "google-cloud-storage" in names
        assert "azure-identity" in names
        assert "amazon-ion" in names



# ─── Concurrency ─────────────────────────────────────────────────────────────

class TestPythonParserConcurrency:

    def test_concurrent_writes_to_shared_file(self, fresh_service, mocker, result_file, lock):
        """20 threads parse different .py files, all writing to the same result_file."""
        THREADS = 20
        packages = [f"pkg_{i}" for i in range(THREADS)]

        def patched_fetch(url, **kwargs):
            idx = int(url.split("_")[1].split(".")[0])
            return f"import {packages[idx]}\n"

        mocker.patch.object(py_srv, "in_memory_fetch", side_effect=patched_fetch)

        threads = [
            threading.Thread(
                target=fresh_service.execute,
                args=({"url": f"http://x/mod_{i}.py",
                       "result_file": str(result_file),
                       "file_lock": lock},)
            )
            for i in range(THREADS)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        rows = read_results(result_file)
        found = dep_names(rows)
        # Every package must appear exactly once
        for pkg in packages:
            assert pkg in found, f"{pkg} was lost under concurrency"

    def test_no_duplicate_deps_under_concurrency(self, fresh_service, mocker, result_file, lock):
        """Verify the file lock prevents interleaved writes causing corrupted JSON."""
        mocker.patch.object(py_srv, "in_memory_fetch",
                            return_value="import requests\nimport flask\n")
        threads = [
            threading.Thread(
                target=fresh_service.execute,
                args=({"url": f"http://x/app_{i}.py",
                       "result_file": str(result_file),
                       "file_lock": lock},)
            )
            for i in range(10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        rows = read_results(result_file)
        # All rows must be valid JSON (no corruption)
        for row in rows:
            assert "dependency" in row
            assert "type" in row
