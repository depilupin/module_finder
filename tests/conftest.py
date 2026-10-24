"""
Shared fixtures and config for all module_finder tests.
"""
import os
import json
import shutil
import threading
import pytest

require_node = pytest.mark.skipif(
    shutil.which("node") is None,
    reason="Node.js is not installed on this host (runs inside Docker container)"
)

require_php = pytest.mark.skipif(
    shutil.which("php") is None,
    reason="PHP CLI is not installed on this host (runs inside Docker container)"
)

require_java = pytest.mark.skipif(
    shutil.which("java") is None or shutil.which("javac") is None,
    reason="Java/Javac JDK is not installed on this host (runs inside Docker container)"
)


@pytest.fixture(autouse=True)
def _disable_target_guard_by_default(monkeypatch):
    """Most tests fetch mocked or local-loopback addresses and don't exercise the
    SSRF guard (utils/target_guard.py) on purpose. Disabling it here keeps the
    suite hermetic (no real DNS lookups) and fast. The guard itself is exercised
    explicitly in tests/core/test_target_guard.py, which re-enables it."""
    monkeypatch.setenv("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "true")


@pytest.fixture(scope="session")
def base_config():
    return {
        "extractor": {
            "python_pool_size": 2,
            "php_pool_size": 2,
            "java_pool_size": 2,
            "node_pool_size": 2,
            "network_timeout": 15,
            "max_workers": 4,
        },
        "checker": {
            "threads": 50,
            "timeout": 10,
        },
    }


@pytest.fixture
def lock():
    return threading.Lock()


@pytest.fixture
def result_file(tmp_path):
    """Returns a fresh output JSONL file path for each test."""
    return tmp_path / "results.jsonl"


def read_results(path):
    """Parse all valid JSONL lines from a result file."""
    if not os.path.exists(str(path)):
        return []
    rows = []
    with open(str(path)) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return rows


def dep_names(rows):
    """Extract just the dependency names from a list of result dicts."""
    return {r["dependency"] for r in rows}


def dep_map(rows):
    """Map dependency → version from a list of result dicts."""
    return {r["dependency"]: r["version"] for r in rows}
