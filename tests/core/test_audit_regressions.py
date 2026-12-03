"""
Regression tests for audit findings: crashes, data loss, and false positives /
false negatives in routing, parsing, registry triage, and reporting.
"""
import json
import threading
from unittest.mock import MagicMock, patch

from src.backend.core.orchestrator import PARSER_SERVICES, _run_parsing_phase, classify_url, run_pipeline
from src.backend.core.registry import ServiceRegistry
from src.backend.core.reporter import generate_report
from tests.core.test_registry_resolver import _make_resolver, _read_jsonl, _write_jsonl
from tests.conftest import read_results, dep_names, dep_map
import src.backend.services.python_parser.service as py_srv
from src.backend.services.python_parser.service import PythonParserService


# ─── Orchestrator ─────────────────────────────────────────────────────────────

def test_every_parser_key_maps_to_a_registered_service():
    import src.backend.core.orchestrator  # noqa: F401  (triggers registration)
    for key, service_name in PARSER_SERVICES.items():
        assert ServiceRegistry.get_service(service_name) is not None, key


def test_har_urls_do_not_crash_and_are_counted(tmp_path):
    path_file = tmp_path / "paths.txt"
    path_file.write_text("https://x.test/capture.har\n")
    js = MagicMock()
    js.execute.return_value = {"success": True}
    counts = {}
    _run_parsing_phase(str(path_file), str(tmp_path / "r.jsonl"), {"js": js}, threading.Lock(),
                       {"extractor": {"max_workers": 2}}, counts.update, lambda *a: None,
                       lambda e: None, lambda: None)
    assert counts["har"] == 1
    assert js.execute.call_args.args[0]["type"] == "har"


def test_duplicate_urls_and_static_assets_are_not_downloaded(tmp_path):
    path_file = tmp_path / "paths.txt"
    path_file.write_text(
        "https://x.test/app.js\nhttps://x.test/app.js\nhttps://x.test/app.js#frag\n"
        "https://x.test/logo.png\nhttps://x.test/fonts/a.woff2\nhttps://x.test/style.css\n"
    )
    js = MagicMock()
    js.execute.return_value = {"success": True}
    _run_parsing_phase(str(path_file), str(tmp_path / "r.jsonl"), {"js": js}, threading.Lock(),
                       {"extractor": {"max_workers": 2}}, lambda c: None, lambda *a: None,
                       lambda e: None, lambda: None)
    assert js.execute.call_count == 1


def test_mode2_never_deletes_the_users_alive_file(tmp_path, mocker):
    user_file = tmp_path / "my_alive_hosts.txt"
    user_file.write_text("https://a.test\n")
    recon = MagicMock()
    recon.execute.return_value = {"success": True, "alive_file": str(user_file),
                                  "paths_file": str(tmp_path / "paths.txt")}
    registry = mocker.patch("src.backend.core.orchestrator.ServiceRegistry")
    registry.get_service.side_effect = lambda name: (lambda: recon) if name == "recon" else None
    mocker.patch("src.backend.core.orchestrator.find_root_files")
    run_pipeline("2", None, str(user_file), "1", str(tmp_path / "out.jsonl"), str(tmp_path),
                 {"enrichment": {"enabled": False}})
    assert user_file.exists()


def test_url_classification():
    assert classify_url("https://x.test/app.mjs") == ("js", "js")
    assert classify_url("https://x.test/app.js?v=3") == ("js", "js")
    assert classify_url("https://x.test/package.json?raw=1") == ("pkg", "js")
    assert classify_url("https://x.test/mypackage.json")[0] != "pkg"
    assert classify_url("https://docs.js.org/guide")[0] == "src"
    assert classify_url("https://x.test/requirements-dev.txt") == ("python", "python")
    assert classify_url("https://x.test/img/logo.svg") == (None, None)


# ─── Fetcher ──────────────────────────────────────────────────────────────────

def test_local_json_files_are_parsed(tmp_path, monkeypatch):
    import utils.fetcher as fetcher_mod
    from utils.fetcher import in_memory_fetch
    # Local file reads are disabled by default (only the CLI enables them) so an
    # API-driven scan can never make the scanner read its own disk.
    monkeypatch.setattr(fetcher_mod, "_allow_local_files", True)
    p = tmp_path / "package.json"
    p.write_text('{"dependencies": {"left-pad": "1.3.0"}}')
    assert in_memory_fetch(str(p), as_json=True) == {"dependencies": {"left-pad": "1.3.0"}}


def test_local_file_reads_refused_by_default(tmp_path):
    from utils.fetcher import in_memory_fetch
    p = tmp_path / "package.json"
    p.write_text('{"dependencies": {"left-pad": "1.3.0"}}')
    assert in_memory_fetch(str(p), as_json=True) is None


# ─── Python manifests ─────────────────────────────────────────────────────────

def _run_py(mocker, url, content, result_file, lock, base_config):
    svc = PythonParserService()
    svc.initialize(base_config)
    try:
        mocker.patch.object(py_srv, "in_memory_fetch", return_value=content)
        return svc.execute({"url": url, "result_file": str(result_file), "file_lock": lock})
    finally:
        svc.cleanup()


def test_requirements_options_are_not_packages_and_extra_index_is_flagged(mocker, result_file, lock, base_config):
    content = (
        "--extra-index-url https://pypi.internal.example/simple\n"
        "-r base.txt\n-e git+https://git.example/x.git#egg=x\n"
        "internal-billing==1.2.0 --hash=sha256:abc\n"
        "pkg @ https://example.com/pkg.whl\n"
    )
    _run_py(mocker, "http://x/requirements.txt", content, result_file, lock, base_config)
    rows = read_results(result_file)
    assert dep_map(rows) == {"internal-billing": "==1.2.0"}
    assert "PIP_EXTRA_INDEX_URL" in rows[0]["evidence"]


def test_pyproject_extras_dots_and_poetry_tables(mocker, result_file, lock, base_config):
    content = (
        '[project]\ndependencies = ["requests[socks] >= 2.0", "zope.interface", "uvicorn ; python_version>\'3.8\'"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nacme-core = {version = "^1.0", source = "internal"}\n'
        'local-lib = {path = "../lib"}\n'
    )
    _run_py(mocker, "http://x/pyproject.toml", content, result_file, lock, base_config)
    assert dep_names(read_results(result_file)) == {"requests", "zope.interface", "uvicorn", "acme-core"}


def test_conda_only_pip_section_is_reported(mocker, result_file, lock, base_config):
    content = "name: env\ndependencies:\n  - numpy=1.24\n  - cudatoolkit\n  - pip:\n    - internal-sdk==0.3\n"
    _run_py(mocker, "http://x/environment.yml", content, result_file, lock, base_config)
    assert dep_names(read_results(result_file)) == {"internal-sdk"}


def test_relative_python_imports_are_local(mocker, result_file, lock, base_config):
    code = "from . import views\nfrom .utils import helper\nfrom ..models import User\nimport requests\n"
    _run_py(mocker, "http://x/app.py", code, result_file, lock, base_config)
    assert dep_names(read_results(result_file)) == {"requests"}


# ─── Registry triage ──────────────────────────────────────────────────────────

@patch("src.backend.core.registry_resolver.registry_check", return_value=False)
def test_weak_evidence_and_unregistrable_names_are_not_takeovers(mock_check, tmp_path):
    rf = tmp_path / "r.jsonl"
    _write_jsonl(rf, [
        {"type": "js", "filename": "a.js", "dependency": "mywidget", "version": "1.0.0", "evidence": ["LICENSE"]},
        {"type": "js", "filename": "a.js", "dependency": "MyAlias", "version": "", "evidence": ["IMPORT"]},
        {"type": "python_package", "filename": "a.py", "dependency": "helpers", "version": "", "evidence": ["IMPORT"]},
        {"type": "js", "filename": "a.js", "dependency": "billing-sdk", "version": "", "evidence": ["IMPORT"]},
    ])
    _make_resolver(tmp_path).enrich(str(rf))
    risk = {e["dependency"]: e["confusionRisk"] for e in _read_jsonl(rf)}
    assert risk == {
        "mywidget": "NOT_FOUND_WEAK_EVIDENCE",
        "MyAlias": "STDLIB_OR_LOCAL",
        "helpers": "NOT_FOUND_WEAK_EVIDENCE",
        "billing-sdk": "UNCLAIMED_PUBLIC",
    }
    assert (tmp_path / "private.jsonl").read_text() == "a.js | billing-sdk\n"


@patch("src.backend.core.registry_resolver.registry_check", return_value=True)
def test_subpaths_collapse_and_manifest_stdlib_names_are_looked_up(mock_check, tmp_path):
    rf = tmp_path / "r.jsonl"
    _write_jsonl(rf, [
        {"type": "js", "filename": "a.js", "dependency": "lodash/fp", "version": ""},
        {"type": "js", "filename": "b.js", "dependency": "lodash", "version": ""},
        {"type": "package_json", "filename": "package.json", "dependency": "events", "version": "^3.0.0",
         "evidence": ["PACKAGE_JSON"]},
    ])
    _make_resolver(tmp_path).enrich(str(rf))
    urls = sorted(c.args[0] for c in mock_check.call_args_list)
    assert urls == ["https://registry.npmjs.org/events", "https://registry.npmjs.org/lodash"]
    assert all(e["isPublic"] is True for e in _read_jsonl(rf))


# ─── Reporter ────────────────────────────────────────────────────────────────

def test_reporter_preserves_composer_and_maven_coordinates_and_skips_stdlib(tmp_path):
    rf = tmp_path / "r.jsonl"
    _write_jsonl(rf, [
        {"type": "php_package", "filename": "composer.json", "dependency": "symfony/console", "version": "6", "isPublic": True},
        {"type": "php_package", "filename": "composer.json", "dependency": "symfony/http-kernel", "version": "6", "isPublic": True},
        {"type": "java_package", "filename": "pom.xml", "dependency": "org.springframework:spring-core", "version": "6", "isPublic": True},
        {"type": "python_package", "filename": "a.py", "dependency": "os", "isPublic": False, "confusionRisk": "STDLIB_OR_LOCAL"},
        {"type": "js", "filename": "a.js", "dependency": "ws", "isPublic": False, "confusionRisk": "UNCLAIMED_PUBLIC"},
    ])
    generate_report(str(tmp_path), str(rf))
    data = json.loads((tmp_path / "scan_result.json").read_text())
    assert {e["dependency"] for e in data["php_packages"]} == {"symfony/console", "symfony/http-kernel"}
    assert data["java_packages"][0]["dependency"] == "org.springframework:spring-core"
    private = json.loads((tmp_path / "private.json").read_text())
    assert private == [{"endpoint": "a.js", "package": "ws"}]


# ─── Second-pass audit regressions ────────────────────────────────────────────

def test_target_guard_blocks_cgnat_and_alibaba_imds(monkeypatch):
    from utils.target_guard import BlockedTarget, check_host
    monkeypatch.setenv("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "false")
    with patch("utils.target_guard.resolve_all", return_value={"100.100.100.200"}):
        try:
            check_host("imds.example.com")
            raise AssertionError("expected BlockedTarget for 100.100.100.200")
        except BlockedTarget:
            pass
    with patch("utils.target_guard.resolve_all", return_value={"::ffff:100.64.0.1"}):
        try:
            check_host("cgnat6.example.com")
            raise AssertionError("expected BlockedTarget for ::ffff:100.64.0.1")
        except BlockedTarget:
            pass


@patch("src.backend.core.registry_resolver.registry_check", return_value=False)
def test_weak_evidence_cache_does_not_downgrade_later_manifest_finding(mock_check, tmp_path):
    rf1 = tmp_path / "r1.jsonl"
    _write_jsonl(rf1, [
        {"type": "js", "filename": "a.js", "dependency": "acme-internal", "version": "1.0.0", "evidence": ["LICENSE"]},
    ])
    _make_resolver(tmp_path).enrich(str(rf1))
    assert _read_jsonl(rf1)[0]["confusionRisk"] == "NOT_FOUND_WEAK_EVIDENCE"

    rf2 = tmp_path / "r2.jsonl"
    _write_jsonl(rf2, [
        {"type": "package_json", "filename": "package.json", "dependency": "acme-internal", "version": "1.0.0",
         "evidence": ["PACKAGE_JSON"]},
    ])
    _make_resolver(tmp_path).enrich(str(rf2))
    assert _read_jsonl(rf2)[0]["confusionRisk"] == "UNCLAIMED_PUBLIC"


@patch("src.backend.core.registry_resolver.registry_get_json")
def test_wordpress_plugin_and_theme_do_not_collide_in_cache(mock_get_json, tmp_path):
    def _fake_wp(url, timeout=10):
        if "/plugins/" in url:
            return 404, {"error": "Plugin not found."}
        return 200, {"name": "Astra", "slug": "astra"}

    mock_get_json.side_effect = _fake_wp
    rf = tmp_path / "wp.jsonl"
    _write_jsonl(rf, [
        {"type": "wp_theme", "filename": "style.css", "dependency": "astra", "version": "4.0"},
        {"type": "wp_plugin", "filename": "readme.txt", "dependency": "astra", "version": "1.0"},
    ])
    _make_resolver(tmp_path).enrich(str(rf))
    by_type = {e["type"]: e["isPublic"] for e in _read_jsonl(rf)}
    assert by_type == {"wp_theme": True, "wp_plugin": False}


def test_recon_service_forwards_budget_and_continues_when_katana_empty(tmp_path, mocker):
    from src.backend.core.discovery_budget import DiscoveryBudget
    from src.backend.services.recon.service import ReconService

    budget = DiscoveryBudget(max_hosts=5)
    find_subs = mocker.patch("src.backend.services.recon.service.find_alive_subdomains", return_value=3)
    enum_paths = mocker.patch("src.backend.services.recon.service.enumerate_paths", return_value=0)

    svc = ReconService()
    svc.initialize({})
    res = svc.execute({
        "mode": "1",
        "target": "example.com",
        "alive_file": str(tmp_path / "alive.txt"),
        "paths_file": str(tmp_path / "paths.txt"),
        "budget": budget,
    })
    assert res["success"] is True
    assert find_subs.call_args.kwargs["budget"] is budget
    assert enum_paths.call_args.kwargs["budget"] is budget
