import json
import threading
from concurrent.futures import ThreadPoolExecutor

import requests

from src.backend.core.failure_tracker import FailureTracker
from src.backend.core.orchestrator import run_pipeline
from utils.fetcher import in_memory_fetch


def test_tracks_http_download_and_parse_success(mocker):
    response = mocker.MagicMock()
    response.status_code = 200
    response.text = "manifest"
    response.raw.retries.history = [object()]
    mocker.patch("utils.fetcher.session.get", return_value=response)
    tracker = FailureTracker()

    with tracker.capture("https://example.test/requirements.txt"):
        assert in_memory_fetch("https://example.test/requirements.txt") == "manifest"
        tracker.record_parse("https://example.test/requirements.txt", success=True)

    assert tracker.records() == [{
        "url": "https://example.test/requirements.txt",
        "http_status": 200,
        "error": None,
        "retry_count": 1,
        "download_status": "success",
        "parse_status": "success",
    }]
    assert tracker.failures() == []


def test_tracks_http_failure_and_writes_failure_jsonl(mocker, tmp_path):
    response = mocker.MagicMock()
    response.status_code = 404
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 Not Found", response=response
    )
    mocker.patch("utils.fetcher.session.get", return_value=response)
    tracker = FailureTracker()
    url = "https://example.test/missing.json"

    with tracker.capture(url):
        assert in_memory_fetch(url, as_json=True, silent=True) is None
        tracker.record_parse(url, success=True)

    path = tmp_path / "failures.jsonl"
    assert tracker.write_jsonl(str(path)) == 1
    failure = json.loads(path.read_text())
    assert failure["url"] == url
    assert failure["http_status"] == 404
    assert failure["download_status"] == "failed"
    assert failure["parse_status"] == "failed"
    assert "404 Not Found" in failure["error"]


def test_tracks_parser_error_without_download_observation():
    tracker = FailureTracker()
    url = "https://example.test/source.js"

    with tracker.capture(url):
        tracker.record_parse(url, success=False, error="Parser crashed")

    failure = tracker.failures()[0]
    assert failure["download_status"] == "not_observed"
    assert failure["parse_status"] == "failed"
    assert failure["error"] == "Parser crashed"


def test_empty_failure_log_clears_stale_file(tmp_path):
    path = tmp_path / "failures.jsonl"
    path.write_text('{"old": true}\n')

    assert FailureTracker().write_jsonl(str(path)) == 0
    assert path.read_text() == ""


def test_tracker_isolates_concurrent_task_contexts():
    tracker = FailureTracker()
    barrier = threading.Barrier(2)

    def record(url, status):
        with tracker.capture(url):
            barrier.wait(timeout=5)
            tracker.record_download(url, status=status)
            tracker.record_parse(url, success=True)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(record, "https://example.test/a", 200),
            executor.submit(record, "https://example.test/b", 204),
        ]
        for future in futures:
            future.result(timeout=10)

    records = {record["url"]: record for record in tracker.records()}
    assert records["https://example.test/a"]["http_status"] == 200
    assert records["https://example.test/b"]["http_status"] == 204
    assert all(record["parse_status"] == "success" for record in records.values())
    assert tracker.failures() == []


def test_capture_resets_active_context_after_exception():
    tracker = FailureTracker()
    failed_url = "https://example.test/failing.js"

    try:
        with tracker.capture(failed_url):
            raise RuntimeError("unexpected parser crash")
    except RuntimeError:
        pass

    tracker.record_download(failed_url, status=200)
    record = tracker.records()[0]
    assert record["error"] is None
    assert record["download_status"] == "not_started"
    assert record["parse_status"] == "not_run"


def test_run_pipeline_persists_threaded_fetch_failures(mocker, tmp_path):
    from unittest.mock import MagicMock

    ok_response = mocker.MagicMock()
    ok_response.status_code = 200
    ok_response.text = "source"
    missing_response = mocker.MagicMock()
    missing_response.status_code = 404
    missing_response.raise_for_status.side_effect = requests.HTTPError(
        "404 Not Found", response=missing_response
    )

    def get_response(url, **kwargs):
        return missing_response if url.endswith("/missing.js") else ok_response

    mocker.patch("utils.fetcher.session.get", side_effect=get_response)

    class DummyRecon:
        def initialize(self, config):
            pass

        def cleanup(self):
            pass

    class DummyParser:
        def initialize(self, config):
            pass

        def execute(self, payload):
            in_memory_fetch(payload["url"], silent=True)
            return {"success": True}

        def cleanup(self):
            pass

    def get_service(name):
        if name == "recon":
            return DummyRecon
        if name == "js_parser":
            return DummyParser
        return None

    mocker.patch(
        "src.backend.core.orchestrator.ServiceRegistry.get_service",
        side_effect=get_service,
    )
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "https://example.test/ok.js\nhttps://example.test/missing.js\n"
    )
    config = {
        "extractor": {
            "enabled_services": ["js"],
            "max_workers": 2,
        },
        "enrichment": {"enabled": False},
    }

    run_pipeline(
        "3", None, str(target_file), "test-run",
        str(tmp_path / "results.jsonl"), str(tmp_path), config,
    )

    failure_path = tmp_path / "failures.jsonl"
    failures = [json.loads(line) for line in failure_path.read_text().splitlines()]
    assert failures == [{
        "url": "https://example.test/missing.js",
        "http_status": 404,
        "error": "404 Not Found",
        "retry_count": 0,
        "download_status": "failed",
        "parse_status": "failed",
    }]
