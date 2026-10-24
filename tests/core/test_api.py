"""Tests for the HTTP API (src/backend/api). Scan processes are replaced by fakes;
the background supervisor thread is never started — tests call its pieces
(`_dispatch_pending`, `_check_running_scans`) directly instead of waiting on a timer.
"""
import json
import os
import time

import pytest
from fastapi.testclient import TestClient

from src.backend.api import app as api_app
from src.backend import database
from src.backend.api import store


def _repo():
    return database.get_repository()


class _InstantCompleteProcess:
    """A scan process that finishes the instant it's started — for tests that
    only care about the lifecycle, not about queueing/concurrency timing."""

    def __init__(self, target, args, name=None):
        self.scan_id = args[0]
        self.pid = None

    def start(self):
        events = store.EventWriter(self.scan_id)
        _repo().update(self.scan_id, state="running")
        events.emit("status", state="running")
        events.emit("phase", name="parsing")
        directory = store.scan_dir(self.scan_id)
        with open(f"{directory}/scan_result.json", "w") as f:
            json.dump({"js_files": [{"dependency": "billing-sdk", "isPublic": False,
                                     "classification": "UNCLAIMED_PUBLIC", "riskTier": "HIGH"}]}, f)
        with open(f"{directory}/private.json", "w") as f:
            json.dump([{"endpoint": "https://t/app.js", "package": "billing-sdk"}], f)
        with open(f"{directory}/findings_index.json", "w") as f:
            json.dump([{"dependency": "billing-sdk", "riskTier": "HIGH", "classification": "UNCLAIMED_PUBLIC"},
                      {"dependency": "react", "riskTier": "LOW", "classification": "PUBLIC"}], f)
        with open(f"{directory}/failures.jsonl", "w") as f:
            f.write(json.dumps({"url": "https://t/broken.js", "error": "timeout"}) + "\n")
        _repo().replace_findings(self.scan_id, [
            {"dependency": "billing-sdk", "riskTier": "HIGH", "classification": "UNCLAIMED_PUBLIC", "riskScore": 75},
            {"dependency": "react", "riskTier": "LOW", "classification": "PUBLIC", "riskScore": 0}])
        _repo().update(self.scan_id, state="completed", finished_at=time.time(),
                       summary={"takeover_risks": 1})
        events.emit("status", state="completed")

    def is_alive(self):
        return False

    def join(self, timeout=None):
        pass


class _BlockingProcess:
    """A scan process that stays "running" until the test calls .finish() —
    for tests of queueing, concurrency limits, and stall detection."""

    _all = []

    def __init__(self, target, args, name=None):
        self.scan_id = args[0]
        self.pid = 999000 + len(_BlockingProcess._all)  # fake; never actually signalled in tests
        self._alive = True
        _BlockingProcess._all.append(self)

    def start(self):
        _repo().update(self.scan_id, state="running", pid=self.pid, started_at=time.time(),
                       progress={"updated_at": time.time()})

    def is_alive(self):
        return self._alive

    def join(self, timeout=None):
        pass

    def finish(self):
        self._alive = False
        _repo().update(self.scan_id, state="completed", finished_at=time.time(), summary={})


@pytest.fixture(autouse=True)
def _reset_blocking_processes():
    _BlockingProcess._all = []
    yield
    _BlockingProcess._all = []


@pytest.fixture(autouse=True)
def _fresh_database(tmp_path, monkeypatch):
    monkeypatch.delenv("MODULE_FINDER_DATABASE_URL", raising=False)
    database.configure(f"sqlite:///{tmp_path / 'scanner.db'}")
    yield
    database.get_repository().dispose()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SCANS_DIR", str(tmp_path))
    monkeypatch.setattr(api_app._mp, "Process", _InstantCompleteProcess)
    monkeypatch.setattr(api_app, "API_KEY", None)
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 2)
    monkeypatch.setattr(api_app, "MAX_QUEUED_SCANS", 200)
    with api_app._processes_lock:
        api_app._processes.clear()
    return TestClient(api_app.app)


@pytest.fixture
def blocking_client(tmp_path, monkeypatch):
    """Like `client`, but scans stay "running" until the test ends them."""
    monkeypatch.setattr(store, "SCANS_DIR", str(tmp_path))
    monkeypatch.setattr(api_app._mp, "Process", _BlockingProcess)
    monkeypatch.setattr(api_app, "API_KEY", None)
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 2)
    monkeypatch.setattr(api_app, "MAX_QUEUED_SCANS", 200)
    with api_app._processes_lock:
        api_app._processes.clear()
    return TestClient(api_app.app)


def _urls_body(**extra):
    return {"mode": "urls", "targets": ["https://t.example/app.js"], **extra}


# ── Basic lifecycle ─────────────────────────────────────────────────────────

def test_scan_lifecycle_status_events_and_results(client):
    resp = client.post("/scans", json=_urls_body())
    assert resp.status_code == 202
    body = resp.json()
    assert body["api_version"] == 2
    scan_id = body["id"]

    status = client.get(f"/scans/{scan_id}").json()
    assert status["state"] == "completed"
    assert status["api_version"] == 2

    listed = client.get("/scans").json()
    assert isinstance(listed, list)  # bare array — never wrapped with api_version
    assert [s["id"] for s in listed] == [scan_id]

    with client.stream("GET", f"/scans/{scan_id}/events") as stream:
        body = "".join(stream.iter_text())
    events = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]
    assert [e["type"] for e in events] == ["status", "phase", "status"]
    assert "id: 3" in body

    # Resuming with Last-Event-ID only replays newer events
    with client.stream("GET", f"/scans/{scan_id}/events", headers={"Last-Event-ID": "2"}) as stream:
        resumed = [line for line in "".join(stream.iter_text()).splitlines() if line.startswith("data: ")]
    assert len(resumed) == 1

    results = client.get(f"/scans/{scan_id}/results").json()
    assert results["summary"] == {"takeover_risks": 1}
    assert results["private_packages"] == [{"endpoint": "https://t/app.js", "package": "billing-sdk"}]
    assert results["findings"]["js_files"][0]["dependency"] == "billing-sdk"


@pytest.mark.parametrize("body", [
    {"mode": "domain", "target": "not a domain"},
    {"mode": "domain"},
    {"mode": "urls", "targets": []},
    {"mode": "urls", "targets": ["ftp://x/y"]},
    {"mode": "alive_hosts", "targets": ["a.example; rm -rf /"]},
    {"mode": "urls", "targets": ["https://x/a.js"], "parsers": ["ruby"]},
])
def test_invalid_requests_are_rejected(client, body):
    assert client.post("/scans", json=body).status_code == 422


def test_unknown_or_malformed_scan_ids_are_404(client):
    assert client.get("/scans/" + "0" * 32).status_code == 404
    assert client.get("/scans/../../etc").status_code == 404


def test_results_unavailable_until_completed(client, tmp_path):
    scan_id = "a" * 32
    _repo().create_scan(scan_id, "urls", {})
    _repo().update(scan_id, state="failed", error="boom")
    assert client.get(f"/scans/{scan_id}/results").status_code == 409


def test_api_key_required_when_configured(client, monkeypatch):
    monkeypatch.setattr(api_app, "API_KEY", "s3cret")
    assert client.get("/scans").status_code == 401
    assert client.get("/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/scans", headers={"X-API-Key": "s3cret"}).status_code == 200


# ── Queue / concurrency (change 6) ───────────────────────────────────────────

def test_queue_respects_max_concurrent_scans_and_reports_position(blocking_client, monkeypatch):
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 2)
    ids = [blocking_client.post("/scans", json=_urls_body()).json()["id"] for _ in range(5)]

    states = {sid: blocking_client.get(f"/scans/{sid}").json() for sid in ids}
    running = [sid for sid, s in states.items() if s["state"] == "running"]
    queued = [sid for sid, s in states.items() if s["state"] == "queued"]
    assert len(running) == 2
    assert len(queued) == 3
    assert [states[sid]["queue_position"] for sid in queued] == [1, 2, 3]

    # Finishing one running scan frees a slot for the next tick to fill.
    with api_app._processes_lock:
        running_procs = [p for p in api_app._processes.values() if p.scan_id == running[0]]
    running_procs[0].finish()
    api_app._dispatch_pending()

    assert blocking_client.get(f"/scans/{running[0]}").json()["state"] == "completed"
    assert blocking_client.get(f"/scans/{queued[0]}").json()["state"] == "running"


def test_queue_full_returns_429(blocking_client, monkeypatch):
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 1)
    monkeypatch.setattr(api_app, "MAX_QUEUED_SCANS", 1)
    assert blocking_client.post("/scans", json=_urls_body()).status_code == 202  # runs
    assert blocking_client.post("/scans", json=_urls_body()).status_code == 202  # queued (1/1)
    assert blocking_client.post("/scans", json=_urls_body()).status_code == 429  # queue full


def test_cancel_queued_scan_marks_cancelled_without_a_process(blocking_client, monkeypatch):
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 0)
    scan_id = blocking_client.post("/scans", json=_urls_body()).json()["id"]
    assert blocking_client.get(f"/scans/{scan_id}").json()["state"] == "queued"
    resp = blocking_client.delete(f"/scans/{scan_id}")
    assert resp.json()["state"] == "cancelled"


# ── Stall detection (change 4) ───────────────────────────────────────────────

def test_stalled_running_scan_is_stopped(blocking_client, monkeypatch):
    scan_id = blocking_client.post("/scans", json=_urls_body()).json()["id"]
    assert blocking_client.get(f"/scans/{scan_id}").json()["state"] == "running"

    # No real process to signal in this test — just verify the state transition.
    monkeypatch.setattr(api_app, "_terminate", lambda *a, **k: None)
    _repo().update(scan_id, progress={"updated_at": time.time() - 3600})
    api_app._check_running_scans(stall_minutes=30)

    status = blocking_client.get(f"/scans/{scan_id}").json()
    assert status["state"] == "failed"
    assert status["error_code"] == "stalled"


def test_scan_with_recent_progress_is_not_stalled(blocking_client):
    scan_id = blocking_client.post("/scans", json=_urls_body()).json()["id"]
    _repo().update(scan_id, progress={"updated_at": time.time()})
    api_app._check_running_scans(stall_minutes=30)
    assert blocking_client.get(f"/scans/{scan_id}").json()["state"] == "running"


def test_dead_process_is_reconciled_as_failed(blocking_client):
    scan_id = blocking_client.post("/scans", json=_urls_body()).json()["id"]
    with api_app._processes_lock:
        proc = next(p for p in api_app._processes.values() if p.scan_id == scan_id)
    proc._alive = False  # simulate a crash without going through finish()

    status = blocking_client.get(f"/scans/{scan_id}").json()
    assert status["state"] == "failed"
    assert status["error_code"] == "process_died"


# ── Findings / failures pagination (change 10) ───────────────────────────────

def test_findings_pagination_filtering_and_facets(client):
    scan_id = client.post("/scans", json=_urls_body()).json()["id"]

    all_findings = client.get(f"/scans/{scan_id}/findings").json()
    assert all_findings["total"] == 2
    assert all_findings["facets"]["tier"] == {"HIGH": 1, "LOW": 1}

    high_only = client.get(f"/scans/{scan_id}/findings", params={"tier": "HIGH"}).json()
    assert high_only["total"] == 1
    assert high_only["items"][0]["dependency"] == "billing-sdk"

    searched = client.get(f"/scans/{scan_id}/findings", params={"q": "react"}).json()
    assert searched["total"] == 1
    assert searched["items"][0]["dependency"] == "react"


def test_failures_pagination(client):
    scan_id = client.post("/scans", json=_urls_body()).json()["id"]
    failures = client.get(f"/scans/{scan_id}/failures").json()
    assert failures["total"] == 1
    assert failures["items"][0]["url"] == "https://t/broken.js"


# ── Retention / delete (change 11) ───────────────────────────────────────────

def test_delete_scan_data_requires_a_finished_scan(blocking_client):
    scan_id = blocking_client.post("/scans", json=_urls_body()).json()["id"]
    assert blocking_client.delete(f"/scans/{scan_id}/data").status_code == 409


def test_delete_scan_data_removes_files(client):
    scan_id = client.post("/scans", json=_urls_body()).json()["id"]
    assert client.delete(f"/scans/{scan_id}/data").status_code == 204
    assert not os.path.isdir(store.scan_dir(scan_id))
    assert client.get(f"/scans/{scan_id}").status_code == 404


def test_retention_sweep_deletes_only_old_finished_scans(client, monkeypatch):
    scan_id = client.post("/scans", json=_urls_body()).json()["id"]
    _repo().update(scan_id, finished_at=time.time() - 40 * 86400)
    removed = api_app._sweep_retention(30)
    assert removed == 1
    assert not os.path.isdir(store.scan_dir(scan_id))


# ── client_ref idempotency (change 14) ───────────────────────────────────────

def test_duplicate_client_ref_returns_the_original_scan(client):
    first = client.post("/scans", json=_urls_body(client_ref="req-42")).json()
    second = client.post("/scans", json=_urls_body(client_ref="req-42")).json()
    assert first["id"] == second["id"]


# ── profile / priority / max_hours fields ────────────────────────────────────

def test_profile_and_priority_accepted(client):
    resp = client.post("/scans", json=_urls_body(profile="lean", priority=5, max_hours=2))
    assert resp.status_code == 202


# ── Health (change 13) ───────────────────────────────────────────────────────

def test_health_endpoint(client):
    body = client.get("/health").json()
    assert body["ok"] is True
    assert body["max_scans"] == 2
    assert set(body["tools"]) == {"subfinder", "httpx-toolkit", "katana", "node", "php", "java"}


# ── GET /scans filters (change 7) ────────────────────────────────────────────

def test_list_scans_filters_by_ids_and_state(client):
    a = client.post("/scans", json=_urls_body()).json()["id"]
    b = client.post("/scans", json=_urls_body()).json()["id"]

    by_ids = client.get("/scans", params={"ids": f"{a},{'0' * 32}"}).json()
    assert [s["id"] for s in by_ids] == [a]

    by_state = client.get("/scans", params={"state": "completed"}).json()
    assert {s["id"] for s in by_state} == {a, b}


# ── error_code on validation errors (change 9, change 2 item 1) ─────────────

def test_422_errors_carry_a_machine_readable_code(client):
    body = client.post("/scans", json={"mode": "urls", "targets": ["https://x/a.js"], "parsers": ["ruby"]}).json()
    assert body["detail"][0]["code"] == "unknown_parser"


def test_target_resolving_to_a_private_address_is_rejected(client, monkeypatch):
    monkeypatch.setenv("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "false")
    resp = client.post("/scans", json={"mode": "urls", "targets": ["http://127.0.0.1/app.js"]})
    assert resp.status_code == 422
    assert resp.json()["detail"][0]["code"] == "target_not_allowed"
