"""Tests for the HTTP API (src/backend/api). The scan process is replaced by a fake."""
import json

import pytest
from fastapi.testclient import TestClient

from src.backend.api import app as api_app
from src.backend.api import store


class _FakeProcess:
    """Stands in for the scan process: records a finished scan synchronously."""

    def __init__(self, target, args, name=None):
        self.scan_id = args[0]
        self.pid = None

    def start(self):
        events = store.EventWriter(self.scan_id)
        store.write_status(self.scan_id, state="running")
        events.emit("status", state="running")
        events.emit("phase", name="Phase 4")
        directory = store.scan_dir(self.scan_id)
        with open(f"{directory}/scan_result.json", "w") as f:
            json.dump({"js_files": [{"dependency": "billing-sdk", "isPublic": False,
                                     "classification": "UNCLAIMED_PUBLIC"}]}, f)
        with open(f"{directory}/private.json", "w") as f:
            json.dump([{"endpoint": "https://t/app.js", "package": "billing-sdk"}], f)
        store.write_status(self.scan_id, state="completed", summary={"takeover_risks": 1})
        events.emit("status", state="completed")

    def is_alive(self):
        return False

    def join(self, timeout=None):
        pass


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "SCANS_DIR", str(tmp_path))
    monkeypatch.setattr(api_app._mp, "Process", _FakeProcess)
    monkeypatch.setattr(api_app, "API_KEY", None)
    api_app._processes.clear()
    return TestClient(api_app.app)


def test_scan_lifecycle_status_events_and_results(client):
    resp = client.post("/scans", json={"mode": "urls", "targets": ["https://t.example/app.js"]})
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    assert client.get(f"/scans/{scan_id}").json()["state"] == "completed"
    assert [s["id"] for s in client.get("/scans").json()] == [scan_id]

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
    (tmp_path / scan_id).mkdir()
    store.write_status(scan_id, id=scan_id, state="failed", error="boom")
    assert client.get(f"/scans/{scan_id}/results").status_code == 409


def test_concurrency_limit(client, monkeypatch):
    monkeypatch.setattr(api_app, "MAX_CONCURRENT_SCANS", 0)
    resp = client.post("/scans", json={"mode": "domain", "target": "example.com"})
    assert resp.status_code == 429


def test_api_key_required_when_configured(client, monkeypatch):
    monkeypatch.setattr(api_app, "API_KEY", "s3cret")
    assert client.get("/scans").status_code == 401
    assert client.get("/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/scans", headers={"X-API-Key": "s3cret"}).status_code == 200
