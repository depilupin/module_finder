"""Minimal HTTP API for Module Finder.

    POST   /scans                  start a scan
    GET    /scans                  list scans
    GET    /scans/{id}             scan status + summary
    GET    /scans/{id}/events      live progress (Server-Sent Events)
    GET    /scans/{id}/results     scan results (when finished)
    DELETE /scans/{id}             cancel a running scan

Run:  uv run module-finder-api        (listens on 0.0.0.0:8000)
Auth: set MODULE_FINDER_API_KEY and send it as the X-API-Key header.
"""

import asyncio
import json
import multiprocessing
import os
import re
import secrets
import signal
import time
import uuid
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, model_validator

from src.backend.api import store, worker

MAX_CONCURRENT_SCANS = int(os.environ.get("MODULE_FINDER_MAX_SCANS", "2"))
API_KEY = os.environ.get("MODULE_FINDER_API_KEY")
PARSERS = {"js", "php", "python", "java", "wp"}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_URL_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.I)
_HOST_RE = re.compile(r"^(?:https?://)?[a-z0-9.-]+(?::\d{1,5})?/?$", re.I)

_mp = multiprocessing.get_context("spawn")  # fresh interpreter per scan: no shared globals
_processes: dict[str, multiprocessing.Process] = {}


def require_api_key(x_api_key: str | None = Header(default=None)):
    if API_KEY and not (x_api_key and secrets.compare_digest(x_api_key, API_KEY)):
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")


app = FastAPI(title="Module Finder API", version="1.0", dependencies=[Depends(require_api_key)])


class ScanRequest(BaseModel):
    mode: Literal["domain", "alive_hosts", "urls"] = Field(
        description="domain: full recon of a root domain; alive_hosts: crawl given hosts; urls: parse given URLs only")
    target: str | None = Field(default=None, description="Root domain (mode=domain)")
    targets: list[str] | None = Field(default=None, max_length=10000, description="Hosts or URLs (other modes)")
    parsers: list[str] | None = Field(default=None, description=f"Subset of {sorted(PARSERS)}; default all")

    @model_validator(mode="after")
    def _check(self):
        if self.mode == "domain":
            if not self.target or not _DOMAIN_RE.match(self.target.strip()):
                raise ValueError("mode=domain requires a valid 'target' domain, e.g. example.com")
            self.target = self.target.strip().lower()
        else:
            items = [t.strip() for t in (self.targets or []) if t and t.strip()]
            if not items:
                raise ValueError(f"mode={self.mode} requires a non-empty 'targets' list")
            pattern = _URL_RE if self.mode == "urls" else _HOST_RE
            bad = [t for t in items if not pattern.match(t)]
            if bad:
                raise ValueError(f"invalid targets: {bad[:5]}")
            self.targets = items
        if self.parsers is not None:
            unknown = set(self.parsers) - PARSERS
            if unknown:
                raise ValueError(f"unknown parsers: {sorted(unknown)}")
        return self


def _status_or_404(scan_id):
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
        raise HTTPException(status_code=404, detail="scan not found")
    status = store.read_status(scan_id)
    if status is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return status


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (OSError, TypeError):
        return False


def _reconcile(scan_id, status):
    """Mark scans whose process vanished (crash, API restart) as failed."""
    if status.get("state") in ("queued", "running"):
        proc = _processes.get(scan_id)
        alive = proc.is_alive() if proc else _pid_alive(status.get("pid"))
        if not alive and time.time() - status.get("created_at", 0) > 5:
            status = store.write_status(scan_id, state="failed", error="scan process exited unexpectedly")
    return status


def _running_count():
    for scan_id, proc in list(_processes.items()):
        if not proc.is_alive():
            proc.join(timeout=0)
            del _processes[scan_id]
    return len(_processes)


@app.post("/scans", status_code=202)
def create_scan(req: ScanRequest):
    if _running_count() >= MAX_CONCURRENT_SCANS:
        raise HTTPException(status_code=429, detail=f"{MAX_CONCURRENT_SCANS} scans already running; try again later")
    scan_id = uuid.uuid4().hex
    worker.write_request(scan_id, req.model_dump())
    status = store.write_status(scan_id, id=scan_id, state="queued", mode=req.mode, created_at=time.time())
    proc = _mp.Process(target=worker.run_scan, args=(scan_id,), name=f"scan-{scan_id[:8]}")
    proc.start()
    _processes[scan_id] = proc
    return status


@app.get("/scans")
def list_scans(limit: int = Query(50, ge=1, le=500)):
    return [_reconcile(sid, store.read_status(sid) or {}) for sid in store.list_scan_ids()[:limit]]


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    return _reconcile(scan_id, _status_or_404(scan_id))


@app.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, last_event_id: int | None = Header(default=None)):
    """Server-Sent Events: replays past events, then streams new ones until the scan ends.

    Reconnecting clients resume automatically via the Last-Event-ID header.
    """
    _status_or_404(scan_id)

    async def stream():
        seq = last_event_id or 0
        idle = 0.0
        while True:
            events = store.read_events(scan_id, seq)
            for event in events:
                seq = event["seq"]
                yield f"id: {seq}\nevent: {event['type']}\ndata: {json.dumps(event)}\n\n"
            status = _reconcile(scan_id, store.read_status(scan_id) or {})
            if not events and status.get("state") in store.TERMINAL_STATES:
                return
            idle = 0.0 if events else idle + 0.5
            if idle >= 15:
                yield ": keepalive\n\n"
                idle = 0.0
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/scans/{scan_id}/results")
def scan_results(scan_id: str):
    status = _reconcile(scan_id, _status_or_404(scan_id))
    if status.get("state") != "completed":
        raise HTTPException(status_code=409, detail=f"scan is {status.get('state')}; results are available once completed")
    directory = store.scan_dir(scan_id)
    return {
        "id": scan_id,
        "summary": status.get("summary"),
        "findings": store.read_json(os.path.join(directory, "scan_result.json"), {}),
        "private_packages": store.read_json(os.path.join(directory, "private.json"), []),
        "public_packages": store.read_json(os.path.join(directory, "public_packages.json"), []),
    }


@app.delete("/scans/{scan_id}")
def cancel_scan(scan_id: str):
    status = _reconcile(scan_id, _status_or_404(scan_id))
    if status.get("state") in store.TERMINAL_STATES:
        return status
    pid = (_processes.get(scan_id).pid if scan_id in _processes else None) or status.get("pid")
    if pid:
        try:
            # The scan process leads its own group: this also stops recon tools and parser daemons.
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            raise HTTPException(status_code=500, detail="cannot signal scan process")
    proc = _processes.get(scan_id)
    if proc:
        proc.join(timeout=15)
        if proc.is_alive():
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            store.write_status(scan_id, state="cancelled", finished_at=time.time())
    return store.read_status(scan_id)


def main():
    import uvicorn
    uvicorn.run(app, host=os.environ.get("MODULE_FINDER_API_HOST", "0.0.0.0"),
                port=int(os.environ.get("MODULE_FINDER_API_PORT", "8000")))
