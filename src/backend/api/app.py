"""Minimal HTTP API for Module Finder.

    POST   /scans                  queue a scan
    GET    /scans                  list scans (optional ids=/state= filters)
    GET    /scans/{id}             scan status, progress and summary
    GET    /scans/{id}/events      live progress (Server-Sent Events)
    GET    /scans/{id}/results     full scan results (when finished)
    GET    /scans/{id}/findings    paginated/filtered findings (when finished)
    GET    /scans/{id}/failures    paginated list of files that failed to parse
    DELETE /scans/{id}             cancel a scan
    DELETE /scans/{id}/data        delete a finished scan's files
    GET    /health                 liveness, capacity and installed tools

Run:  uv run module-finder-api        (listens on 0.0.0.0:8001)
Auth: set MODULE_FINDER_API_KEY and send it as the X-API-Key header.

This process must run on Linux (Docker or WSL): scan isolation and cancellation
use os.setpgrp()/os.killpg(), which don't exist on Windows.
"""

import asyncio
import json
import logging
import multiprocessing
import os
import re
import secrets
import shutil
import signal
import sys
import threading
import time
import uuid
from typing import Literal

log = logging.getLogger("module_finder.api")

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from contextlib import asynccontextmanager
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, model_validator

from src.backend import database
from src.backend.api import store, worker
from utils import target_guard

API_VERSION = 2

MAX_CONCURRENT_SCANS = int(os.environ.get("MODULE_FINDER_MAX_SCANS", "2"))
MAX_QUEUED_SCANS = int(os.environ.get("MODULE_FINDER_MAX_QUEUED", "200"))
STALL_MINUTES = float(os.environ.get("MODULE_FINDER_STALL_MINUTES", "30"))
RETENTION_DAYS = float(os.environ.get("MODULE_FINDER_RETENTION_DAYS", "30"))
API_KEY = os.environ.get("MODULE_FINDER_API_KEY")
PARSERS = {"js", "php", "python", "java", "wp"}
PROFILES = {"standard", "lean"}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_URL_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.I)
_HOST_RE = re.compile(r"^(?:https?://)?[a-z0-9.-]+(?::\d{1,5})?/?$", re.I)

_mp = multiprocessing.get_context("spawn")  # fresh interpreter per scan: no shared globals
_processes: dict[str, multiprocessing.Process] = {}
_processes_lock = threading.Lock()


class ApiError(HTTPException):
    """An HTTPException carrying a machine-readable `code` alongside `detail`."""

    def __init__(self, status_code: int, detail: str, code: str | None = None):
        super().__init__(status_code=status_code, detail=detail)
        self.code = code


def require_api_key(x_api_key: str | None = Header(default=None)):
    if API_KEY and not (x_api_key and secrets.compare_digest(x_api_key, API_KEY)):
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    # `_supervisor` is defined further down this module; looked up here at call
    # time (after the module has fully loaded), not at function-definition time.
    database.get_repository()  # create tables / fail fast if the database is unreachable
    _installed_tools()  # warm the cache so the first /health isn't slow
    _supervisor.start()
    yield
    _supervisor.stop()


app = FastAPI(title="Module Finder API", version="1.0", dependencies=[Depends(require_api_key)], lifespan=_lifespan)


@app.middleware("http")
async def _log_requests(request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration = (time.perf_counter() - start) * 1000
    if request.url.path != "/health":
        if response.status_code >= 500:
            log.error("%s %s -> %s (%.1fms)", request.method, request.url.path, response.status_code, duration)
        elif response.status_code >= 400:
            log.warning("%s %s -> %s (%.1fms)", request.method, request.url.path, response.status_code, duration)
        else:
            log.info("%s %s -> %s (%.1fms)", request.method, request.url.path, response.status_code, duration)
    return response


# ── Response envelope: api_version on every JSON object response ────────────
# GET /scans returns a bare array (ScanStatus[], documented in REQ_RES.md) and
# keeps that shape unannotated — wrapping it would break existing clients.
# The SSE stream (text/event-stream) is untouched for the same reason.

@app.middleware("http")
async def _stamp_api_version(request, call_next):
    response = await call_next(request)
    content_type = response.headers.get("content-type", "")
    if not content_type.startswith("application/json"):
        return response
    body = b"".join([chunk async for chunk in response.body_iterator])
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if isinstance(data, dict):
        data["api_version"] = API_VERSION
        body = json.dumps(data).encode("utf-8")
    return Response(content=body, status_code=response.status_code,
                    media_type="application/json",
                    headers={k: v for k, v in response.headers.items()
                             if k.lower() not in ("content-length", "content-type")})


def _validation_error_code(err: dict) -> str | None:
    msg = str(err.get("msg", ""))
    if "target not allowed" in msg:
        return "target_not_allowed"
    if "requires a valid 'target' domain" in msg:
        return "invalid_domain"
    if "invalid targets:" in msg or "requires a non-empty 'targets' list" in msg:
        return "invalid_target"
    if "unknown parsers:" in msg:
        return "unknown_parser"
    if err.get("type") in ("too_long", "list_too_long", "string_too_long"):
        return "too_many_targets"
    return None


@app.exception_handler(RequestValidationError)
async def _validation_handler(request, exc: RequestValidationError):
    errors = []
    for err in exc.errors():
        entry = {"type": err.get("type"), "loc": list(err.get("loc", [])), "msg": err.get("msg")}
        code = _validation_error_code(err)
        if code:
            entry["code"] = code
        errors.append(entry)
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(ApiError)
async def _api_error_handler(request, exc: ApiError):
    content = {"detail": exc.detail}
    if exc.code:
        content["code"] = exc.code
    return JSONResponse(status_code=exc.status_code, content=content)


class ScanRequest(BaseModel):
    mode: Literal["domain", "alive_hosts", "urls"] = Field(
        description="domain: full recon of a root domain; alive_hosts: crawl given hosts; urls: parse given URLs only")
    target: str | None = Field(default=None, description="Root domain (mode=domain)")
    targets: list[str] | None = Field(default=None, max_length=10000, description="Hosts or URLs (other modes)")
    parsers: list[str] | None = Field(default=None, description=f"Subset of {sorted(PARSERS)}; default all")
    profile: Literal["standard", "lean"] | None = Field(
        default=None, description="Settings bundle; 'lean' trades speed for a much smaller footprint (see INFRA.md)")
    priority: int = Field(default=0, ge=0, le=9, description="Higher leaves the queue first")
    max_hours: float | None = Field(
        default=None, gt=0, le=24 * 14,
        description="Per-scan override of the safety cap (default MODULE_FINDER_MAX_SCAN_HOURS)")
    client_ref: str | None = Field(
        default=None, max_length=64,
        description="Caller-supplied idempotency key; retrying the same client_ref returns the original scan")

    @model_validator(mode="after")
    def _check(self):
        if self.mode == "domain":
            if not self.target or not _DOMAIN_RE.match(self.target.strip()):
                raise ValueError("mode=domain requires a valid 'target' domain, e.g. example.com")
            self.target = self.target.strip().lower()
            if not target_guard.is_allowed(self.target):
                raise ValueError(f"target not allowed (does not resolve to a public address): {self.target}")
        else:
            items = [t.strip() for t in (self.targets or []) if t and t.strip()]
            if not items:
                raise ValueError(f"mode={self.mode} requires a non-empty 'targets' list")
            pattern = _URL_RE if self.mode == "urls" else _HOST_RE
            bad_format = [t for t in items if not pattern.match(t)]
            if bad_format:
                raise ValueError(f"invalid targets: {bad_format[:5]}")
            blocked = [t for t in items if not target_guard.is_allowed(t)]
            if blocked:
                raise ValueError(f"target not allowed (does not resolve to a public address): {blocked[:5]}")
            self.targets = items
        if self.parsers is not None:
            unknown = set(self.parsers) - PARSERS
            if unknown:
                raise ValueError(f"unknown parsers: {sorted(unknown)}")
        return self


def _repo():
    return database.get_repository()


def _status_or_404(scan_id):
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
        raise HTTPException(status_code=404, detail="scan not found")
    status = _repo().get(scan_id)
    if status is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return status


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (OSError, TypeError):
        return False


def _is_running(scan_id, status):
    with _processes_lock:
        proc = _processes.get(scan_id)
    return proc.is_alive() if proc else _pid_alive(status.get("pid"))


def _reconcile(status):
    """Mark running scans whose process vanished (crash, API restart) as failed.
    Queued scans legitimately have no process yet, so they are never touched here
    — the dispatcher is what starts them."""
    if status.get("state") == "running" and not _is_running(status["id"], status):
        status = _repo().update(status["id"], state="failed", error="scan process exited unexpectedly",
                                error_code="process_died", finished_at=time.time())
    return status


def _public_statuses(statuses):
    """Reconcile each status and add queue_position to queued ones. The queue
    order is read once per call, however many scans are being returned."""
    statuses = [_reconcile(s) for s in statuses]
    if any(s.get("state") == "queued" for s in statuses):
        positions = {sid: i for i, sid in enumerate(_repo().queue_order(), start=1)}
        statuses = [{**s, "queue_position": positions.get(s["id"])} if s.get("state") == "queued" else s
                    for s in statuses]
    return statuses


def _public_status(status):
    return _public_statuses([status])[0]


def _running_count():
    with _processes_lock:
        for scan_id, proc in list(_processes.items()):
            if not proc.is_alive():
                proc.join(timeout=0)
                del _processes[scan_id]
        return len(_processes)


def _launch(scan_id):
    proc = _mp.Process(target=worker.run_scan, args=(scan_id,), name=f"scan-{scan_id[:8]}")
    proc.start()
    with _processes_lock:
        _processes[scan_id] = proc
    log.info("Spawned worker process pid=%s for scan %s", proc.pid, scan_id)


# Dispatch and the running-scan check both decide which scans are alive; holding
# one lock across them means the check never sees a scan between "claimed" and
# "process started" and mistakes it for a crashed one.
_lifecycle_lock = threading.Lock()


def _dispatch_pending():
    """Start queued scans into free capacity slots, highest priority then oldest.

    Each scan is claimed atomically in the database (queued -> running) before its
    process starts, so it can never be launched twice — even by a second dispatcher.
    """
    with _lifecycle_lock:
        running = _running_count()
        while running < MAX_CONCURRENT_SCANS:
            scan_id = _repo().claim_next_queued()
            if scan_id is None:
                break
            try:
                _launch(scan_id)
            except Exception as e:
                _repo().update(scan_id, state="failed", finished_at=time.time(), error_code="internal",
                               error="internal error; see server logs for details")
                from utils.logger import get_logger
                get_logger().error(f"Could not start scan {scan_id}: {e}")
                continue
            running += 1


def _terminate(scan_id, status, *, grace=15):
    """Signal a scan's whole process group and wait up to *grace* seconds."""
    with _processes_lock:
        proc = _processes.get(scan_id)
    pid = (proc.pid if proc else None) or status.get("pid")
    if pid:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            raise HTTPException(status_code=500, detail="cannot signal scan process")
    if proc:
        proc.join(timeout=grace)
        if proc.is_alive():
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.join(timeout=5)


def _check_running_scans(stall_minutes=None):
    """Reconcile running scans whose process vanished, and stop any that have
    made no progress for *stall_minutes*. Standalone (not just a thread method)
    so tests can call it directly instead of waiting on the background timer."""
    stall_minutes = STALL_MINUTES if stall_minutes is None else stall_minutes
    with _lifecycle_lock:
        now = time.time()
        for status in _repo().list_by_state("running"):
            scan_id = status["id"]
            if not _is_running(scan_id, status):
                _reconcile(status)
                continue
            last_progress = (status.get("progress") or {}).get("updated_at") or status.get("started_at") or now
            if stall_minutes > 0 and now - last_progress > stall_minutes * 60:
                _terminate(scan_id, status, grace=10)
                _repo().update(scan_id, state="failed", finished_at=time.time(),
                               error=f"no progress for over {stall_minutes:.0f} minutes", error_code="stalled")
                store.EventWriter(scan_id).emit("status", state="failed", error_code="stalled")


def _sweep_retention(retention_days=None):
    """Delete finished scans (rows, findings and files) older than retention_days."""
    retention_days = RETENTION_DAYS if retention_days is None else retention_days
    if not retention_days or retention_days <= 0:
        return 0
    removed = 0
    for scan_id in _repo().finished_before(time.time() - retention_days * 86400):
        _repo().delete_scan(scan_id)
        store.delete_scan_files(scan_id)
        removed += 1
    return removed


# ── Background supervisor: runs the checks above plus the retention sweep on a
# timer, so none of it depends on API traffic arriving. One thread keeps this
# simple and keeps every scan's lifecycle decision in one place. ────────────

class _Supervisor(threading.Thread):
    TICK_SECONDS = 2.0
    RETENTION_SWEEP_EVERY = 300  # ticks (~10 minutes)

    def __init__(self):
        super().__init__(name="module-finder-supervisor", daemon=True)
        self._stop = threading.Event()
        self._ticks = 0

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.wait(self.TICK_SECONDS):
            try:
                self._tick()
            except Exception as e:
                from utils.logger import get_logger
                get_logger().warning(f"Supervisor tick failed: {e}")

    def _tick(self):
        _check_running_scans()
        _dispatch_pending()
        self._ticks += 1
        if self._ticks % self.RETENTION_SWEEP_EVERY == 0:
            _sweep_retention()


_supervisor = _Supervisor()


@app.post("/scans", status_code=202)
def create_scan(req: ScanRequest):
    repo = _repo()
    if req.client_ref:
        existing = repo.get_by_client_ref(req.client_ref)
        if existing:
            return _public_status(existing)

    if repo.count_by_state("queued") >= MAX_QUEUED_SCANS:
        raise HTTPException(status_code=429,
                            detail=f"queue is full ({MAX_QUEUED_SCANS} scans waiting); try again later")

    scan_id = uuid.uuid4().hex
    store.ensure_scan_dir(scan_id)
    status = repo.create_scan(scan_id, req.mode, req.model_dump(), priority=req.priority,
                              client_ref=req.client_ref)
    target_info = req.target or (req.targets[0] if req.targets else "")
    log.info("Scan accepted & queued: id=%s mode=%s target=%s priority=%s profile=%s",
             scan_id, req.mode, target_info, req.priority, req.profile or "standard")
    _dispatch_pending()  # starts immediately if a slot is free; otherwise waits for the supervisor
    return _public_status(repo.get(status["id"]) or status)


@app.get("/scans")
def list_scans(limit: int = Query(50, ge=1, le=500),
               ids: str | None = Query(default=None, description="Comma-separated scan ids, at most 200"),
               state: str | None = Query(default=None, description="Comma-separated states to include")):
    states = [s.strip() for s in state.split(",") if s.strip()] if state else None
    if ids:
        wanted = [i.strip() for i in ids.split(",") if i.strip()][:200]
        results = _repo().list_by_ids(wanted, states)
    else:
        results = _repo().list_recent(limit, states)
    return _public_statuses(results)


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    return _public_status(_status_or_404(scan_id))


@app.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, last_event_id: int | None = Header(default=None)):
    """Server-Sent Events: replays past events, then streams new ones until the scan ends.

    Reconnecting clients resume automatically via the Last-Event-ID header.
    """
    status = _reconcile(_status_or_404(scan_id))

    async def stream():
        seq = last_event_id or 0
        idle = 0.0
        since_db_check = 0.0
        finished = status.get("state") in database.TERMINAL_STATES
        while True:
            events = store.read_events(scan_id, seq)
            for event in events:
                seq = event["seq"]
                if event.get("type") == "status" and event.get("state") in database.TERMINAL_STATES:
                    finished = True
                yield f"id: {seq}\nevent: {event['type']}\ndata: {json.dumps(event)}\n\n"
            if not events and not finished and since_db_check >= 5:
                # A worker that crashed never writes its final event; the database
                # (via _reconcile) is the backstop. Checked every 5 s, not every tick,
                # so a remote database isn't queried twice a second per viewer.
                since_db_check = 0.0
                current = _repo().get(scan_id)
                finished = current is None or _reconcile(current).get("state") in database.TERMINAL_STATES
            if not events and finished:
                return
            idle = 0.0 if events else idle + 0.5
            since_db_check += 0.5
            if idle >= 15:
                yield ": keepalive\n\n"
                idle = 0.0
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def _require_completed(scan_id):
    status = _reconcile(_status_or_404(scan_id))
    if status.get("state") != "completed":
        raise HTTPException(status_code=409,
                            detail=f"scan is {status.get('state')}; results are available once completed")
    return status


@app.get("/scans/{scan_id}/results")
def scan_results(scan_id: str):
    status = _require_completed(scan_id)
    directory = store.scan_dir(scan_id)
    return {
        "id": scan_id,
        "summary": status.get("summary"),
        "findings": store.read_json(os.path.join(directory, "scan_result.json"), {}),
        "private_packages": store.read_json(os.path.join(directory, "private.json"), []),
        "public_packages": store.read_json(os.path.join(directory, "public_packages.json"), []),
    }


@app.get("/scans/{scan_id}/findings")
def scan_findings(scan_id: str, tier: str | None = None, classification: str | None = None,
                  q: str | None = None, offset: int = 0, limit: int = 50):
    _require_completed(scan_id)
    return _repo().findings_page(scan_id, tier=tier, classification=classification, q=q,
                                 offset=offset, limit=limit)


@app.get("/scans/{scan_id}/failures")
def scan_failures(scan_id: str, offset: int = 0, limit: int = 50):
    _status_or_404(scan_id)  # failures are available even for a still-running or failed scan
    return store.read_failures_page(scan_id, offset=offset, limit=limit)


@app.delete("/scans/{scan_id}")
def cancel_scan(scan_id: str):
    status = _public_status(_status_or_404(scan_id))
    log.info("Cancel requested for scan %s (current state=%s)", scan_id, status.get("state"))
    if status.get("state") in database.TERMINAL_STATES:
        return status
    _terminate(scan_id, status)
    final = _repo().get(scan_id)
    if final and final.get("state") not in database.TERMINAL_STATES:
        # The process is gone (we just waited for it) but it didn't get to write
        # its own "cancelled" status — most likely it was still queued.
        final = _repo().update(scan_id, state="cancelled", finished_at=time.time())
    log.info("Scan %s state after cancel: %s", scan_id, (final or {}).get("state"))
    return final


@app.delete("/scans/{scan_id}/data", status_code=204)
def delete_scan_data(scan_id: str):
    status = _public_status(_status_or_404(scan_id))
    if status.get("state") not in database.TERMINAL_STATES:
        raise HTTPException(status_code=409, detail="cancel the scan before deleting its data")
    _repo().delete_scan(scan_id)
    store.delete_scan_files(scan_id)
    with _processes_lock:
        _processes.pop(scan_id, None)
    return Response(status_code=204)


_TOOLS = ("subfinder", "httpx-toolkit", "katana", "node", "php", "java")
_TOOLS_TTL = 300
_tools_cache = {"at": 0.0, "value": None}


def _installed_tools():
    """Which recon/parser tools are on PATH. Cached: a PATH lookup can take
    ~200 ms per tool (e.g. WSL, where PATH includes the Windows drives), and
    installed tools don't change while the server runs."""
    now = time.monotonic()
    if _tools_cache["value"] is None or now - _tools_cache["at"] > _TOOLS_TTL:
        _tools_cache["value"] = {name: shutil.which(name) is not None for name in _TOOLS}
        _tools_cache["at"] = now
    return _tools_cache["value"]


@app.get("/health")
def health():
    tools = _installed_tools()
    try:
        queued = _repo().count_by_state("queued")
        database = True
    except Exception:
        queued, database = None, False
    return {
        "ok": database,
        "database": database,
        "running": _running_count(),
        "queued": queued,
        "max_scans": MAX_CONCURRENT_SCANS,
        "max_queued": MAX_QUEUED_SCANS,
        "tools": tools,
    }


def main():
    if os.name != "posix":
        sys.exit("Module Finder must run on Linux (Docker or WSL).")
    import uvicorn
    uvicorn.run(app, host=os.environ.get("MODULE_FINDER_API_HOST", "0.0.0.0"),
                port=int(os.environ.get("MODULE_FINDER_API_PORT", "8001")))
