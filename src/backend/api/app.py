"""Module Finder HTTP API — locked-down API-only service.

Endpoints:
    GET  /health                       Minimal unauthenticated liveness probe (Render/Docker/Caddy)
    POST /<prefix>/batch-request       Queue one or more targets for scanning
    GET  /<prefix>/status              JSON status: running, left (queued), done, failed
    GET  /<prefix>/batch-get           Streaming JSONL (application/x-ndjson) of scan results

All protected routes live under a secret gibberish URL prefix and require a valid
`X-API-Key` header. OpenAPI / Swagger docs are disabled.

Required environment variables (can live in `.env` at the project root):
    MODULE_FINDER_API_KEY      Secret key sent via the `X-API-Key` header.
    MODULE_FINDER_API_PREFIX   Random/gibberish URL prefix (min 12 chars, no slashes).

Optional environment variables:
    MODULE_FINDER_API_HOST     Bind host (default: 0.0.0.0)
    PORT / MODULE_FINDER_API_PORT  Bind port (default: 8001)
"""

from contextlib import asynccontextmanager
import json
import logging
import os
import re
import secrets
import sys
import time
from typing import Literal
from urllib.parse import urlparse
import uuid

from utils.env import load_env

# Load .env before reading configuration or importing runtime modules.
load_env()

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.responses import JSONResponse, StreamingResponse  # noqa: E402
from pydantic import BaseModel, Field, model_validator  # noqa: E402

from src.backend import database  # noqa: E402
from src.backend.api import runtime, store  # noqa: E402
from utils import target_guard  # noqa: E402

log = logging.getLogger("module_finder.api")

PARSERS = {"js", "php", "python", "java", "wp", "ecosystem"}
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_URL_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.I)
_HOST_RE = re.compile(r"^(?:https?://)?[a-z0-9.-]+(?::\d{1,5})?/?$", re.I)


def _normalize_prefix(raw: str | None) -> str:
    """Strip whitespace and leading/trailing slashes from the configured route prefix."""
    return (raw or "").strip().strip("/")


API_KEY: str = (os.environ.get("MODULE_FINDER_API_KEY") or "").strip()
API_PREFIX: str = _normalize_prefix(os.environ.get("MODULE_FINDER_API_PREFIX"))


class ApiError(HTTPException):
    """HTTPException carrying a machine-readable `code` alongside `detail`."""

    def __init__(self, status_code: int, detail: str, code: str | None = None):
        super().__init__(status_code=status_code, detail=detail)
        self.code = code


def require_api_key(x_api_key: str | None = Header(default=None)):
    """Fail-closed API key verification using constant-time comparison."""
    if not API_KEY or not x_api_key or not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="unauthorized")


# ── Request models ──────────────────────────────────────────────────────────

class BatchRequest(BaseModel):
    targets: list[str] = Field(min_length=1, max_length=10000, description="List of domains, hosts, or URLs to scan")
    mode: Literal["domain", "alive_hosts", "urls"] = Field(
        default="domain",
        description="domain: full recon per domain; alive_hosts: crawl hosts; urls: parse URLs directly",
    )
    parsers: list[str] | None = Field(default=None, description=f"Subset of {sorted(PARSERS)}; default all")
    profile: Literal["standard", "lean"] | None = Field(default=None, description="'standard' or 'lean'")
    priority: int = Field(default=0, ge=0, le=9, description="Higher priority leaves the queue first")
    max_hours: float | None = Field(default=None, gt=0, le=24 * 14, description="Per-scan time cap in hours")
    headers: dict[str, str] | None = Field(default=None, description="Optional custom HTTP headers for targets")
    exclude_hosts: list[str] | None = Field(default=None, description="Out-of-scope host patterns to exclude")

    @model_validator(mode="after")
    def _validate(self):
        raw_items = [t.strip() for t in self.targets if t and t.strip()]
        if not raw_items:
            raise ValueError("targets must contain at least one non-empty value")

        # For mode=domain, accept full URLs (https://example.com/path) by extracting the hostname.
        if self.mode == "domain":
            normalized = []
            for t in raw_items:
                if "://" in t:
                    h = (urlparse(t).hostname or "").lower().rstrip(".")
                else:
                    h = t.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")
                if h.startswith("www.") and h.count(".") >= 2:
                    h = h[4:]
                if h:
                    normalized.append(h)
            items = list(dict.fromkeys(normalized))
        else:
            items = list(dict.fromkeys(raw_items))

        if not items:
            raise ValueError("targets must contain at least one non-empty value")

        pattern = _DOMAIN_RE if self.mode == "domain" else (_URL_RE if self.mode == "urls" else _HOST_RE)
        bad = [t for t in items if not pattern.match(t)]
        if bad:
            raise ValueError(f"invalid targets for mode={self.mode}: {bad[:5]}")

        # Deduplicate hosts before DNS resolution so thousands of URLs on the
        # same host only trigger one DNS check per unique host.
        host_cache: dict[tuple[str, str], bool] = {}
        blocked = []
        for t in items:
            if "://" in t:
                p = urlparse(t)
                cache_key = (p.scheme.lower(), (p.hostname or "").lower())
            else:
                cache_key = ("", t.split("/", 1)[0].split(":", 1)[0].lower())
            allowed = host_cache.get(cache_key)
            if allowed is None:
                allowed = target_guard.is_allowed(t)
                host_cache[cache_key] = allowed
            if not allowed:
                blocked.append(t)
        if blocked:
            raise ValueError(f"target not allowed (non-public address): {blocked[:5]}")

        if self.parsers is not None:
            unknown = set(self.parsers) - PARSERS
            if unknown:
                raise ValueError(f"unknown parsers: {sorted(unknown)}")

        self.targets = items
        return self


def _scan_target_label(scan: dict) -> str:
    req = scan.get("request") or {}
    if req.get("target"):
        return str(req["target"])
    targets = req.get("targets") or []
    if len(targets) == 1:
        return str(targets[0])
    if targets:
        return f"{targets[0]} (+{len(targets) - 1} more)"
    return ""


# ── Protected API router ────────────────────────────────────────────────────

router = APIRouter(
    prefix=f"/{API_PREFIX}" if API_PREFIX else "",
    dependencies=[Depends(require_api_key)],
)


@router.post("/batch-request", status_code=202)
def batch_request(req: BatchRequest):
    """Queue a batch of targets for scanning."""
    repo = runtime.repo()
    batch_id = uuid.uuid4().hex
    shared = {
        "batch_id": batch_id,
        "mode": req.mode,
        "parsers": req.parsers,
        "profile": req.profile,
        "priority": req.priority,
        "max_hours": req.max_hours,
        "headers": req.headers,
        "exclude_hosts": req.exclude_hosts,
    }

    if req.mode == "domain":
        needed_slots = len(req.targets)
        current_queued = repo.count_by_state("queued")
        if current_queued + needed_slots > runtime.MAX_QUEUED_SCANS:
            raise HTTPException(
                status_code=429,
                detail=f"queue capacity exceeded ({current_queued} queued, max {runtime.MAX_QUEUED_SCANS})",
            )
        created = []
        for target in req.targets:
            scan_id = uuid.uuid4().hex
            store.ensure_scan_dir(scan_id)
            payload = {**shared, "target": target}
            status = repo.create_scan(scan_id, req.mode, payload, priority=req.priority)
            created.append({"scan_id": status["id"], "target": target, "state": status["state"]})
    else:
        current_queued = repo.count_by_state("queued")
        if current_queued >= runtime.MAX_QUEUED_SCANS:
            raise HTTPException(
                status_code=429,
                detail=f"queue is full ({runtime.MAX_QUEUED_SCANS} scans waiting)",
            )
        scan_id = uuid.uuid4().hex
        store.ensure_scan_dir(scan_id)
        payload = {**shared, "targets": req.targets}
        status = repo.create_scan(scan_id, req.mode, payload, priority=req.priority)
        created = [{
            "scan_id": status["id"],
            "target": _scan_target_label({"request": payload}),
            "state": status["state"],
        }]

    runtime.dispatch_pending()
    log.info("Batch %s queued: mode=%s scans=%d", batch_id, req.mode, len(created))
    return {"batch_id": batch_id, "count": len(created), "scans": created}


@router.get("/status")
def get_status(
    batch_id: str | None = Query(default=None, description="Optional batch_id filter"),
    limit: int = Query(default=500, ge=1, le=2000),
):
    """Return JSON status grouped by running, left (queued), done, and failed."""
    repo = runtime.repo()
    scans = [runtime.reconcile(s) for s in repo.list_recent(limit=limit, include_request=True)]
    if batch_id:
        scans = [s for s in scans if (s.get("request") or {}).get("batch_id") == batch_id]

    positions = {sid: i for i, sid in enumerate(repo.queue_order(), start=1)}

    running = []
    left = []
    done = []
    failed = []

    for s in scans:
        state = s.get("state")
        req = s.get("request") or {}
        base = {
            "scan_id": s["id"],
            "batch_id": req.get("batch_id"),
            "target": _scan_target_label(s),
            "mode": s.get("mode"),
        }
        if state == "running":
            prog = s.get("progress") or {}
            running.append({
                **base,
                "phase": prog.get("phase"),
                "progress": prog,
                "started_at": s.get("started_at"),
            })
        elif state == "queued":
            left.append({
                **base,
                "queue_position": positions.get(s["id"]),
                "created_at": s.get("created_at"),
            })
        elif state == "completed":
            done.append({
                **base,
                "summary": s.get("summary"),
                "partial": bool(s.get("partial")),
                "finished_at": s.get("finished_at"),
            })
        else:
            failed.append({
                **base,
                "state": state,
                "error": s.get("error"),
                "error_code": s.get("error_code"),
                "finished_at": s.get("finished_at"),
            })

    left.sort(key=lambda item: item.get("queue_position") or 0)

    return {
        "counts": {
            "running": len(running),
            "left": len(left),
            "done": len(done),
            "failed": len(failed),
        },
        "running": running,
        "left": left,
        "done": done,
        "failed": failed,
    }


@router.get("/batch-get")
def batch_get(
    scan_id: str | None = Query(default=None, description="Specific scan_id"),
    target: str | None = Query(default=None, description="Filter by target domain/host"),
    batch_id: str | None = Query(default=None, description="Filter by batch_id"),
    only: Literal["all", "private", "failures"] = Query(
        default="all",
        description="'all' (scan_result.jsonl), 'private' (private.jsonl), or 'failures' (failures.jsonl)",
    ),
):
    """Stream scan results directly from disk as JSONL (application/x-ndjson, O(1) RAM).

    With no query params, streams all completed targets so far.
    """
    repo = runtime.repo()
    filename_map = {
        "all": "scan_result.jsonl",
        "private": "private.jsonl",
        "failures": "failures.jsonl",
    }
    target_filename = filename_map[only]

    if scan_id:
        if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
            raise HTTPException(status_code=404, detail="scan not found")
        scan = repo.get(scan_id, include_request=True)
        if scan is None:
            raise HTTPException(status_code=404, detail="scan not found")
        scan = runtime.reconcile(scan)
        if only != "failures" and scan.get("state") != "completed":
            raise HTTPException(
                status_code=409,
                detail=f"scan is {scan.get('state')}; results are available once completed",
            )
        selected = [scan]
    else:
        states = None if only == "failures" else ["completed"]
        candidates = repo.list_recent(limit=2000, states=states, include_request=True)
        selected = []
        target_norm = target.strip().lower() if target else None
        for s in candidates:
            req = s.get("request") or {}
            if batch_id and req.get("batch_id") != batch_id:
                continue
            if target_norm:
                label = _scan_target_label(s).lower()
                req_target = str(req.get("target") or "").lower()
                if target_norm != req_target and target_norm != label:
                    continue
            selected.append(s)

    def _stream_jsonl():
        for scan in selected:
            sid = scan["id"]
            label = _scan_target_label(scan)
            path = os.path.join(store.scan_dir(sid), target_filename)
            if not os.path.exists(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                obj.setdefault("scan_id", sid)
                                if label:
                                    obj.setdefault("target", label)
                                yield json.dumps(obj) + "\n"
                                continue
                        except ValueError:
                            pass
                        yield line + "\n"
            except OSError:
                continue

    return StreamingResponse(
        _stream_jsonl(),
        media_type="application/x-ndjson",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _dir_size_bytes(path: str) -> int:
    total = 0
    if not os.path.exists(path):
        return 0
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            try:
                total += os.path.getsize(os.path.join(root, fname))
            except OSError:
                pass
    return total


@router.delete("/delete")
def delete_disk_data(
    scan_id: str | None = Query(default=None, description="Delete one specific scan"),
    batch_id: str | None = Query(default=None, description="Delete all scans in a batch"),
    include_cache: bool = Query(default=False, description="Also clear .cache/ (registry + vuln feeds)"),
    force: bool = Query(default=False, description="Cancel & delete running/queued scans too"),
):
    """Reclaim disk space by deleting scan artifacts and DB records.

    With no params: deletes all finished scans (completed/failed/cancelled), leaving
    active scans untouched unless force=true.
    """
    import shutil

    repo = runtime.repo()
    with runtime.lifecycle_lock:
        if scan_id:
            if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
                raise HTTPException(status_code=404, detail="scan not found")
            one = repo.get(scan_id, include_request=True)
            if one is None:
                raise HTTPException(status_code=404, detail="scan not found")
            candidates = [runtime.reconcile(one)]
        else:
            candidates = [runtime.reconcile(s) for s in repo.list_recent(limit=5000, include_request=True)]
            if batch_id:
                candidates = [s for s in candidates if (s.get("request") or {}).get("batch_id") == batch_id]

        deleted_scans = 0
        skipped_running = 0
        freed_bytes = 0

        for s in candidates:
            sid = s["id"]
            state = s.get("state")
            is_active = state not in database.TERMINAL_STATES
            if is_active:
                if not force:
                    skipped_running += 1
                    continue
                if state == "queued":
                    repo.cancel_if_queued(sid)
                else:
                    runtime.terminate(sid, s, grace=10)
            scan_path = store.scan_dir(sid)
            freed_bytes += _dir_size_bytes(scan_path)
            store.delete_scan_files(sid)
            repo.delete_scan(sid)
            runtime.forget_process(sid)
            deleted_scans += 1

        # Also clean any orphaned directories under SCANS_DIR when doing a full wipe
        if not scan_id and not batch_id and os.path.isdir(store.SCANS_DIR):
            active_ids = {s["id"] for s in repo.list_recent(limit=5000)}
            for entry in os.listdir(store.SCANS_DIR):
                if entry in active_ids:
                    continue
                full = os.path.join(store.SCANS_DIR, entry)
                if os.path.isdir(full):
                    freed_bytes += _dir_size_bytes(full)
                    shutil.rmtree(full, ignore_errors=True)

        cache_cleared = False
        if include_cache:
            cache_dir = os.path.join(store.PROJECT_ROOT, ".cache")
            if os.path.isdir(cache_dir):
                for entry in os.listdir(cache_dir):
                    full = os.path.join(cache_dir, entry)
                    freed_bytes += _dir_size_bytes(full)
                    try:
                        if os.path.isdir(full):
                            shutil.rmtree(full, ignore_errors=True)
                        else:
                            os.unlink(full)
                    except OSError:
                        pass
                cache_cleared = True

    log.info(
        "Disk cleanup: deleted=%d skipped_active=%d cache_cleared=%s freed=%.2fMB",
        deleted_scans, skipped_running, cache_cleared, freed_bytes / (1024 * 1024),
    )
    return {
        "deleted_scans": deleted_scans,
        "skipped_running": skipped_running,
        "cache_cleared": cache_cleared,
        "freed_bytes": freed_bytes,
        "freed_mb": round(freed_bytes / (1024 * 1024), 2),
    }


def create_app() -> FastAPI:
    """Build the FastAPI application with OpenAPI/docs disabled and auth enforced."""

    @asynccontextmanager
    async def _lifespan(app: FastAPI):
        database.get_repository()  # create tables / fail fast if DB is unreachable
        runtime.installed_tools()  # warm PATH cache
        runtime.supervisor.start()
        yield
        runtime.supervisor.stop()

    application = FastAPI(
        title="Module Finder API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )

    @application.middleware("http")
    async def _log_requests(request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000
        path = request.url.path
        if path == "/health" and response.status_code < 500:
            return response
        # Redact the secret prefix from access logs.
        if API_PREFIX and path.startswith(f"/{API_PREFIX}"):
            path = "/<prefix>" + path[len(API_PREFIX) + 1:]
        if response.status_code >= 500:
            log.error("%s %s -> %s (%.1fms)", request.method, path, response.status_code, duration_ms)
        elif response.status_code >= 400:
            log.warning("%s %s -> %s (%.1fms)", request.method, path, response.status_code, duration_ms)
        else:
            log.info("%s %s -> %s (%.1fms)", request.method, path, response.status_code, duration_ms)
        return response

    @application.get("/health")
    def health():
        """Minimal unauthenticated liveness probe for Render / Docker / Caddy (leaks no internals)."""
        return {"ok": True}

    @application.exception_handler(ApiError)
    async def _api_error_handler(request, exc: ApiError):
        content = {"detail": exc.detail}
        if exc.code:
            content["code"] = exc.code
        return JSONResponse(status_code=exc.status_code, content=content)

    @application.exception_handler(RequestValidationError)
    async def _validation_handler(request, exc: RequestValidationError):
        errors = [
            {"type": err.get("type"), "loc": list(err.get("loc", [])), "msg": err.get("msg")}
            for err in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    application.include_router(router)
    return application


app = create_app()


def main():
    if os.name != "posix":
        sys.exit("Module Finder must run on Linux (Docker or WSL).")
    if not API_KEY:
        sys.exit(
            "MODULE_FINDER_API_KEY is required. Generate one with:\n"
            "  python3 -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    if not API_PREFIX:
        sys.exit(
            "MODULE_FINDER_API_PREFIX is required. Generate one with:\n"
            "  python3 -c \"import secrets; print(secrets.token_urlsafe(24))\""
        )

    import uvicorn

    host = os.environ.get("MODULE_FINDER_API_HOST", "0.0.0.0")
    # Honor PORT (Render / Railway / Fly) first, then MODULE_FINDER_API_PORT.
    port = int(os.environ.get("PORT") or os.environ.get("MODULE_FINDER_API_PORT", "8001"))
    uvicorn.run(app, host=host, port=port, access_log=False)
