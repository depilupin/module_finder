"""Internal scan process lifecycle & background supervisor (no HTTP endpoints).

API endpoints call into this module to dispatch queued scans, reconcile dead
workers, terminate running process groups, and sweep expired scan data.
"""

import logging
import multiprocessing
import os
import shutil
import signal
import threading
import time

from src.backend import database
from src.backend.api import store, worker

log = logging.getLogger("module_finder.runtime")

MAX_CONCURRENT_SCANS = int(os.environ.get("MODULE_FINDER_MAX_SCANS", "2"))
MAX_QUEUED_SCANS = int(os.environ.get("MODULE_FINDER_MAX_QUEUED", "200"))
STALL_MINUTES = float(os.environ.get("MODULE_FINDER_STALL_MINUTES", "30"))
RETENTION_DAYS = float(os.environ.get("MODULE_FINDER_RETENTION_DAYS", "30"))

_mp = multiprocessing.get_context("spawn")  # fresh interpreter per scan: no shared globals
_processes: dict[str, multiprocessing.Process] = {}
_processes_lock = threading.Lock()

# Held across dispatch, stall/crash checks, and cancellation so a scan is never
# caught between "claimed" and "process started".
lifecycle_lock = threading.Lock()

_TOOLS = ("subfinder", "httpx-toolkit", "katana", "node", "php", "java")
_TOOLS_TTL = 300
_tools_cache = {"at": 0.0, "value": None}


def repo():
    return database.get_repository()


def is_worker_pid(pid) -> bool:
    """Best-effort check on Linux /proc that *pid* is a Python worker process,
    protecting against OS PID reuse after an API restart."""
    if not pid or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"python" in f.read().lower()
    except FileNotFoundError:
        return False
    except OSError:
        return True


def pid_alive(pid) -> bool:
    try:
        os.kill(pid, 0)
    except (OSError, TypeError):
        return False
    return is_worker_pid(pid)


def is_running(scan_id: str, status: dict) -> bool:
    with _processes_lock:
        proc = _processes.get(scan_id)
    return proc.is_alive() if proc else pid_alive(status.get("pid"))


def reconcile(status: dict) -> dict:
    """Mark running scans whose worker process vanished as failed."""
    if status.get("state") == "running" and not is_running(status["id"], status):
        status = repo().update(
            status["id"],
            state="failed",
            error="scan process exited unexpectedly",
            error_code="process_died",
            finished_at=time.time(),
        )
    return status


def running_count() -> int:
    with _processes_lock:
        for scan_id, proc in list(_processes.items()):
            if not proc.is_alive():
                proc.join(timeout=0)
                del _processes[scan_id]
        return len(_processes)


def forget_process(scan_id: str) -> None:
    with _processes_lock:
        _processes.pop(scan_id, None)


def _launch(scan_id: str) -> None:
    proc = _mp.Process(target=worker.run_scan, args=(scan_id,), name=f"scan-{scan_id[:8]}")
    proc.start()
    with _processes_lock:
        _processes[scan_id] = proc
    log.info("Spawned worker process pid=%s for scan %s", proc.pid, scan_id)


def dispatch_pending() -> None:
    """Start queued scans into free capacity slots, highest priority then oldest."""
    with lifecycle_lock:
        running = running_count()
        while running < MAX_CONCURRENT_SCANS:
            scan_id = repo().claim_next_queued()
            if scan_id is None:
                break
            try:
                _launch(scan_id)
            except Exception as e:
                repo().update(
                    scan_id,
                    state="failed",
                    finished_at=time.time(),
                    error_code="internal",
                    error="internal error; see server logs for details",
                )
                log.error("Could not start scan %s: %s", scan_id, e)
                continue
            running += 1


def terminate(scan_id: str, status: dict, *, grace: float = 15) -> None:
    """Signal a scan's whole process group and wait up to *grace* seconds."""
    with _processes_lock:
        proc = _processes.get(scan_id)
    pid = (proc.pid if proc else None) or status.get("pid")
    if pid:
        if proc is None and not is_worker_pid(pid):
            return
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            if proc is not None and proc.is_alive():
                try:
                    proc.terminate()
                except Exception:
                    pass
    if proc:
        proc.join(timeout=grace)
        if proc.is_alive():
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                try:
                    proc.kill()
                except Exception:
                    pass
            proc.join(timeout=5)


def check_running_scans(stall_minutes: float | None = None) -> None:
    """Reconcile vanished workers and stop scans stalled beyond *stall_minutes*."""
    stall_minutes = STALL_MINUTES if stall_minutes is None else stall_minutes
    with lifecycle_lock:
        now = time.time()
        for status in repo().list_by_state("running"):
            scan_id = status["id"]
            if not is_running(scan_id, status):
                reconcile(status)
                continue
            last_progress = (status.get("progress") or {}).get("updated_at") or status.get("started_at") or now
            if stall_minutes > 0 and now - last_progress > stall_minutes * 60:
                terminate(scan_id, status, grace=10)
                repo().update(
                    scan_id,
                    state="failed",
                    finished_at=time.time(),
                    error=f"no progress for over {stall_minutes:.0f} minutes",
                    error_code="stalled",
                )


def sweep_retention(retention_days: float | None = None) -> int:
    """Delete finished scans (DB rows + artifacts) older than *retention_days*."""
    retention_days = RETENTION_DAYS if retention_days is None else retention_days
    if not retention_days or retention_days <= 0:
        return 0
    removed = 0
    for scan_id in repo().finished_before(time.time() - retention_days * 86400):
        repo().delete_scan(scan_id)
        store.delete_scan_files(scan_id)
        removed += 1
    return removed


def installed_tools() -> dict[str, bool]:
    """Which recon/parser binaries are available on PATH (cached)."""
    now = time.monotonic()
    if _tools_cache["value"] is None or now - _tools_cache["at"] > _TOOLS_TTL:
        _tools_cache["value"] = {name: shutil.which(name) is not None for name in _TOOLS}
        _tools_cache["at"] = now
    return _tools_cache["value"]


class Supervisor(threading.Thread):
    """Background loop that reconciles workers, dispatches queued scans, sweeps retention,
    and keeps on-disk vulnerability feeds (`vuln_feeds.db`) pre-warmed every 24h."""

    TICK_SECONDS = 2.0
    RETENTION_SWEEP_EVERY = 300  # ~10 minutes
    FEED_WARM_INTERVAL_SECONDS = 23 * 3600

    def __init__(self):
        super().__init__(name="module-finder-supervisor", daemon=True)
        self._stop = threading.Event()
        self._ticks = 0
        self._last_feed_warm = 0.0

    def stop(self):
        self._stop.set()

    def _spawn_feed_warmer(self):
        self._last_feed_warm = time.monotonic()

        def _warm():
            try:
                from src.backend.core.vuln_enrichment import VulnEnricher
                project_root = os.path.dirname(os.path.dirname(
                    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
                cache_dir = os.path.join(project_root, ".cache")
                enricher = VulnEnricher(cache_dir)
                try:
                    enricher.prewarm_all()
                finally:
                    enricher.close()
                log.info("Background vulnerability feeds pre-warmed (%s/vuln_feeds.db)", cache_dir)
            except Exception as e:
                log.debug("Background vulnerability feed warm skipped: %s", e)

        threading.Thread(target=_warm, name="vuln-feed-warmer", daemon=True).start()

    def run(self):
        if os.environ.get("MODULE_FINDER_PREWARM_FEEDS", "true").strip().lower() not in {"0", "false", "no", "off"}:
            self._spawn_feed_warmer()
        while not self._stop.wait(self.TICK_SECONDS):
            try:
                self._tick()
            except Exception as e:
                log.warning("Supervisor tick failed: %s", e)

    def _tick(self):
        check_running_scans()
        dispatch_pending()
        self._ticks += 1
        if self._ticks % self.RETENTION_SWEEP_EVERY == 0:
            sweep_retention()
        if (self._last_feed_warm > 0
                and time.monotonic() - self._last_feed_warm >= self.FEED_WARM_INTERVAL_SECONDS):
            self._spawn_feed_warmer()


supervisor = Supervisor()
