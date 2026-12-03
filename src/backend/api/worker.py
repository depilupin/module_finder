"""Runs one scan in its own process and reports progress through the scan store.

Each scan gets a dedicated process (and process group) because the pipeline uses
process-wide state (NetGuard, service registry, parser daemon pools) and spawns
child processes (subfinder, katana, Node/PHP/Java daemons). Cancelling or
stopping a stuck scan signals the whole group so nothing is left running.
"""

import json
import logging
import os
import signal
import threading
import time

from src.backend.api import store
from src.backend import database

MODES = {"domain": "1", "alive_hosts": "2", "urls": "3"}
EVENT_INTERVAL = 1.0  # seconds between "progress" events (local file, cheap)
# Seconds between progress snapshots written to the database. Remote databases
# (Supabase) shouldn't take a write per second per scan; the console polls
# every few seconds and the stall watchdog works at minute precision anyway.
DB_SNAPSHOT_INTERVAL = float(os.environ.get("MODULE_FINDER_PROGRESS_INTERVAL", "3"))


class ScanCancelled(BaseException):
    """Raised in the scan process on SIGTERM. BaseException so pipeline
    `except Exception` / `except KeyboardInterrupt` handlers don't swallow it."""


class _ProgressTracker:
    """Aggregates pipeline callbacks into one progress snapshot saved to the
    database every DB_SNAPSHOT_INTERVAL seconds."""

    def __init__(self, scan_id, phases, repo):
        self.scan_id = scan_id
        self.repo = repo
        self.phases = phases
        self.lock = threading.Lock()
        self.phase = None
        self.counts = {"subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0}
        self.parsing = {}  # category -> {"done": n, "total": m}
        self.registry = {"done": 0, "total": 0}
        self.findings_so_far = {}  # risk tier -> count
        self.truncated = False
        self.partial = False
        self.errors = 0
        self.last_progress_at = time.time()
        self.last_real_progress_mono = time.monotonic()
        self._last_db_write = 0.0
        self._db_write_lock = threading.Lock()

    def _snapshot_locked(self):
        return {
            "phase": self.phase,
            "phase_index": self.phases.index(self.phase) if self.phase in self.phases else None,
            "phases": self.phases,
            "counts": dict(self.counts),
            "parsing": {k: dict(v) for k, v in self.parsing.items()},
            "registry": dict(self.registry),
            "findings_so_far": dict(self.findings_so_far),
            "truncated": self.truncated,
            "partial": self.partial,
            "updated_at": time.time(),
        }

    def _take_snapshot_if_due(self, force=False):
        now = time.monotonic()
        if not (force or now - self._last_db_write >= DB_SNAPSHOT_INTERVAL):
            return None
        self._last_db_write = now
        return self._snapshot_locked()

    def _write_snapshot(self, snapshot):
        if snapshot is None:
            return
        with self._db_write_lock:
            self.repo.update(self.scan_id, progress=snapshot)

    def flush(self):
        with self.lock:
            snap = self._take_snapshot_if_due(force=True)
        self._write_snapshot(snap)

    def mark_progress(self):
        self.last_progress_at = time.time()
        self.last_real_progress_mono = time.monotonic()

    def on_phase(self, phase_key):
        with self.lock:
            self.phase = phase_key
            self.mark_progress()
            snap = self._take_snapshot_if_due(force=True)
        self._write_snapshot(snap)
        logging.getLogger("module_finder").info("Scan %s entered phase: %s", self.scan_id, phase_key)

    def on_count(self, **kwargs):
        with self.lock:
            for key in ("subdomains", "live_hosts", "files_found", "blocked"):
                if key in kwargs:
                    self.counts[key] = kwargs[key]
            if kwargs.get("truncated"):
                self.truncated = True
            if kwargs.get("partial"):
                self.partial = True
            self.mark_progress()
            snap = self._take_snapshot_if_due()
        self._write_snapshot(snap)

    def on_parsing_start(self, counts):
        with self.lock:
            self.parsing = {cat: {"done": 0, "total": n} for cat, n in counts.items() if n}
            self.mark_progress()
            snap = self._take_snapshot_if_due(force=True)
        self._write_snapshot(snap)

    def on_parsing_progress(self, task_type, advance):
        with self.lock:
            if task_type.endswith("_total"):
                cat = task_type[: -len("_total")]
                self.parsing.setdefault(cat, {"done": 0, "total": 0})["total"] += advance
            else:
                self.parsing.setdefault(task_type, {"done": 0, "total": 0})["done"] += advance
            self.mark_progress()
            snap = self._take_snapshot_if_due()
        self._write_snapshot(snap)

    def on_parsing_error(self, err):
        with self.lock:
            self.errors += 1
            self.mark_progress()

    def on_enrichment_progress(self, done, total):
        with self.lock:
            self.registry = {"done": done, "total": total}
            self.mark_progress()
            snap = self._take_snapshot_if_due(force=(done == total))
        self._write_snapshot(snap)

    def on_finding(self, risk, entry_count):
        with self.lock:
            from src.backend.core.risk import tier_bucket
            bucket = tier_bucket({"classification": risk})
            self.findings_so_far[bucket] = self.findings_so_far.get(bucket, 0) + entry_count
            self.mark_progress()
            snap = self._take_snapshot_if_due()
        self._write_snapshot(snap)


def run_scan(scan_id):
    """Process entry point: run the pipeline for *scan_id* and record the outcome."""
    os.setpgrp()  # own process group so cancellation reaches every child process

    def _on_sigterm(signum, frame):
        raise ScanCancelled()

    signal.signal(signal.SIGTERM, _on_sigterm)
    # Daemons and recon tools share our group; they receive SIGTERM directly on cancel.
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    # Fresh process: its own engine, no connection pool (see src/backend/database/engine.py).
    repo = database.configure(worker=True)
    directory = store.ensure_scan_dir(scan_id)
    request = (repo.get(scan_id, include_request=True) or {}).get("request") or {}
    exit_code = 0

    try:
        from src.backend.core.config import load_config, apply_profile
        from src.backend.core.discovery_budget import DiscoveryBudget
        from src.backend.core.orchestrator import run_pipeline, phases_for_mode
        from src.backend.core.reporter import generate_report
        from utils.helpers import get_timestring

        mode = MODES[request["mode"]]
        phases = phases_for_mode(mode)
        progress = _ProgressTracker(scan_id, phases, repo)

        max_hours = request.get("max_hours")
        if max_hours is None:
            max_hours = float(os.environ.get("MODULE_FINDER_MAX_SCAN_HOURS", 48) or 0)
        deadline = time.time() + max_hours * 3600 if max_hours else None

        repo.update(scan_id, state="running", pid=os.getpid(), started_at=time.time())
        log = logging.getLogger("module_finder")
        log.info("Scan %s started [mode=%s, target=%s, profile=%s]",
                 scan_id, request.get("mode"), request.get("target") or (request.get("targets") or [])[:2], request.get("profile", "standard"))

        config = apply_profile(load_config(), request.get("profile"))
        if request.get("parsers"):
            config.setdefault("extractor", {})["enabled_services"] = request["parsers"]
        if request.get("headers") and isinstance(request["headers"], dict):
            from utils import fetcher
            config["headers"] = request["headers"]
            fetcher.configure_request_headers(request["headers"])
        if request.get("exclude_hosts"):
            from utils import target_guard
            target_guard.set_excluded_hosts(request["exclude_hosts"])
        limits = config.get("limits", {})
        budget = DiscoveryBudget(max_hosts=limits.get("max_hosts"), max_files=limits.get("max_files"), deadline=deadline)

        target_domain, target_file = None, None
        if mode == "1":
            target_domain = request["target"]
        else:
            # alive_hosts / urls are written to a file the pipeline reads
            target_file = os.path.join(directory, "input.txt")
            with open(target_file, "w", encoding="utf-8") as f:
                f.write("\n".join(request["targets"]) + "\n")

        result_file = os.path.join(directory, "scan_result.jsonl")
        callbacks = {
            "on_phase": progress.on_phase,
            "on_count": progress.on_count,
            "on_parsing_start": progress.on_parsing_start,
            "on_parsing_progress": progress.on_parsing_progress,
            "on_parsing_error": progress.on_parsing_error,
            "on_enrichment_progress": progress.on_enrichment_progress,
            "on_finding": progress.on_finding,
        }

        # Heartbeat during long silent recon/crawl phases (subfinder/katana/gau)
        # so the stall watchdog doesn't falsely kill a healthy scan, BUT cap the
        # silent extension window so a genuinely deadlocked phase is still caught
        # by runtime.check_running_scans() instead of hanging until max_hours.
        hb_stop = threading.Event()
        silent_cap_sec = float(os.environ.get("MODULE_FINDER_SILENT_RECON_MAX_MINUTES", "60") or "60") * 60.0

        def _heartbeat():
            while not hb_stop.wait(60.0):
                try:
                    if progress.phase in ("recon", "crawl", "root_files"):
                        silent_for = time.monotonic() - progress.last_real_progress_mono
                        if silent_cap_sec <= 0 or silent_for <= silent_cap_sec:
                            progress.flush()
                        else:
                            log.warning(
                                "Scan %s has produced no real progress in phase=%s for %.0fm; "
                                "pausing heartbeat so stall watchdog can evaluate.",
                                scan_id, progress.phase, silent_for / 60.0,
                            )
                except Exception:
                    pass

        hb_thread = threading.Thread(target=_heartbeat, name="scan-heartbeat", daemon=True)
        hb_thread.start()
        try:
            run_pipeline(mode, target_domain, target_file, get_timestring(), result_file, directory, config,
                         callbacks, budget=budget)
        finally:
            hb_stop.set()
        progress.flush()

        # Finalize streaming JSONL output (no SQL findings duplication; batch-get streams from disk).
        stats = generate_report(directory, result_file)
        summary = (stats or {}).get("summary") or {
            "total_entries": 0, "public": 0, "private": 0,
            "takeover_risks": 0, "vulnerabilities": 0,
            "by_tier": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        }
        budget_snap = budget.snapshot()
        finished_at = time.time()
        fields = {"state": "completed", "finished_at": finished_at, "summary": summary,
                  "partial": budget_snap["partial"] or budget_snap["truncated"]}
        fields.update(_retention_fields(finished_at))
        repo.update(scan_id, **fields)
        _send_webhook(request, {
            "event": "scan.completed",
            "scan_id": scan_id,
            "state": "completed",
            "summary": summary,
            "partial": fields["partial"],
            "finished_at": finished_at,
        })
        log.info("Scan %s completed successfully. Summary: %s", scan_id, summary)
    except ScanCancelled:
        finished_at = time.time()
        repo.update(scan_id, state="cancelled", finished_at=finished_at, **_retention_fields(finished_at))
        logging.getLogger("module_finder").warning("Scan %s was cancelled", scan_id)
    except BaseException as e:  # noqa: BLE001 — record every failure for the API
        exit_code = 1
        finished_at = time.time()
        code, message = _classify_failure(e)
        if code == "internal":
            logging.getLogger("module_finder").exception("Scan %s failed with an unexpected error", scan_id)
        else:
            logging.getLogger("module_finder").error("Scan %s failed: %s (code=%s)", scan_id, message, code)
        fields = {"state": "failed", "finished_at": finished_at, "error": message, "error_code": code}
        fields.update(_retention_fields(finished_at))
        repo.update(scan_id, **fields)
        _send_webhook(request, {
            "event": "scan.failed",
            "scan_id": scan_id,
            "state": "failed",
            "error": message,
            "error_code": code,
            "finished_at": finished_at,
        })
    finally:
        # Parser worker threads may still be draining; never let them keep the
        # process alive after the outcome has been recorded.
        logging.shutdown()
        os._exit(exit_code)


def _send_webhook(request: dict, payload: dict) -> None:
    """POST a scan-lifecycle webhook if configured, guarded against SSRF."""
    url = (request or {}).get("webhook_url") or os.environ.get("MODULE_FINDER_WEBHOOK_URL")
    if not url:
        return
    try:
        import hashlib
        import hmac
        import requests
        from utils import target_guard
        from utils.fetcher import _request_verify

        target_guard.check_url(url)
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "ModuleFinder/2.5"}
        secret = (request or {}).get("webhook_secret") or os.environ.get("MODULE_FINDER_WEBHOOK_SECRET")
        if secret:
            sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-ModuleFinder-Signature"] = f"sha256={sig}"
        requests.post(url, data=body, headers=headers, timeout=(5, 10), verify=_request_verify())
    except Exception as e:
        logging.getLogger("module_finder").warning("Webhook delivery failed for %s: %s", payload.get("scan_id"), e)


def _retention_fields(finished_at):
    days = float(os.environ.get("MODULE_FINDER_RETENTION_DAYS", 30) or 0)
    if days <= 0:
        return {}
    return {"result_expires_at": finished_at + days * 86400}


def _classify_failure(exc):
    """Map an exception to (error_code, a message that is safe to show)."""
    from src.backend.core.orchestrator import ReconFailed

    if isinstance(exc, ReconFailed):
        return "no_live_hosts", str(exc)
    if isinstance(exc, FileNotFoundError):
        return "tool_missing", f"required tool not found: {exc.filename or exc}"
    return "internal", f"{type(exc).__name__}: {exc}"
