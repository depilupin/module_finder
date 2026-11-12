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


class _EventLogHandler(logging.Handler):
    """Forward pipeline warnings/errors to the live event stream."""

    def __init__(self, events):
        super().__init__(level=logging.WARNING)
        self.events = events

    def emit(self, record):
        try:
            self.events.emit("log", level=record.levelname.lower(), message=record.getMessage())
        except Exception:
            pass


class _ProgressTracker:
    """Aggregates pipeline callbacks into one progress snapshot, saved to the
    database every DB_SNAPSHOT_INTERVAL seconds and emitted as "progress" events
    every EVENT_INTERVAL seconds.

    Any call that represents real work — a new host, a new file, a parsed file,
    a registry lookup, a new finding — refreshes `last_progress_at`, which the
    API's stall watchdog compares against MODULE_FINDER_STALL_MINUTES. A scan
    that keeps making progress is never stopped by the watchdog.
    """

    def __init__(self, scan_id, events, phases, repo):
        self.scan_id = scan_id
        self.events = events
        self.repo = repo
        self.phases = phases
        self.lock = threading.Lock()
        self.phase = None
        self.counts = {"subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0}
        self.parsing = {}  # category -> {"done": n, "total": m}
        self.registry = {"done": 0, "total": 0}
        self.findings_so_far = {}  # risk classification (lowercased) -> count
        self.truncated = False
        self.partial = False
        self.errors = 0
        self.last_progress_at = time.time()
        self._last_event = 0.0
        self._last_db_write = 0.0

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

    def _flush(self, force=False):
        now = time.monotonic()
        emit_event = force or now - self._last_event >= EVENT_INTERVAL
        write_db = force or now - self._last_db_write >= DB_SNAPSHOT_INTERVAL
        if not (emit_event or write_db):
            return
        snapshot = self._snapshot_locked()
        if write_db:
            self._last_db_write = now
            self.repo.update(self.scan_id, progress=snapshot)
        if emit_event:
            self._last_event = now
            self.events.emit("progress", parsing=snapshot["parsing"], enrichment=snapshot["registry"],
                             counts=snapshot["counts"], errors=self.errors)

    def flush(self):
        with self.lock:
            self._flush(force=True)

    def mark_progress(self):
        self.last_progress_at = time.time()

    def on_phase(self, phase_key):
        with self.lock:
            self.phase = phase_key
            self.mark_progress()
            self._flush(force=True)
        logging.getLogger("module_finder").info("Scan %s entered phase: %s", self.scan_id, phase_key)
        self.events.emit("phase", name=phase_key)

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
            self._flush()

    def on_parsing_start(self, counts):
        with self.lock:
            self.parsing = {cat: {"done": 0, "total": n} for cat, n in counts.items() if n}
            self.mark_progress()
            self._flush(force=True)

    def on_parsing_progress(self, task_type, advance):
        with self.lock:
            if task_type.endswith("_total"):
                cat = task_type[: -len("_total")]
                self.parsing.setdefault(cat, {"done": 0, "total": 0})["total"] += advance
            else:
                self.parsing.setdefault(task_type, {"done": 0, "total": 0})["done"] += advance
            self.mark_progress()
            self._flush()

    def on_parsing_error(self, err):
        with self.lock:
            self.errors += 1
            self.mark_progress()
        self.events.emit("error", message=str(err))

    def on_enrichment_progress(self, done, total):
        with self.lock:
            self.registry = {"done": done, "total": total}
            self.mark_progress()
            self._flush(force=(done == total))

    def on_finding(self, risk, entry_count):
        with self.lock:
            from src.backend.core.risk import tier_bucket
            bucket = tier_bucket({"classification": risk})
            self.findings_so_far[bucket] = self.findings_so_far.get(bucket, 0) + entry_count
            self.mark_progress()
            self._flush()


def _summary(scan_id, stats):
    """Headline counts for the status endpoint."""
    from src.backend.core.risk import TAKEOVER_CLASSES, is_private_finding

    data = store.read_json(os.path.join(store.scan_dir(scan_id), "scan_result.json"), {}) or {}
    entries = [e for bucket in data.values() for e in bucket]
    summary = {
        "total_entries": (stats or {}).get("total", len(entries)),
        "public": sum(1 for e in entries if e.get("isPublic") is True),
        "private": sum(1 for e in entries if is_private_finding(e)),
        "takeover_risks": sum(1 for e in entries if (e.get("classification") or e.get("confusionRisk")) in TAKEOVER_CLASSES),
        "vulnerabilities": sum(len(e.get("vulnerabilities") or []) for e in entries),
    }
    if stats and "by_tier" in stats:
        summary["by_tier"] = stats["by_tier"]
    return summary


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
    events = store.EventWriter(scan_id)
    directory = store.ensure_scan_dir(scan_id)
    request = (repo.get(scan_id, include_request=True) or {}).get("request") or {}
    exit_code = 0

    from utils.logger import get_logger
    get_logger().addHandler(_EventLogHandler(events))

    try:
        from src.backend.core.config import load_config, apply_profile
        from src.backend.core.discovery_budget import DiscoveryBudget
        from src.backend.core.orchestrator import run_pipeline, phases_for_mode, ReconFailed
        from src.backend.core.reporter import generate_report
        from utils.helpers import get_timestring
        from utils.net_guard import net_guard

        mode = MODES[request["mode"]]
        phases = phases_for_mode(mode)
        progress = _ProgressTracker(scan_id, events, phases, repo)

        max_hours = request.get("max_hours") or float(os.environ.get("MODULE_FINDER_MAX_SCAN_HOURS", 24) or 0)
        deadline = time.time() + max_hours * 3600 if max_hours else None

        repo.update(scan_id, state="running", pid=os.getpid(), started_at=time.time())
        events.emit("status", state="running")
        log = logging.getLogger("module_finder")
        log.info("Scan %s started [mode=%s, target=%s, profile=%s]",
                 scan_id, request.get("mode"), request.get("target") or (request.get("targets") or [])[:2], request.get("profile", "standard"))

        config = apply_profile(load_config(), request.get("profile"))
        if request.get("parsers"):
            config.setdefault("extractor", {})["enabled_services"] = request["parsers"]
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

        net_guard.start()
        try:
            run_pipeline(mode, target_domain, target_file, get_timestring(), result_file, directory, config,
                        callbacks, budget=budget)
        finally:
            net_guard.stop()
        progress.flush()

        # run_pipeline already announced the "report" phase.
        stats = generate_report(directory, result_file)
        if stats and stats.get("findings_index_path"):
            repo.replace_findings(scan_id, store.read_json(stats["findings_index_path"], []) or [])
        summary = _summary(scan_id, stats)
        budget_snap = budget.snapshot()
        finished_at = time.time()
        fields = {"state": "completed", "finished_at": finished_at, "summary": summary,
                  "partial": budget_snap["partial"] or budget_snap["truncated"]}
        fields.update(_retention_fields(finished_at))
        repo.update(scan_id, **fields)
        events.emit("status", state="completed", summary=summary, partial=fields["partial"])
        log.info("Scan %s completed successfully. Summary: %s", scan_id, summary)
    except ScanCancelled:
        finished_at = time.time()
        repo.update(scan_id, state="cancelled", finished_at=finished_at, **_retention_fields(finished_at))
        events.emit("status", state="cancelled")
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
        events.emit("status", state="failed", error=message, error_code=code)
    finally:
        # Parser worker threads may still be draining; never let them keep the
        # process alive after the outcome has been recorded.
        logging.shutdown()
        os._exit(exit_code)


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
    return "internal", "internal error; see server logs for details"
