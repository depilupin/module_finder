"""Runs one scan in its own process and reports progress through the scan store.

Each scan gets a dedicated process (and process group) because the pipeline uses
process-wide state (NetGuard, service registry, parser daemon pools) and spawns
child processes (subfinder, katana, Node/PHP/Java daemons). Cancelling a scan
signals the whole group so nothing is left running.
"""

import json
import logging
import os
import signal
import threading
import time

from src.backend.api import store

MODES = {"domain": "1", "alive_hosts": "2", "urls": "3"}
PROGRESS_INTERVAL = 1.0  # seconds between progress events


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


class _Progress:
    """Aggregates per-file callbacks into throttled progress events."""

    def __init__(self, events):
        self.events = events
        self.lock = threading.Lock()
        self.parsing = {}  # category -> {"done": n, "total": m}
        self.enrichment = {"done": 0, "total": 0}
        self.errors = 0
        self._last = 0.0

    def _flush(self, force=False):
        now = time.monotonic()
        if force or now - self._last >= PROGRESS_INTERVAL:
            self._last = now
            self.events.emit("progress", parsing=self.parsing, enrichment=self.enrichment, errors=self.errors)

    def on_parsing_start(self, counts):
        with self.lock:
            self.parsing = {cat: {"done": 0, "total": n} for cat, n in counts.items() if n}
            self._flush(force=True)

    def on_parsing_progress(self, task_type, advance):
        with self.lock:
            if task_type.endswith("_total"):
                cat = task_type[: -len("_total")]
                self.parsing.setdefault(cat, {"done": 0, "total": 0})["total"] += advance
            else:
                self.parsing.setdefault(task_type, {"done": 0, "total": 0})["done"] += advance
            self._flush()

    def on_parsing_error(self, err):
        with self.lock:
            self.errors += 1
        self.events.emit("error", message=str(err))

    def on_enrichment_progress(self, done, total):
        with self.lock:
            self.enrichment = {"done": done, "total": total}
            self._flush(force=(done == total))

    def flush(self):
        with self.lock:
            self._flush(force=True)


def _summary(scan_id, stats):
    """Headline counts for the status endpoint."""
    from src.backend.core.risk import TAKEOVER_CLASSES, is_private_finding

    data = store.read_json(os.path.join(store.scan_dir(scan_id), "scan_result.json"), {}) or {}
    entries = [e for bucket in data.values() for e in bucket]
    return {
        "total_entries": (stats or {}).get("total", len(entries)),
        "public": sum(1 for e in entries if e.get("isPublic") is True),
        "private": sum(1 for e in entries if is_private_finding(e)),
        "takeover_risks": sum(1 for e in entries if (e.get("classification") or e.get("confusionRisk")) in TAKEOVER_CLASSES),
        "vulnerabilities": sum(len(e.get("vulnerabilities") or []) for e in entries),
    }


def run_scan(scan_id):
    """Process entry point: run the pipeline for *scan_id* and record the outcome."""
    os.setpgrp()  # own process group so cancellation reaches every child process

    def _on_sigterm(signum, frame):
        raise ScanCancelled()

    signal.signal(signal.SIGTERM, _on_sigterm)
    # Daemons and recon tools share our group; they receive SIGTERM directly on cancel.
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    events = store.EventWriter(scan_id)
    directory = store.scan_dir(scan_id)
    request = store.read_json(os.path.join(directory, "request.json"), {}) or {}
    progress = _Progress(events)
    exit_code = 0

    from utils.logger import get_logger
    get_logger().addHandler(_EventLogHandler(events))

    try:
        from src.backend.core.config import load_config
        from src.backend.core.orchestrator import run_pipeline
        from src.backend.core.reporter import generate_report
        from utils.helpers import get_timestring
        from utils.net_guard import net_guard

        store.write_status(scan_id, state="running", pid=os.getpid(), started_at=time.time())
        events.emit("status", state="running")

        config = load_config()
        if request.get("parsers"):
            config.setdefault("extractor", {})["enabled_services"] = request["parsers"]

        mode = MODES[request["mode"]]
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
            "on_phase": lambda msg: events.emit("phase", name=msg),
            "on_parsing_start": progress.on_parsing_start,
            "on_parsing_progress": progress.on_parsing_progress,
            "on_parsing_error": progress.on_parsing_error,
            "on_enrichment_progress": progress.on_enrichment_progress,
        }

        net_guard.start()
        try:
            run_pipeline(mode, target_domain, target_file, get_timestring(), result_file, directory, config, callbacks)
        finally:
            net_guard.stop()
        progress.flush()

        events.emit("phase", name="Generating report")
        stats = generate_report(directory, result_file)
        summary = _summary(scan_id, stats)
        store.write_status(scan_id, state="completed", finished_at=time.time(), summary=summary)
        events.emit("status", state="completed", summary=summary)
    except ScanCancelled:
        store.write_status(scan_id, state="cancelled", finished_at=time.time())
        events.emit("status", state="cancelled")
    except BaseException as e:  # noqa: BLE001 — record every failure for the API
        exit_code = 1
        store.write_status(scan_id, state="failed", finished_at=time.time(), error=str(e) or type(e).__name__)
        events.emit("status", state="failed", error=str(e) or type(e).__name__)
    finally:
        # Parser worker threads may still be draining; never let them keep the
        # process alive after the outcome has been recorded.
        logging.shutdown()
        os._exit(exit_code)


def write_request(scan_id, request):
    directory = store.scan_dir(scan_id)
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "request.json"), "w", encoding="utf-8") as f:
        json.dump(request, f, indent=2)
