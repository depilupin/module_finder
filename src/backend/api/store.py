"""On-disk scan storage: one directory per scan, no database.

output/api/<scan_id>/
    request.json      the submitted scan request
    status.json       current state (queued/running/completed/failed/cancelled)
    events.jsonl      append-only live event stream (one JSON object per line)
    scan_result.json, private.json, public_packages.json, ...   pipeline outputs
"""

import json
import os
import threading
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCANS_DIR = os.environ.get("MODULE_FINDER_SCANS_DIR", os.path.join(PROJECT_ROOT, "output", "api"))

TERMINAL_STATES = {"completed", "failed", "cancelled"}


def scan_dir(scan_id):
    return os.path.join(SCANS_DIR, scan_id)


def _write_json_atomic(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def read_status(scan_id):
    return read_json(os.path.join(scan_dir(scan_id), "status.json"))


def write_status(scan_id, **fields):
    path = os.path.join(scan_dir(scan_id), "status.json")
    status = read_json(path, {}) or {}
    status.update(fields, updated_at=time.time())
    _write_json_atomic(path, status)
    return status


def list_scan_ids():
    if not os.path.isdir(SCANS_DIR):
        return []
    return sorted(
        (d for d in os.listdir(SCANS_DIR) if os.path.isfile(os.path.join(SCANS_DIR, d, "status.json"))),
        key=lambda d: os.path.getmtime(os.path.join(SCANS_DIR, d, "status.json")),
        reverse=True,
    )


class EventWriter:
    """Thread-safe appender for events.jsonl (pipeline callbacks fire from worker threads)."""

    def __init__(self, scan_id):
        self.path = os.path.join(scan_dir(scan_id), "events.jsonl")
        self._lock = threading.Lock()
        self._seq = sum(1 for _ in open(self.path, encoding="utf-8")) if os.path.exists(self.path) else 0

    def emit(self, event_type, **data):
        with self._lock:
            self._seq += 1
            event = {"seq": self._seq, "ts": time.time(), "type": event_type, **data}
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")


def read_events(scan_id, after_seq=0):
    """Return events with seq > after_seq."""
    path = os.path.join(scan_dir(scan_id), "events.jsonl")
    events = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue  # partially written last line; picked up on the next read
                if event.get("seq", 0) > after_seq:
                    events.append(event)
    except OSError:
        pass
    return events
