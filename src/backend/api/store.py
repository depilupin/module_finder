"""On-disk scan artifacts: large, write-once files that don't belong in the database.

output/api/<scan_id>/
    events.jsonl        append-only live event stream (one JSON object per line)
    scan_result.json, private.json, public_packages.json,
    findings_index.json, failures.jsonl, ...   pipeline outputs

Scan state, the queue and paginated findings live in the database — see
repository.py.
"""

import json
import os
import shutil
import threading
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCANS_DIR = os.environ.get("MODULE_FINDER_SCANS_DIR", os.path.join(PROJECT_ROOT, "output", "api"))


def scan_dir(scan_id):
    return os.path.join(SCANS_DIR, scan_id)


def ensure_scan_dir(scan_id):
    path = scan_dir(scan_id)
    os.makedirs(path, exist_ok=True)
    return path


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def delete_scan_files(scan_id):
    """Remove one scan's directory. Returns True if it existed."""
    path = scan_dir(scan_id)
    if not os.path.isdir(path):
        return False
    shutil.rmtree(path, ignore_errors=True)
    return True


class EventWriter:
    """Thread-safe appender for events.jsonl (pipeline callbacks fire from worker threads)."""

    def __init__(self, scan_id):
        ensure_scan_dir(scan_id)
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
    events, _ = read_events_from(scan_id, offset=0, after_seq=after_seq)
    return events


def read_events_from(scan_id, offset=0, after_seq=0):
    """Incremental reader for events.jsonl starting at byte *offset*.

    Returns (events, new_offset). Only advances new_offset past complete lines so
    a partially written trailing line is retried on the next poll.
    """
    path = os.path.join(scan_dir(scan_id), "events.jsonl")
    events = []
    new_offset = offset
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            while True:
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    break  # partially written line; retry next tick
                new_offset = f.tell()
                try:
                    event = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if event.get("seq", 0) > after_seq:
                    events.append(event)
    except OSError:
        pass
    return events, new_offset


def read_failures_page(scan_id, offset=0, limit=50):
    path = os.path.join(scan_dir(scan_id), "failures.jsonl")
    items = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass

    limit = max(1, min(int(limit or 50), 200))
    offset = max(0, int(offset or 0))
    return {"total": len(items), "items": items[offset:offset + limit]}
