"""Thread/context-local download and parse outcome tracking."""

import contextvars
import json
import os
import threading
from contextlib import contextmanager


_active_tracker = contextvars.ContextVar("module_finder_failure_tracker", default=None)


class FailureTracker:
    """Collect per-URL download and parser outcomes and optionally persist them."""

    def __init__(self):
        self._records = []
        self._lock = threading.Lock()

    @contextmanager
    def capture(self, url):
        record = {
            "url": url,
            "http_status": None,
            "error": None,
            "retry_count": 0,
            "download_status": "not_started",
            "parse_status": "not_started",
        }
        token = _active_tracker.set((self, record))
        try:
            yield record
        finally:
            if record["parse_status"] == "not_started":
                record["parse_status"] = (
                    "failed" if record["error"] else "not_run"
                )
            with self._lock:
                self._records.append(dict(record))
            _active_tracker.reset(token)

    def record_download(self, url, *, status=None, error=None, retry_count=0):
        active = _active_tracker.get()
        if not active:
            return
        tracker, record = active
        if tracker is not self or record["url"] != url:
            return
        record["http_status"] = status
        record["retry_count"] = max(record["retry_count"], int(retry_count or 0))
        record["download_status"] = "failed" if error else "success"
        if error:
            record["error"] = str(error)

    def record_parse(self, url, *, success, error=None):
        active = _active_tracker.get()
        if not active:
            return
        tracker, record = active
        if tracker is not self or record["url"] != url:
            return
        if error:
            record["error"] = str(error)
        record["parse_status"] = (
            "failed" if error or not success else "success"
        )
        if record["download_status"] == "not_started":
            record["download_status"] = "not_observed"
        if record["download_status"] == "failed":
            record["parse_status"] = "failed"

    def records(self):
        with self._lock:
            return [dict(record) for record in self._records]

    def failures(self):
        with self._lock:
            return [
                dict(record)
                for record in self._records
                if record["download_status"] == "failed"
                or record["parse_status"] == "failed"
            ]

    def write_jsonl(self, path):
        records = self.failures()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record) + "\n")
        os.replace(tmp_path, path)
        return len(records)


def record_active_download(url, *, status=None, error=None, retry_count=0):
    """Record a fetch outcome for the parser task active in this context."""
    active = _active_tracker.get()
    if active:
        active[0].record_download(
            url, status=status, error=error, retry_count=retry_count
        )
