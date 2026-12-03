"""Thread/context-local download and parse outcome tracking."""

import contextvars
import json
import os
import threading
from contextlib import contextmanager
from utils.fast_io import json_dumps


_active_tracker = contextvars.ContextVar("module_finder_failure_tracker", default=None)


class FailureTracker:
    """Collect per-URL download and parser outcomes and optionally persist them.

    When *stream_path* is provided, failed records are appended to a persistent
    buffered file handle and successful records are discarded immediately (O(1) RAM).
    """

    def __init__(self, stream_path=None):
        self._records = []
        self._lock = threading.Lock()
        self._stream_path = stream_path
        self._stream_fh = None
        self._failure_count = 0
        if stream_path:
            os.makedirs(os.path.dirname(stream_path) or ".", exist_ok=True)
            self._stream_fh = open(stream_path, "w", encoding="utf-8", buffering=65536)

    def close(self):
        with self._lock:
            if self._stream_fh is not None:
                try:
                    self._stream_fh.flush()
                    self._stream_fh.close()
                except OSError:
                    pass
                self._stream_fh = None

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
            is_failure = (
                record["download_status"] == "failed"
                or record["parse_status"] == "failed"
            )
            with self._lock:
                if self._stream_path:
                    if is_failure:
                        self._failure_count += 1
                        try:
                            if self._stream_fh is None:
                                self._stream_fh = open(self._stream_path, "a", encoding="utf-8", buffering=65536)
                            self._stream_fh.write(json_dumps(record) + "\n")
                        except OSError:
                            pass
                else:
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
        if self._stream_path and os.path.abspath(self._stream_path) == os.path.abspath(path):
            self.close()
            with self._lock:
                return self._failure_count
        records = self.failures()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as stream:
            for record in records:
                stream.write(json_dumps(record) + "\n")
        os.replace(tmp_path, path)
        return len(records)


def record_active_download(url, *, status=None, error=None, retry_count=0):
    """Record a fetch outcome for the parser task active in this context."""
    active = _active_tracker.get()
    if active:
        active[0].record_download(
            url, status=status, error=error, retry_count=retry_count
        )
