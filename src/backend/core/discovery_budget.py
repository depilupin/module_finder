"""Size and time caps so one huge target can't grow a scan without bound.

A single DiscoveryBudget is shared (by reference) across recon, the root-file
checker and the orchestrator's parsing phase for one scan. `allow_host()` /
`allow_file()` gate adding a *new* host or file once a limit is hit — work
already queued keeps running to completion; nothing already found is discarded.

- max_hosts / max_files (config.json "limits"): hard counts. Hitting either sets
  `truncated = True` — the scan still completes normally, but the console should
  tell the user the target was larger than the configured limit.
- deadline (worker.py, from MODULE_FINDER_MAX_SCAN_HOURS / a request's max_hours):
  once reached, discovery of anything new stops and `partial = True` — the scan
  finishes processing what it already has and completes (it is not killed).
"""

import threading
import time


class DiscoveryBudget:
    def __init__(self, max_hosts=None, max_files=None, deadline=None):
        self.max_hosts = max_hosts
        self.max_files = max_files
        self.deadline = deadline  # epoch seconds, or None for no cap
        self._host_count = 0
        self._file_count = 0
        self.truncated = False
        self.partial = False
        self._lock = threading.Lock()

    def _past_deadline(self) -> bool:
        if self.deadline and time.time() >= self.deadline:
            self.partial = True
            return True
        return False

    def allow_host(self) -> bool:
        """True if one more *new* host may be added to the scan."""
        with self._lock:
            if self._past_deadline():
                return False
            if self.max_hosts is not None and self._host_count >= self.max_hosts:
                self.truncated = True
                return False
            self._host_count += 1
            return True

    def allow_file(self) -> bool:
        """True if one more *new* file/URL may be queued for parsing."""
        with self._lock:
            if self._past_deadline():
                return False
            if self.max_files is not None and self._file_count >= self.max_files:
                self.truncated = True
                return False
            self._file_count += 1
            return True

    def stopped(self) -> bool:
        """True once discovery of anything new should stop (deadline only; counts
        are enforced per-item via allow_host()/allow_file())."""
        with self._lock:
            return self._past_deadline()

    def snapshot(self) -> dict:
        with self._lock:
            return {"truncated": self.truncated, "partial": self.partial,
                    "hosts": self._host_count, "files": self._file_count}
