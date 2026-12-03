"""Disk-backed deduplication set for large URL/path lists (stdlib SQLite).

Keeps RAM usage bounded (< 5 MB) even when crawling hundreds of thousands of URLs,
and automatically removes its backing temp file on close().
"""

import hashlib
import os
import sqlite3
import tempfile
import threading
from utils.fast_io import fast_mkstemp


class DiskSet:
    """Thread-safe disk-backed string set using SQLite + a small in-memory hot set."""

    _HOT_LIMIT = 65536

    def __init__(self, path: str | None = None):
        self._lock = threading.Lock()
        self._owns_file = path is None
        if path is None:
            fd, path = fast_mkstemp(prefix="mf_set_", suffix=".db")
            os.close(fd)
        self._path = path
        self._hot: set[bytes] = set()
        self._count = 0
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=OFF")
        self._conn.execute("PRAGMA synchronous=OFF")
        self._conn.execute("PRAGMA temp_store=MEMORY")
        self._conn.execute("CREATE TABLE IF NOT EXISTS seen (h BLOB PRIMARY KEY)")
        self._closed = False

    @staticmethod
    def _digest(value: str) -> bytes:
        return hashlib.blake2b(value.encode("utf-8", errors="replace"), digest_size=16).digest()

    def add(self, value: str) -> bool:
        """Add *value* to the set. Returns True if it was new, False if already present."""
        h = self._digest(value)
        with self._lock:
            if self._closed:
                return False
            if h in self._hot:
                return False
            cur = self._conn.execute("INSERT OR IGNORE INTO seen (h) VALUES (?)", (h,))
            if cur.rowcount == 0:
                return False
            self._count += 1
            if len(self._hot) < self._HOT_LIMIT:
                self._hot.add(h)
            return True

    def __contains__(self, value: str) -> bool:
        h = self._digest(value)
        with self._lock:
            if self._closed:
                return False
            if h in self._hot:
                return True
            row = self._conn.execute("SELECT 1 FROM seen WHERE h = ?", (h,)).fetchone()
            return row is not None

    def __len__(self) -> int:
        with self._lock:
            return self._count

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._hot.clear()
            try:
                self._conn.close()
            except Exception:
                pass
        if self._owns_file and self._path and os.path.exists(self._path):
            try:
                os.unlink(self._path)
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
