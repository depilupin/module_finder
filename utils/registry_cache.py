"""
utils/registry_cache.py

Thread-safe persistent disk cache for registry lookup results.
Maps (registry, package_name) → isPublic with a configurable TTL.
"""

import json
import os
import time
import threading
from utils.logger import get_logger

log = get_logger()

# Default: 7 days
DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60


class RegistryCache:
    """Persistent JSON-file cache for registry lookup results.

    Storage format (on disk):
        {
            "npm:react": {"isPublic": true, "ts": 1726153200},
            "pypi:requests": {"isPublic": true, "ts": 1726153200}
        }

    Thread-safe: all reads/writes go through a lock.
    """

    def __init__(self, cache_dir: str, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        os.makedirs(cache_dir, exist_ok=True)
        self._path = os.path.join(cache_dir, "registry_cache.json")
        self._data: dict[str, dict] = {}
        self._dirty = False
        self._load()

    # ── Public API ────────────────────────────────────────────────────────

    def get(self, registry: str, name: str) -> bool | None:
        """Return cached isPublic value, or None if missing/expired."""
        key = f"{registry}:{name}"
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            if time.time() - entry.get("ts", 0) > self._ttl:
                # Expired
                del self._data[key]
                self._dirty = True
                return None
            return entry["isPublic"]

    def set(self, registry: str, name: str, is_public: bool) -> None:
        """Store a result in the cache (in-memory; call flush() to persist)."""
        key = f"{registry}:{name}"
        with self._lock:
            self._data[key] = {"isPublic": is_public, "ts": int(time.time())}
            self._dirty = True

    def bulk_set(self, results: list[tuple[str, str, bool]]) -> None:
        """Store multiple results at once: [(registry, name, is_public), ...]."""
        now = int(time.time())
        with self._lock:
            for registry, name, is_public in results:
                self._data[f"{registry}:{name}"] = {"isPublic": is_public, "ts": now}
            if results:
                self._dirty = True

    def flush(self) -> None:
        """Atomically persist the cache to disk."""
        with self._lock:
            if not self._dirty:
                return
            try:
                tmp = self._path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self._data, f)
                os.replace(tmp, self._path)
                self._dirty = False
            except Exception as e:
                log.warning(f"Failed to persist registry cache: {e}")

    # ── Internal ──────────────────────────────────────────────────────────

    def _load(self) -> None:
        """Load cache from disk, silently discarding expired entries."""
        if not os.path.exists(self._path):
            return
        try:
            with open(self._path, "r") as f:
                raw = json.load(f)
            now = time.time()
            for key, entry in raw.items():
                if now - entry.get("ts", 0) <= self._ttl:
                    self._data[key] = entry
            # If we dropped expired entries, mark dirty so next flush cleans the file
            if len(self._data) != len(raw):
                self._dirty = True
        except Exception as e:
            log.warning(f"Failed to load registry cache (starting fresh): {e}")
            self._data = {}
