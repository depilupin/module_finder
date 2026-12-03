"""Fast JSON and ephemeral tmpfs (/dev/shm) helpers with zero-dependency fallbacks.

- Uses `orjson` when installed (5x-10x faster C/Rust JSON parsing/serialization),
  transparently falling back to stdlib `json`.
- Prefers Linux `/dev/shm` (RAM tmpfs) for short-lived parser download temp files
  when at least 128 MiB of free space is available, avoiding Docker overlayfs I/O.
"""

import json as _stdlib_json
import os
import shutil
import tempfile

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


def json_loads(data):
    if _orjson is not None:
        return _orjson.loads(data)
    return _stdlib_json.loads(data)


def json_dumps(obj) -> str:
    if _orjson is not None:
        return _orjson.dumps(obj).decode("utf-8")
    return _stdlib_json.dumps(obj)


_SHM_DIR = "/dev/shm"
_MIN_SHM_FREE_BYTES = 128 * 1024 * 1024  # 128 MiB headroom


def fast_temp_dir() -> str | None:
    """Return `/dev/shm` when writable with >= 128 MiB free, else None (system temp)."""
    if os.path.isdir(_SHM_DIR) and os.access(_SHM_DIR, os.W_OK | os.X_OK):
        try:
            usage = shutil.disk_usage(_SHM_DIR)
            if usage.free >= _MIN_SHM_FREE_BYTES:
                return _SHM_DIR
        except OSError:
            pass
    return None


def fast_mkstemp(prefix: str = "mf_", suffix: str = ".tmp") -> tuple[int, str]:
    """Create a temp file on `/dev/shm` when safe, falling back to default temp dir."""
    tdir = fast_temp_dir()
    if tdir:
        try:
            return tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=tdir)
        except OSError:
            pass
    return tempfile.mkstemp(prefix=prefix, suffix=suffix)
