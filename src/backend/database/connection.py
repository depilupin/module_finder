"""The process-wide repository: one per process (the API, and each scan
process, which inherits the database URL through the environment)."""

import os
import threading

from src.backend.database.repository import ScanRepository

_repo = None
_repo_lock = threading.Lock()


def configure(url=None, schema=None, worker=False):
    """(Re)create this process's repository. Scan processes inherit the URL
    through the environment, so set it here before any scan is launched."""
    global _repo
    with _repo_lock:
        if _repo is not None:
            _repo.dispose()
        _repo = ScanRepository(url, schema, worker)
        os.environ["MODULE_FINDER_DATABASE_URL"] = _repo.url
        if _repo.schema:
            os.environ["MODULE_FINDER_DB_SCHEMA"] = _repo.schema
        if not worker:
            _repo.init_schema()
        return _repo


def get_repository():
    global _repo
    with _repo_lock:
        if _repo is None:
            _repo = ScanRepository()
            _repo.init_schema()
        return _repo
