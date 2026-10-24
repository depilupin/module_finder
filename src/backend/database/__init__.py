"""Database layer: scan state, the queue and findings.

    from src.backend import database
    repo = database.get_repository()

models.py      table definitions
engine.py      SQLite / Postgres engine creation
repository.py  ScanRepository — every query lives here
connection.py  the process-wide instance (configure / get_repository)
"""

from src.backend.database.connection import configure, get_repository
from src.backend.database.models import TERMINAL_STATES
from src.backend.database.repository import ScanRepository

__all__ = ["configure", "get_repository", "ScanRepository", "TERMINAL_STATES"]
