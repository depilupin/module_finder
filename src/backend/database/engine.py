"""Engine creation for the two supported backends: SQLite (dev/tests) and
Postgres (production, e.g. Supabase)."""

import os

from sqlalchemy import create_engine, event
from sqlalchemy.pool import NullPool

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def default_database_url():
    return os.environ.get("MODULE_FINDER_DATABASE_URL") or \
        "sqlite:///" + os.path.join(PROJECT_ROOT, "output", "scanner.db")


def make_engine(url, schema, worker):
    if url.startswith("sqlite"):
        path = url.split("///", 1)[-1]
        if path and path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        engine = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False})

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):
            cur = dbapi_conn.cursor()
            # WAL: the API and every scan process share one file safely.
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
        return engine

    kwargs = {
        "pool_pre_ping": True,
        # Supabase's pooler (transaction mode) doesn't support prepared statements.
        "connect_args": {"prepare_threshold": None},
    }
    if worker:
        # Each scan is its own process; pooling there just multiplies idle connections.
        kwargs["poolclass"] = NullPool
    else:
        kwargs.update(pool_size=5, max_overflow=5)
    engine = create_engine(url, **kwargs)
    if schema:
        engine = engine.execution_options(schema_translate_map={None: schema})
    return engine
