"""Scan state and findings, stored in SQL through SQLAlchemy.

One implementation serves both backends; the URL picks which one:

    MODULE_FINDER_DATABASE_URL=sqlite:///output/scanner.db          # dev / tests (default)
    MODULE_FINDER_DATABASE_URL=postgresql+psycopg://...supabase...  # production

The API and the worker only ever call `ScanRepository` methods, so storage can
change without touching them. Large write-once artifacts (full results JSON,
events.jsonl, failures.jsonl) stay as files — see src/backend/api/store.py.
"""

import os
import time

from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import IntegrityError

from src.backend.database.engine import default_database_url, make_engine
from src.backend.database.models import (
    STATUS_FIELDS, TERMINAL_STATES, UPDATABLE_FIELDS, findings, metadata, scans,
)


class ScanRepository:
    def __init__(self, url=None, schema=None, worker=False):
        self.url = url or default_database_url()
        is_pg = self.url.startswith("postgresql")
        self.schema = (schema if schema is not None
                       else os.environ.get("MODULE_FINDER_DB_SCHEMA", "scanner")) if is_pg else None
        self.engine = make_engine(self.url, self.schema, worker)

    def init_schema(self):
        """Create the schema/tables if missing. Never alters existing tables."""
        with self.engine.begin() as conn:
            if self.schema:
                # Check first: Postgres demands CREATE-on-database even for
                # "CREATE SCHEMA IF NOT EXISTS" when the schema already exists, and a
                # least-privilege role (schema pre-created by an admin) doesn't have it.
                exists = conn.execute(
                    text("SELECT 1 FROM pg_namespace WHERE nspname = :name"), {"name": self.schema}
                ).first()
                if not exists:
                    conn.execute(text(f'CREATE SCHEMA "{self.schema}"'))
            metadata.create_all(conn)

    def dispose(self):
        self.engine.dispose()

    # ── Scans ────────────────────────────────────────────────────────────

    @staticmethod
    def _status(row, include_request=False):
        if row is None:
            return None
        data = dict(row._mapping)
        out = {k: data[k] for k in STATUS_FIELDS if data.get(k) is not None}
        if include_request:
            out["request"] = data.get("request")
        return out

    def create_scan(self, scan_id, mode, request, priority=0, client_ref=None, created_at=None):
        """Insert a queued scan. If client_ref is already taken (a concurrent retry),
        returns that existing scan instead."""
        now = created_at or time.time()
        try:
            with self.engine.begin() as conn:
                conn.execute(insert(scans).values(
                    id=scan_id, state="queued", mode=mode, priority=priority, client_ref=client_ref,
                    request=request, created_at=now, updated_at=now,
                ))
        except IntegrityError:
            if client_ref:
                existing = self.get_by_client_ref(client_ref)
                if existing:
                    return existing
            raise
        return self.get(scan_id)

    def get(self, scan_id, include_request=False):
        with self.engine.connect() as conn:
            row = conn.execute(select(scans).where(scans.c.id == scan_id)).first()
        return self._status(row, include_request)

    def get_by_client_ref(self, client_ref):
        if not client_ref:
            return None
        with self.engine.connect() as conn:
            row = conn.execute(select(scans).where(scans.c.client_ref == client_ref)).first()
        return self._status(row)

    def update(self, scan_id, **fields):
        unknown = set(fields) - UPDATABLE_FIELDS
        if unknown:
            raise ValueError(f"unknown scan fields: {sorted(unknown)}")
        fields["updated_at"] = time.time()
        with self.engine.begin() as conn:
            conn.execute(update(scans).where(scans.c.id == scan_id).values(**fields))
        return self.get(scan_id)

    def list_recent(self, limit=50, states=None, include_request=False):
        query = select(scans).order_by(scans.c.updated_at.desc()).limit(limit)
        if states:
            query = query.where(scans.c.state.in_(states))
        with self.engine.connect() as conn:
            return [self._status(r, include_request=include_request) for r in conn.execute(query)]

    def list_by_ids(self, ids, states=None):
        """The given scans, in the given order; unknown ids are skipped."""
        if not ids:
            return []
        query = select(scans).where(scans.c.id.in_(ids))
        if states:
            query = query.where(scans.c.state.in_(states))
        with self.engine.connect() as conn:
            by_id = {r.id: self._status(r) for r in conn.execute(query)}
        return [by_id[i] for i in ids if i in by_id]

    def list_by_state(self, state):
        with self.engine.connect() as conn:
            return [self._status(r) for r in conn.execute(select(scans).where(scans.c.state == state))]

    def count_by_state(self, state):
        with self.engine.connect() as conn:
            return conn.execute(select(func.count()).select_from(scans).where(scans.c.state == state)).scalar_one()

    def queue_order(self):
        """Queued scan ids in dispatch order (highest priority, then oldest)."""
        query = (select(scans.c.id).where(scans.c.state == "queued")
                 .order_by(scans.c.priority.desc(), scans.c.created_at, scans.c.id))
        with self.engine.connect() as conn:
            return [r.id for r in conn.execute(query)]

    def claim_next_queued(self):
        """Atomically move the next queued scan to "running" and return its id.

        A conditional UPDATE (… WHERE state = 'queued') makes the claim atomic on
        both SQLite and Postgres: if two dispatchers pick the same candidate, only
        one UPDATE matches a row and the other moves on to the next candidate.
        """
        for scan_id in self.queue_order()[:20]:
            now = time.time()
            with self.engine.begin() as conn:
                result = conn.execute(
                    update(scans)
                    .where(scans.c.id == scan_id, scans.c.state == "queued")
                    .values(state="running", started_at=now, updated_at=now)
                )
            if result.rowcount == 1:
                return scan_id
        return None

    def cancel_if_queued(self, scan_id):
        """Atomically move a queued scan to 'cancelled'. Returns True if it was cancelled."""
        now = time.time()
        with self.engine.begin() as conn:
            result = conn.execute(
                update(scans)
                .where(scans.c.id == scan_id, scans.c.state == "queued")
                .values(state="cancelled", finished_at=now, updated_at=now)
            )
        return result.rowcount == 1

    def finished_before(self, cutoff):
        query = select(scans.c.id).where(scans.c.state.in_(TERMINAL_STATES), scans.c.finished_at < cutoff)
        with self.engine.connect() as conn:
            return [r.id for r in conn.execute(query)]

    def delete_scan(self, scan_id):
        with self.engine.begin() as conn:
            conn.execute(delete(findings).where(findings.c.scan_id == scan_id))
            result = conn.execute(delete(scans).where(scans.c.id == scan_id))
        return result.rowcount == 1

    # ── Findings ─────────────────────────────────────────────────────────

    def replace_findings(self, scan_id, rows):
        """Store a scan's findings. *rows* must already be riskScore-descending."""
        values = [{
            "scan_id": scan_id,
            "rank": i,
            "dependency": str(row.get("dependency") or ""),
            "risk_tier": str(row.get("riskTier") or "").upper(),
            "classification": str(row.get("classification") or "").upper(),
            "risk_score": int(row.get("riskScore") or 0),
            "data": row,
        } for i, row in enumerate(rows)]
        with self.engine.begin() as conn:
            conn.execute(delete(findings).where(findings.c.scan_id == scan_id))
            for start in range(0, len(values), 1000):
                conn.execute(insert(findings), values[start:start + 1000])

    def replace_findings_from_jsonl(self, scan_id, jsonl_path, batch_size=1000):
        """Stream findings from a JSONL file into SQL in fixed-size batches (O(batch_size) RAM)."""
        import json

        with self.engine.begin() as conn:
            conn.execute(delete(findings).where(findings.c.scan_id == scan_id))
            if not jsonl_path or not os.path.exists(jsonl_path):
                return
            batch = []
            rank = 0
            with open(jsonl_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    batch.append({
                        "scan_id": scan_id,
                        "rank": rank,
                        "dependency": str(row.get("dependency") or ""),
                        "risk_tier": str(row.get("riskTier") or "").upper(),
                        "classification": str(row.get("classification") or "").upper(),
                        "risk_score": int(row.get("riskScore") or 0),
                        "data": row,
                    })
                    rank += 1
                    if len(batch) >= batch_size:
                        conn.execute(insert(findings), batch)
                        batch.clear()
            if batch:
                conn.execute(insert(findings), batch)

    def findings_page(self, scan_id, tier=None, classification=None, q=None, offset=0, limit=50):
        """Filter + paginate a scan's findings. Returns {total, items, facets}."""
        conditions = [findings.c.scan_id == scan_id]
        if tier:
            conditions.append(findings.c.risk_tier.in_([t.strip().upper() for t in tier.split(",") if t.strip()]))
        if classification:
            conditions.append(findings.c.classification.in_(
                [c.strip().upper() for c in classification.split(",") if c.strip()]))
        if q and q.strip():
            conditions.append(findings.c.dependency.icontains(q.strip(), autoescape=True))

        limit = max(1, min(int(limit or 50), 200))
        offset = max(0, int(offset or 0))
        with self.engine.connect() as conn:
            total = conn.execute(select(func.count()).select_from(findings).where(*conditions)).scalar_one()
            items = [r.data for r in conn.execute(
                select(findings.c.data).where(*conditions).order_by(findings.c.rank).offset(offset).limit(limit))]
            facets = {"tier": {}, "classification": {}}
            for col, key in ((findings.c.risk_tier, "tier"), (findings.c.classification, "classification")):
                for value, count in conn.execute(select(col, func.count()).where(*conditions).group_by(col)):
                    facets[key][value] = count
        return {"total": total, "items": items, "facets": facets}
