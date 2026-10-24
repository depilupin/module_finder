"""Table definitions for scan state and findings (SQLAlchemy Core).

Created with `metadata.create_all()` on startup: missing tables are added,
existing ones are never altered (no migrations yet).
"""

from sqlalchemy import JSON, Boolean, Column, Float, ForeignKey, Index, Integer, MetaData, String, Table, Text

TERMINAL_STATES = {"completed", "failed", "cancelled"}

metadata = MetaData()

scans = Table(
    "scans", metadata,
    Column("id", String(32), primary_key=True),
    Column("state", String(16), nullable=False),
    Column("mode", String(16), nullable=False),
    Column("priority", Integer, nullable=False, default=0),
    Column("client_ref", String(64), unique=True),
    Column("request", JSON, nullable=False),
    Column("created_at", Float, nullable=False),
    Column("updated_at", Float, nullable=False),
    Column("started_at", Float),
    Column("finished_at", Float),
    Column("pid", Integer),
    Column("progress", JSON),
    Column("summary", JSON),
    Column("partial", Boolean),
    Column("result_expires_at", Float),
    Column("error", Text),
    Column("error_code", String(32)),
    # The dispatcher's "next scan" query and queue_position both walk this index.
    Index("ix_scans_queue", "state", "priority", "created_at"),
    Index("ix_scans_finished", "state", "finished_at"),
)

findings = Table(
    "findings", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("scan_id", String(32), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
    Column("rank", Integer, nullable=False),  # position in riskScore-descending order
    Column("dependency", Text, nullable=False),
    Column("risk_tier", String(16), nullable=False),
    Column("classification", String(40), nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("data", JSON, nullable=False),  # the full finding row, as returned by the API
    Index("ix_findings_scan_rank", "scan_id", "rank"),
    Index("ix_findings_scan_tier", "scan_id", "risk_tier"),
    Index("ix_findings_scan_class", "scan_id", "classification"),
)

# Columns exposed on the public status object (request is internal).
STATUS_FIELDS = [c.name for c in scans.columns if c.name != "request"]
UPDATABLE_FIELDS = set(STATUS_FIELDS) - {"id"}
