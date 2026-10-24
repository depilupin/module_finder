"""Repository tests, run against SQLite always and against Postgres when
MODULE_FINDER_TEST_POSTGRES_URL is set (e.g. a local Postgres or a throwaway
Supabase database). The same tests on both catch dialect differences that a
SQLite-only suite would miss.

Each Postgres test runs in its own schema, dropped afterwards.
"""
import os
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, inspect, text

from src.backend.database import ScanRepository

PG_URL = os.environ.get("MODULE_FINDER_TEST_POSTGRES_URL")

BACKENDS = ["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(
    not PG_URL, reason="set MODULE_FINDER_TEST_POSTGRES_URL to run against Postgres"))]


@pytest.fixture(params=BACKENDS)
def repo(request, tmp_path):
    if request.param == "sqlite":
        r = ScanRepository(f"sqlite:///{tmp_path / 'scanner.db'}")
        r.init_schema()
        yield r
        r.dispose()
        return
    schema = f"test_{uuid.uuid4().hex[:10]}"
    r = ScanRepository(PG_URL, schema=schema)
    r.init_schema()
    yield r
    r.dispose()
    engine = create_engine(PG_URL)
    with engine.begin() as conn:
        conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
    engine.dispose()


def _new(repo, priority=0, client_ref=None, created_at=None):
    sid = uuid.uuid4().hex
    return repo.create_scan(sid, "urls", {"mode": "urls", "targets": ["https://x.example/a.js"]},
                            priority=priority, client_ref=client_ref, created_at=created_at)


def test_create_and_get_omits_unset_fields_and_internal_request(repo):
    status = _new(repo, priority=3, client_ref="ref-1")
    assert status["state"] == "queued"
    assert status["priority"] == 3
    assert status["client_ref"] == "ref-1"
    assert "request" not in status
    assert "pid" not in status and "summary" not in status  # unset -> missing, not null
    full = repo.get(status["id"], include_request=True)
    assert full["request"]["targets"] == ["https://x.example/a.js"]


def test_duplicate_client_ref_returns_the_existing_scan(repo):
    first = _new(repo, client_ref="dup")
    second = repo.create_scan(uuid.uuid4().hex, "urls", {}, client_ref="dup")
    assert second["id"] == first["id"]


def test_update_rejects_unknown_fields(repo):
    sid = _new(repo)["id"]
    with pytest.raises(ValueError):
        repo.update(sid, not_a_column=1)


def test_json_columns_round_trip_nested_values(repo):
    sid = _new(repo)["id"]
    progress = {"phase": "parsing", "parsing": {"js": {"done": 3, "total": 9}}, "truncated": False}
    repo.update(sid, progress=progress, summary={"by_tier": {"high": 2}})
    status = repo.get(sid)
    assert status["progress"] == progress
    assert status["summary"]["by_tier"]["high"] == 2


def test_queue_order_is_priority_then_age(repo):
    now = time.time()
    low_old = _new(repo, priority=0, created_at=now - 30)["id"]
    high_new = _new(repo, priority=5, created_at=now)["id"]
    low_new = _new(repo, priority=0, created_at=now - 10)["id"]
    assert repo.queue_order() == [high_new, low_old, low_new]


def test_claim_takes_the_next_scan_and_only_once(repo):
    first = _new(repo, priority=9)["id"]
    second = _new(repo)["id"]
    assert repo.claim_next_queued() == first
    assert repo.get(first)["state"] == "running"
    assert repo.claim_next_queued() == second
    assert repo.claim_next_queued() is None


def test_concurrent_claims_never_hand_out_a_scan_twice(repo):
    ids = {_new(repo)["id"] for _ in range(6)}
    claimed, lock = [], threading.Lock()

    def claim_all():
        while True:
            sid = repo.claim_next_queued()
            if sid is None:
                return
            with lock:
                claimed.append(sid)

    threads = [threading.Thread(target=claim_all) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(claimed) == sorted(ids)  # every scan exactly once


def test_list_by_ids_keeps_order_skips_unknown_and_filters_state(repo):
    a, b, c = (_new(repo)["id"] for _ in range(3))
    repo.update(b, state="completed")
    assert [s["id"] for s in repo.list_by_ids([c, "0" * 32, a])] == [c, a]
    assert [s["id"] for s in repo.list_by_ids([a, b, c], states=["completed"])] == [b]


def test_count_and_list_by_state(repo):
    _new(repo); _new(repo)
    running = _new(repo)["id"]
    repo.update(running, state="running")
    assert repo.count_by_state("queued") == 2
    assert [s["id"] for s in repo.list_by_state("running")] == [running]


def _findings():
    return [
        {"dependency": "billing_sdk%", "riskTier": "CRITICAL", "classification": "SCOPED_PRIVATE_UNCLAIMED_ORG", "riskScore": 90},
        {"dependency": "internal-auth", "riskTier": "HIGH", "classification": "UNCLAIMED_PUBLIC", "riskScore": 75},
        {"dependency": "react", "riskTier": "LOW", "classification": "PUBLIC", "riskScore": 0},
        {"dependency": "React-DOM", "riskTier": "LOW", "classification": "PUBLIC", "riskScore": 0},
    ]


def test_findings_page_filters_paginates_and_facets(repo):
    sid = _new(repo)["id"]
    repo.replace_findings(sid, _findings())

    page = repo.findings_page(sid, limit=2)
    assert page["total"] == 4
    assert [f["dependency"] for f in page["items"]] == ["billing_sdk%", "internal-auth"]  # rank order
    assert page["facets"]["tier"] == {"CRITICAL": 1, "HIGH": 1, "LOW": 2}

    assert repo.findings_page(sid, offset=2, limit=2)["items"][0]["dependency"] == "react"
    assert repo.findings_page(sid, tier="critical,high")["total"] == 2
    assert repo.findings_page(sid, classification="PUBLIC")["total"] == 2


def test_findings_search_is_case_insensitive_and_treats_wildcards_literally(repo):
    sid = _new(repo)["id"]
    repo.replace_findings(sid, _findings())
    assert {f["dependency"] for f in repo.findings_page(sid, q="react")["items"]} == {"react", "React-DOM"}
    # "%" and "_" are LIKE wildcards; they must match only themselves.
    assert [f["dependency"] for f in repo.findings_page(sid, q="_sdk%")["items"]] == ["billing_sdk%"]
    assert repo.findings_page(sid, q="%")["total"] == 1


def test_replace_findings_overwrites_previous_rows(repo):
    sid = _new(repo)["id"]
    repo.replace_findings(sid, _findings())
    repo.replace_findings(sid, _findings()[:1])
    assert repo.findings_page(sid)["total"] == 1


def test_delete_scan_removes_its_findings(repo):
    sid = _new(repo)["id"]
    other = _new(repo)["id"]
    repo.replace_findings(sid, _findings())
    repo.replace_findings(other, _findings())
    assert repo.delete_scan(sid) is True
    assert repo.get(sid) is None
    assert repo.findings_page(sid)["total"] == 0
    assert repo.findings_page(other)["total"] == 4


def test_finished_before_only_returns_old_terminal_scans(repo):
    old_done = _new(repo)["id"]
    recent_done = _new(repo)["id"]
    old_running = _new(repo)["id"]
    repo.update(old_done, state="completed", finished_at=time.time() - 86400)
    repo.update(recent_done, state="failed", finished_at=time.time())
    repo.update(old_running, state="running", finished_at=time.time() - 86400)
    assert repo.finished_before(time.time() - 3600) == [old_done]


def test_init_schema_is_idempotent(repo):
    repo.init_schema()
    repo.init_schema()
    assert _new(repo)["state"] == "queued"


@pytest.mark.skipif(not PG_URL, reason="Postgres only")
def test_postgres_tables_live_in_the_configured_schema_not_public():
    schema = f"test_{uuid.uuid4().hex[:10]}"
    r = ScanRepository(PG_URL, schema=schema)
    r.init_schema()
    try:
        insp = inspect(create_engine(PG_URL))
        assert {"scans", "findings"} <= set(insp.get_table_names(schema=schema))
        assert "scans" not in insp.get_table_names(schema="public")
    finally:
        r.dispose()
        engine = create_engine(PG_URL)
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        engine.dispose()


@pytest.mark.skipif(not PG_URL, reason="Postgres only")
def test_least_privilege_role_can_start_when_schema_is_precreated():
    """The production setup: an admin pre-creates the schema for a role that may
    not create schemas. init_schema() must not need CREATE-on-database then."""
    from sqlalchemy.engine import make_url

    suffix = uuid.uuid4().hex[:8]
    role, schema = f"mf_role_{suffix}", f"mf_schema_{suffix}"
    admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as c:
            c.execute(text(f'CREATE ROLE "{role}" LOGIN PASSWORD \'pw\''))
            c.execute(text(f'CREATE SCHEMA "{schema}" AUTHORIZATION "{role}"'))
            db = c.execute(text("SELECT current_database()")).scalar()
            c.execute(text(f'REVOKE CREATE ON DATABASE "{db}" FROM PUBLIC'))
            c.execute(text(f'REVOKE CREATE ON DATABASE "{db}" FROM "{role}"'))
    except Exception as e:
        admin.dispose()
        pytest.skip(f"test database doesn't allow creating roles: {e}")

    role_url = make_url(PG_URL).set(username=role, password="pw")
    r = ScanRepository(role_url.render_as_string(hide_password=False), schema=schema)
    try:
        r.init_schema()
        assert _new(r)["state"] == "queued"
    finally:
        r.dispose()
        with admin.connect() as c:
            c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
            c.execute(text(f'DROP ROLE "{role}"'))
            c.execute(text(f'GRANT CREATE ON DATABASE "{db}" TO PUBLIC'))
        admin.dispose()
