# Database

How the scanner stores scan state, the queue and findings: where the code is,
what the tables look like, how each backend is configured, and how to change
it safely.

- [At a glance](#at-a-glance)
- [Code layout](#code-layout)
- [What's in the database, and what isn't](#whats-in-the-database-and-what-isnt)
- [Schema](#schema)
- [Backends and configuration](#backends-and-configuration)
- [Setting up Supabase](#setting-up-supabase)
- [How the scanner uses it](#how-the-scanner-uses-it)
- [Repository reference](#repository-reference)
- [Changing the schema (no migrations yet)](#changing-the-schema-no-migrations-yet)
- [Testing](#testing)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [The registry cache (a separate database)](#the-registry-cache-a-separate-database)

---

## At a glance

| | |
|---|---|
| **Library** | SQLAlchemy 2.1 (Core, not the ORM), psycopg 3 for Postgres |
| **Development / tests** | SQLite, a single file at `output/scanner.db` (the default) |
| **Production** | Postgres in a dedicated Supabase project |
| **Choosing one** | `MODULE_FINDER_DATABASE_URL`. The same code runs on both. |
| **Tables** | `scans` (one row per scan, including the queue) and `findings` (one row per finding) |
| **Schema changes** | Tables are created on startup and never altered. No migration tool yet. |
| **Code** | `src/backend/database/` |

---

## Code layout

```
src/backend/database/
├── __init__.py      public entry point: configure, get_repository, ScanRepository, TERMINAL_STATES
├── models.py        table definitions (scans, findings) and the scan state vocabulary
├── engine.py        engine creation: SQLite settings, Postgres pooler settings, schema mapping
├── repository.py    ScanRepository — every SQL query in the project lives here
└── connection.py    the one repository per process (configure / get_repository)
```

The rest of the code talks to the database only through this package:

```python
from src.backend import database

repo = database.get_repository()
status = repo.get(scan_id)
```

| Caller | What it does with the database |
|---|---|
| `src/backend/api/app.py` (API process) | Creates scans, claims queued scans for the dispatcher, reads status and findings, reconciles crashed scans, cancels, deletes, runs retention |
| `src/backend/api/worker.py` (one process per scan) | Marks its scan running, saves progress snapshots, writes the final status and the findings |

Nothing else in the project imports SQLAlchemy. A storage change stays inside
`src/backend/database/`.

---

## What's in the database, and what isn't

The database holds what has to be **queried**: state, the queue and findings.
Large files that are written once and only ever read whole stay on disk in
`MODULE_FINDER_SCANS_DIR/<scan_id>/` (handled by `src/backend/api/store.py`).

| In the database | On disk |
|---|---|
| Scan status, timestamps, progress snapshot, summary, error | `events.jsonl` (the live event stream) |
| The queue (queued scans, priority, order) | `scan_result.json`, `private.json`, `public_packages.json` (full results download) |
| The original request | `failures.jsonl` (files that failed to download or parse) |
| Findings, one row each, for filtering and paging | Parser intermediates (`scan_result.jsonl`, `findings_index.json`, …) |

Deleting a scan (retention or `DELETE /scans/{id}/data`) removes **both** its
rows and its directory.

---

## Schema

Defined in `src/backend/database/models.py`. Timestamps are Unix epoch
**seconds** as floats, matching the API.

### `scans`

One row per scan. The queue is simply the rows with `state = 'queued'`.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | `varchar(32)` | no | Primary key. 32 hex characters. |
| `state` | `varchar(16)` | no | `queued`, `running`, `completed`, `failed`, `cancelled` |
| `mode` | `varchar(16)` | no | `domain`, `alive_hosts`, `urls` |
| `priority` | `integer` | no | 0–9, default 0. Higher leaves the queue first. |
| `client_ref` | `varchar(64)` | yes | **Unique.** The caller's idempotency key. |
| `request` | `JSON` | no | The original `POST /scans` body. Internal: never returned by the API. |
| `created_at` | `float` | no | |
| `updated_at` | `float` | no | Set on every update. |
| `started_at` | `float` | yes | Set when the scan is claimed from the queue. |
| `finished_at` | `float` | yes | Set on `completed` / `failed` / `cancelled`. |
| `pid` | `integer` | yes | The scan's process ID (used to detect crashes and to cancel). |
| `progress` | `JSON` | yes | The live progress snapshot. Shape in [API.md](API.md#the-persisted-progress-snapshot). |
| `summary` | `JSON` | yes | Headline counts, including `by_tier`. Set on completion. |
| `partial` | `boolean` | yes | The scan hit its time or size budget. |
| `result_expires_at` | `float` | yes | When retention will delete it. |
| `error` | `text` | yes | Safe-to-show failure message. |
| `error_code` | `varchar(32)` | yes | `stalled`, `no_live_hosts`, `tool_missing`, `process_died`, `internal` |

| Index | Columns | Used by |
|---|---|---|
| primary key | `id` | Every lookup by ID |
| unique | `client_ref` | Duplicate-request detection |
| `ix_scans_queue` | `state, priority, created_at` | Picking the next scan, queue position, counting by state |
| `ix_scans_finished` | `state, finished_at` | Retention |

The API returns every column except `request`. Columns that are `NULL` are
left **out** of the JSON rather than sent as `null`. That's the documented API
behaviour for optional fields.

### `findings`

One row per finding of a completed scan, so the findings page can filter,
count and paginate in SQL.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | `integer` | no | Auto-increment primary key. |
| `scan_id` | `varchar(32)` | no | Foreign key to `scans.id`, `ON DELETE CASCADE`. |
| `rank` | `integer` | no | Position in `riskScore`-descending order (0 = highest risk). Pages are ordered by this. |
| `dependency` | `text` | no | Package name. Searched by `q`, case-insensitively. |
| `risk_tier` | `varchar(16)` | no | Uppercase: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `classification` | `varchar(40)` | no | Uppercase, e.g. `UNCLAIMED_PUBLIC` |
| `risk_score` | `integer` | no | 0–100 |
| `data` | `JSON` | no | The complete finding exactly as the API returns it. |

| Index | Columns | Used by |
|---|---|---|
| `ix_findings_scan_rank` | `scan_id, rank` | Ordered pages |
| `ix_findings_scan_tier` | `scan_id, risk_tier` | `tier=` filter and tier counts |
| `ix_findings_scan_class` | `scan_id, classification` | `classification=` filter and counts |

The filter columns are copied out of `data` so they can be indexed. `data`
itself is what the API sends, so adding a field to findings doesn't need a
schema change.

### Type mapping

SQLAlchemy picks the native type on each backend:

| Generic | SQLite | Postgres |
|---|---|---|
| `JSON` | `JSON` (stored as text) | `JSON` |
| `Float` | `REAL` | `double precision` |
| `String(n)` | `VARCHAR(n)` | `varchar(n)` |
| `Text` | `TEXT` | `text` |

---

## Backends and configuration

| Variable | Default | Purpose |
|---|---|---|
| `MODULE_FINDER_DATABASE_URL` | `sqlite:///<project>/output/scanner.db` | Which database to use. |
| `MODULE_FINDER_DB_SCHEMA` | `scanner` | Postgres schema for the tables. Ignored on SQLite. **Never `public`.** |
| `MODULE_FINDER_PROGRESS_INTERVAL` | `3` | Seconds between progress snapshots each running scan writes to the database. |

All of them can go in `.env` (see [.env.example](.env.example)).

### SQLite (development and tests)

```
MODULE_FINDER_DATABASE_URL=sqlite:///output/scanner.db
```

Set automatically on every connection (`engine.py`):

| Setting | Why |
|---|---|
| `journal_mode=WAL` | The API and every scan process share one file. WAL lets them read while another writes. |
| `busy_timeout=30000` | A writer waits up to 30 s for the lock instead of failing at once. |
| `foreign_keys=ON` | SQLite ignores foreign keys unless this is set. |

SQLite works for **one machine** only. The file must sit on a local disk:
network filesystems break SQLite's locking.

### Postgres (production)

```
MODULE_FINDER_DATABASE_URL=postgresql+psycopg://module_finder.<project-ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres?sslmode=require
MODULE_FINDER_DB_SCHEMA=scanner
```

- The driver must be `postgresql+psycopg` (psycopg 3).
- Prepared statements are disabled (`prepare_threshold=None`), because
  Supabase's pooler in transaction mode (port 6543) doesn't support them. The
  direct connection (port 5432) works too.
- Every query runs in `MODULE_FINDER_DB_SCHEMA`. Tables are defined without a
  schema, and `schema_translate_map` maps them onto it.
- The scanner creates the schema if it's missing, but only checks for it if it
  already exists, so a role without permission to create schemas works when
  an admin created the schema in advance.

### Connections

| Process | Pool | Why |
|---|---|---|
| API | 5 connections, up to 5 extra | Serves requests and the supervisor thread |
| Each scan process | None (`NullPool`): a connection per query, closed right away | There can be many scan processes; idle pooled connections would add up |

At peak, plan for about **10 + `MODULE_FINDER_MAX_SCANS`** connections.

---

## Setting up Supabase

Use a **dedicated Supabase project** for the scanner, not your app's project.
Run this once in the SQL editor as the `postgres` user:

```sql
-- The scanner's own login. Use a long random password.
create role module_finder login password '<long-random-password>';

-- Its own schema, owned by that role. The scanner creates its tables in it.
create schema scanner authorization module_finder;
```

Then:

1. Set `MODULE_FINDER_DATABASE_URL` to the **pooler** connection string for
   that role (*Project settings → Database → Connection pooling*). The pooler
   username is `module_finder.<project-ref>`. Add `?sslmode=require`.
2. Keep `MODULE_FINDER_DB_SCHEMA=scanner`.
3. **Don't add `scanner` to *API settings → Exposed schemas*,** and never use
   `public`. Supabase serves exposed schemas through its REST API to anyone
   holding the project's anon key. Scan targets, internal package names and
   findings must not be readable that way.
4. Start the API. It creates `scans` and `findings` in `scanner`, and `GET
   /health` shows `"database": true`.

Why a separate role: the scanner downloads and parses untrusted code from the
internet. If it were ever compromised, a role that only owns `scanner` can't
read or change anything else. That's tested: the role can't create objects in
`public`, and the scanner still starts.

More operational detail is in [DEPLOY.md](DEPLOY.md) §11.

---

## How the scanner uses it

### A scan's life in the database

```
POST /scans ──▶ INSERT  state=queued
                   │
dispatcher ────────▶ UPDATE state=running, started_at   (atomic claim — see below)
                   │
scan process ──────▶ UPDATE pid, started_at
                   ├─▶ UPDATE progress   every MODULE_FINDER_PROGRESS_INTERVAL seconds
                   ├─▶ INSERT findings   (one row each, replacing any earlier rows)
                   └─▶ UPDATE state=completed | failed | cancelled, finished_at, summary, ...
                   │
retention / DELETE /scans/{id}/data ─▶ DELETE findings, DELETE scan  (+ remove the directory)
```

### Claiming from the queue

`claim_next_queued()` reads the next candidates in queue order (highest
priority, then oldest), then tries a **conditional update** on each:

```sql
UPDATE scans SET state = 'running', started_at = :now, updated_at = :now
WHERE id = :candidate AND state = 'queued';
```

If two dispatchers pick the same scan, only one update matches a row. The
other gets a row count of 0 and moves to the next candidate. A scan can never
be launched twice. This works identically on SQLite and Postgres, so the code
doesn't need Postgres-only `FOR UPDATE SKIP LOCKED`. A test runs 8 threads
against 6 queued scans and checks that each one is claimed exactly once.

The API also holds an in-process lock across dispatching and its crash check.
Otherwise the crash check could see a scan that's claimed but whose process
hasn't started yet, and mark it failed.

### Detecting crashed and stuck scans

The API's supervisor thread runs every 2 seconds. For each `running` row:

- **Crashed:** if its process isn't alive (by the API's own process handle, or
  `pid`), the row becomes `failed` with `error_code: "process_died"`.
- **Stuck:** if `progress.updated_at` hasn't moved for
  `MODULE_FINDER_STALL_MINUTES`, the scan's processes are stopped and the row
  becomes `failed` with `error_code: "stalled"`.

### Progress writes

Each running scan saves its progress snapshot at most every
`MODULE_FINDER_PROGRESS_INTERVAL` seconds (default 3), plus immediately when
the phase changes. The live event stream (`events.jsonl`) still updates every
second, so the console stays live while a remote database sees about one write
per scan every few seconds.

### Duplicate requests

`client_ref` has a unique index. `POST /scans` first looks it up. If two
identical requests race past that check, the second insert hits the unique
index, and the repository returns the scan the first one created.

---

## Repository reference

All methods are on `ScanRepository` (`src/backend/database/repository.py`).
Status dicts leave out `NULL` columns and never include `request` unless asked.

| Method | Purpose |
|---|---|
| `init_schema()` | Create the schema (Postgres) and missing tables. Never alters existing ones. |
| `dispose()` | Close the engine's connections. |
| `create_scan(scan_id, mode, request, priority=0, client_ref=None, created_at=None)` | Insert a queued scan; on a `client_ref` clash, return the existing scan. |
| `get(scan_id, include_request=False)` | One scan, or `None`. |
| `get_by_client_ref(client_ref)` | The scan with that idempotency key, or `None`. |
| `update(scan_id, **fields)` | Change status columns; sets `updated_at`. Unknown column names raise `ValueError`. |
| `list_recent(limit=50, states=None)` | Most recently updated scans, optionally filtered by state. |
| `list_by_ids(ids, states=None)` | Exactly those scans, in that order; unknown IDs skipped. |
| `list_by_state(state)` / `count_by_state(state)` | Scans in one state / how many. |
| `queue_order()` | Queued scan IDs in dispatch order. |
| `claim_next_queued()` | Atomically move the next queued scan to `running`; returns its ID or `None`. |
| `finished_before(cutoff)` | IDs of finished scans older than `cutoff`, for retention. |
| `delete_scan(scan_id)` | Delete a scan and its findings. |
| `replace_findings(scan_id, rows)` | Store a scan's findings (rows already ranked), replacing earlier ones. Inserted in batches of 1,000. |
| `findings_page(scan_id, tier, classification, q, offset, limit)` | Filtered, paginated findings with per-tier and per-classification counts. `limit` is capped at 200. |

The per-process instance (`connection.py`):

| Function | Purpose |
|---|---|
| `get_repository()` | This process's repository. Created and initialized on first use from the environment. |
| `configure(url=None, schema=None, worker=False)` | Replace it. Writes the URL and schema into the environment, so scan processes started afterwards use the same database. With `worker=True` (scan processes), there's no connection pool and no table creation. |

### Adding a query

1. Add a method to `ScanRepository`. Keep SQL out of the API and worker.
2. Use SQLAlchemy Core constructs, not raw SQL strings, so it runs on both
   backends. If it truly needs dialect-specific SQL, branch on
   `self.engine.dialect.name` inside the method.
3. Add a test to `tests/core/test_repository.py`. It runs on both backends
   automatically (see [Testing](#testing)).

---

## Changing the schema (no migrations yet)

`init_schema()` uses `metadata.create_all()`. It creates tables that don't
exist and **does nothing to tables that do**. So:

| Change | What happens on startup | What you must do |
|---|---|---|
| New table | Created automatically | Nothing |
| New column on an existing table | **Not added.** Queries using it fail. | Run the `ALTER TABLE` yourself, before deploying |
| New index | Not added to existing tables | `CREATE INDEX` yourself |
| Rename / drop / type change | Nothing | Manual SQL, and a plan for existing data |

To add a column:

1. Add it in `models.py`.
2. Write the matching SQL for each database you run, for example:
   ```sql
   -- Postgres (Supabase SQL editor)
   alter table scanner.scans add column runner_id varchar(64);
   -- SQLite (dev)
   alter table scans add column runner_id varchar(64);
   ```
3. Run it on production **before** deploying the code that uses it.
4. Nullable columns, or columns with a default, are the safe kind to add: old
   and new code can run side by side.

For development, deleting `output/scanner.db` and restarting recreates
everything (losing local scan history).

When schema changes become regular, introduce Alembic. The table definitions
in `models.py` are already the single source it would generate migrations
from.

---

## Testing

| Suite | Database |
|---|---|
| `tests/core/test_api.py` | A fresh SQLite file per test (`database.configure(...)` in a fixture) |
| `tests/core/test_repository.py` | SQLite always, **plus Postgres** when `MODULE_FINDER_TEST_POSTGRES_URL` is set |

```bash
# SQLite only
uv run pytest tests/core/test_repository.py -v

# SQLite and Postgres (use a throwaway database, never production)
MODULE_FINDER_TEST_POSTGRES_URL='postgresql+psycopg://user:pass@localhost:5432/scratch' \
  uv run pytest tests/core/test_repository.py -v
```

On Postgres, each test creates its own schema and drops it afterwards. Two
tests run only on Postgres:
- the tables land in the configured schema, not `public`;
- a least-privilege role starts the scanner when its schema was created in
  advance. This one is skipped when the test user can't create roles, as on
  Supabase.

Run the Postgres variant before deploying any change to
`src/backend/database/`. SQLite can't catch Postgres-specific problems
(locking, type strictness, permissions).

---

## Performance

Measured with 200 queued scans on top of 5,000 finished ones (the same
benchmark before and after moving from per-scan JSON files to the database):

| Operation | Before (files) | SQLite | Postgres (local) |
|---|---|---|---|
| `GET /scans?ids=` (100 ids) | 39 s | 26 ms | 33 ms |
| `POST /scans` | 1.2 s | 29 ms | 35 ms |
| Supervisor tick | 720 ms | 2 ms | 6 ms |

None of these grow with scan history. On Supabase, add the network round trip
per query, a few to tens of milliseconds depending on region.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `GET /health` shows `"database": false` | Wrong URL, password, or network; Supabase project paused | Check `MODULE_FINDER_DATABASE_URL`; try connecting with `psql` using the same values |
| `permission denied for database postgres` on startup | The schema doesn't exist and the role can't create it | Create it as admin: `create schema scanner authorization module_finder;` |
| `prepared statement ... does not exist` | A different driver or connection settings | Use `postgresql+psycopg://`; the scanner disables prepared statements for it |
| `column ... does not exist` after an upgrade | New code, old table (no migrations) | Run the release's `ALTER TABLE` ([above](#changing-the-schema-no-migrations-yet)) |
| `database is locked` (SQLite) | Many writers at once, or the file is on a network filesystem | Keep the file on local disk; use Postgres for heavy concurrent use |
| Too many connections (Supabase) | Many scans plus other clients | Use the pooler (port 6543); lower `MODULE_FINDER_MAX_SCANS`; see [Connections](#connections) |
| Tables visible in Supabase's REST API | Schema is `public` or listed as exposed | Use `scanner` and remove it from *Exposed schemas* |
| Old scans missing after the upgrade | They lived in per-scan `status.json` files | They aren't imported; only new scans are stored in the database |

---

## The registry cache (a separate database)

`utils/registry_cache.py` keeps registry lookup results ("does this package
exist on npm?") in its own SQLite file, `.cache/registry_cache.db`, in WAL
mode, for 7 days. It's separate from the scan database on purpose: it's a
throwaway cache local to each machine, not scan data. It's always SQLite and
isn't configured by `MODULE_FINDER_DATABASE_URL`. Deleting it only means
packages get looked up again. If its directory isn't writable, it falls back to
memory for that run.
