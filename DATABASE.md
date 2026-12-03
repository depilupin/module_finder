# Database & Disk Caches

Module Finder uses **SQLAlchemy Core** for scan state/findings and **stdlib SQLite (WAL mode)** for low-RAM disk caches.

---

## 1. Primary Scan Database (`MODULE_FINDER_DATABASE_URL`)

Controlled by `MODULE_FINDER_DATABASE_URL`:
- **Default (SQLite WAL):** `sqlite:///output/scanner.db` (zero setup; safe across API + worker processes).
- **Production (Postgres / Supabase):** `postgresql+psycopg://user:pass@host:5432/postgres?sslmode=require` (uses `NullPool` in scan worker processes and disables prepared statements for PgBouncer/Supabase transaction poolers).

### Tables (`src/backend/database/models.py`)
- **`scans`**: `id`, `state` (`queued`/`running`/`completed`/`failed`/`cancelled`), `mode`, `priority`, `client_ref`, `request` (JSON containing `batch_id`, `target`/`targets`, `headers`, `exclude_hosts`, etc.), `created_at`, `updated_at`, `started_at`, `finished_at`, `pid`, `progress` (JSON), `summary` (JSON), `partial`, `result_expires_at`, `error`, `error_code`.
- *(Note: findings are no longer duplicated into the SQL `findings` table at scan end — `GET /<prefix>/batch-get` streams `scan_result.jsonl` directly from disk with $O(1)$ RAM.)*

---

## 2. On-Disk Scan Artifacts (`output/api/<scan_id>/`)

All scan outputs are **streaming JSONL** (full JSON files and `events.jsonl` are no longer written):
- `scan_result.jsonl` — canonical normalized, deduplicated, enriched findings (one JSON object per line).
- `private.jsonl` — private / dependency-confusion takeover findings (one JSON object per line).
- `failures.jsonl` — download and parser failures streamed directly to disk ($O(1)$ RAM).

---

## 3. Shared Disk Caches (`/app/.cache/`)

- **`registry_cache.db`** (`utils/registry_cache.py`, SQLite WAL, 7-day TTL, chunked SQL `IN` `bulk_get()`): Caches definitive registry lookups (`npm`, `npm_scope`, `pypi`, `packagist`, `maven`, `wordpress_plugin`, `wordpress_theme`, `go`, `crates`, `rubygems`, `nuget`), OSV batch responses, OSV advisory details (`osv_detail`), and EPSS scores. Inconclusive results and scan-specific `NOT_FOUND_WEAK_EVIDENCE` classifications are never cached.
- **`vuln_feeds.db`** (`src/backend/core/vuln_enrichment.py`, SQLite WAL, 24h TTL): Shared on-disk index for bulk **CISA KEV**, **Exploit-DB** (streamed CSV, 120s deadline), and **Wordfence Intelligence (WordPress)** feeds (~0 MB RAM per worker). Pre-warmed asynchronously by `Supervisor` on API startup and every 23h (toggle via `MODULE_FINDER_PREWARM_FEEDS`) using per-feed download locks so all three feeds refresh concurrently.
- **Per-scan temp `DiskSet`** (`utils/disk_set.py`): Temporary SQLite hash set (placed on `/dev/shm` tmpfs when ≥128 MiB is free, backed by a `65,536`-entry in-memory hot set, `~2 MB` RAM) used for URL/path deduplication during crawling, parsing, and report finalization; automatically deleted on completion.
- **Non-blocking progress snapshots & bounded heartbeat** (`src/backend/api/worker.py`): `_ProgressTracker` snapshots in-memory counters under `self.lock` and flushes to SQLite/Postgres under a separate `_db_write_lock` outside the hot counter lock so worker threads never stall on DB commits. Silent recon/crawl heartbeats are capped at `MODULE_FINDER_SILENT_RECON_MAX_MINUTES` (default `60`) so genuinely deadlocked scans are still caught by the stall watchdog.
