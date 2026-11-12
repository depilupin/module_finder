# Changelog

All notable changes to Module Finder are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — 2026-11-13 — Dockerization & CI/CD deployment

### Added

- **Automated CI/CD Workflow (`.github/workflows/deploy.yml`)**:
  - Automatically triggers on `push` to `main` when scanner source files or deployment manifests change.
  - Builds multi-stage production Docker image and publishes it to GitHub Container Registry (GHCR) (`ghcr.io/<repo>:latest`).
  - Automatically SSHes into the Hostinger VPS to pull the updated image and restart the `module-finder-api` container via Docker Compose.
- **`DOCKER_SETUP.md`**: Complete deployment guide explaining the multi-language container architecture (Node.js, PHP, Java JDK, Go recon tools), persistent volume mounts (`output/`, `.cache/`), environment variables, and standalone API verification.
- **Brand normalization**: Updated remaining references from Thread Security to ThreadScan.

## 2026-10-24 — database storage

Scan state moves from per-scan JSON files to a SQL database, so the API stays
fast as scan history grows.

### Added

- **Database storage (`src/backend/database/`).** Scan status, the queue
  and paginated findings are stored through SQLAlchemy. `MODULE_FINDER_DATABASE_URL`
  picks the backend: SQLite (`output/scanner.db`, the default) for development
  and tests, Postgres (a dedicated Supabase project) for production. One
  implementation serves both. Tables (`scans`, `findings`) are created on
  startup; there are no migrations yet, so later schema changes need a manual
  `ALTER TABLE`.
- **`MODULE_FINDER_DB_SCHEMA`** (default `scanner`): the scanner's Postgres
  schema, kept out of `public`, which Supabase exposes over REST.
- **`MODULE_FINDER_PROGRESS_INTERVAL`** (default 3 s): how often each running
  scan saves its progress snapshot to the database. Live events still update
  every second.
- **`GET /health` reports `database`**, and `ok` turns `false` when the
  database is unreachable.
- **Postgres test run:** `tests/core/test_repository.py` runs on SQLite always,
  and against Postgres too when `MODULE_FINDER_TEST_POSTGRES_URL` is set.
- `DEPLOY.md` §11: Supabase setup (least-privilege role, schema, pooler URL).
- `DATABASE.md`: the database reference — code layout, what's stored where,
  both tables and their indexes, SQLite and Postgres configuration, Supabase
  setup, how the queue claim works, the repository API, changing the schema
  without migrations, testing, benchmarks and troubleshooting. The other docs
  link to it.

### Changed

- **Measured speed-up** (200 queued scans on top of 5,000 finished ones, the
  same benchmark on SQLite and Postgres): `GET /scans?ids=` (100 ids) went from
  39 s to about 30 ms, `POST /scans` from 1.2 s to about 30 ms, the supervisor
  tick from 720 ms to about 5 ms, and none of them grow with history any more.
- **The queue claims scans atomically** in the database (a conditional
  `queued -> running` update), so a scan can't be launched twice, even by a
  second dispatcher.
- `/health` caches tool detection for 5 minutes. A PATH lookup took ~200 ms per
  tool on WSL, which made every health check take ~0.9 s.
- The supervisor ticks every 2 s (was 1 s), and the SSE stream checks the
  database every 5 s instead of on every 0.5 s tick, to keep traffic to a
  remote database low.
- `store.py` now only handles files (events, results, failures).
- All database code lives in `src/backend/database/`: `models.py` (tables),
  `engine.py` (SQLite/Postgres engines), `repository.py` (every query),
  `connection.py` (the per-process instance). Import it as
  `from src.backend import database`.
- New dependencies: `sqlalchemy` 2.1.4, `psycopg[binary]` 3.3.6.

### Fixed

- The scanner failed to start as a least-privilege Postgres role.
  `CREATE SCHEMA IF NOT EXISTS` still requires create-on-database permission
  even when the schema exists, so the scanner now checks for the schema first.
  Covered by a regression test.
- The `report` phase was announced twice per scan.

### Not migrated

- Scans recorded in the old per-scan `status.json` files aren't imported.

---

## [Unreleased] — 2026-10-24

ThreadScan integration: the changes needed before a real app can drive the
scanner API in production. Full detail: [REQUIRED_CHANGES.md](REQUIRED_CHANGES.md),
[API.md](API.md), [REQ_RES.md](REQ_RES.md).

### Added

- **SSRF guard (`utils/target_guard.py`).** Every scan target — at submission
  (`POST /scans`, `422 target_not_allowed`) and again at actual fetch time
  (silently skipped, counted as `blocked`) — must resolve to a public address.
  Blocks loopback, RFC 1918 ranges, link-local, cloud metadata endpoints
  (`169.254.169.254`, `fd00:ec2::254`), and unresolvable names. Redirects are
  now followed by hand (`utils/fetcher.py`, `services/recon/enumeration.py`) so
  a redirect can't reach a private address either. Disable only for local
  testing with `MODULE_FINDER_ALLOW_PRIVATE_TARGETS=true`. This is defense in
  depth — the egress firewall in `DEPLOY.md` §2 is still the primary control.
- **Local file reads are off by default** (`utils/fetcher.enable_local_files()`).
  Only `src/frontend/cli.py` turns them on; an API-driven scan can never read a
  path off the scanner's own disk.
- **Stuck-scan detection and a time budget.** A running scan with no progress
  for `MODULE_FINDER_STALL_MINUTES` (default 30) is stopped and marked
  `failed` (`error_code: "stalled"`). A scan still making progress at
  `MODULE_FINDER_MAX_SCAN_HOURS` (default 24, overridable per request via
  `max_hours`) stops discovering anything new and completes with what it has
  (`partial: true`) instead of running forever (`src/backend/core/discovery_budget.py`).
  `subfinder -max-time`, `katana -crawl-duration`, and a Python-side wall-clock
  cap on the `subfinder | httpx-toolkit` pipe (httpx has no native one) catch
  tool-level hangs. New `config.json` `limits.max_hosts` / `limits.max_files`
  cap scan size (`truncated: true` when hit).
- **Live progress snapshot.** `GET /scans/{id}` now carries the same `progress`
  object the SSE stream pushes — phase, per-category parsing/registry counts,
  live findings-so-far by tier, `truncated`/`partial` — so polling-only clients
  get the same detail as the event stream. Pipeline phases are now fixed keys
  (`recon`, `crawl`, `root_files`, `parsing`, `registry`, `report`) instead of
  free-text messages, and each mode only reports the phases it actually runs.
- **A real queue.** `POST /scans` always queues (up to `MODULE_FINDER_MAX_QUEUED`,
  default 200; `429` only once that's full too) instead of rejecting as soon as
  `MODULE_FINDER_MAX_SCANS` is busy. One in-process supervisor thread dispatches
  by priority then age; `GET /scans/{id}` reports `queue_position` while
  waiting. Scans still queued survive an API restart.
- **`GET /scans?ids=&state=`** — fetch exactly a set of scan IDs, or filter by
  state, instead of paging through every scan on the host.
- **Per-scan `profile` and `priority`.** `POST /scans` accepts
  `"profile": "lean"` (smaller footprint, see `INFRA.md` §2) and
  `"priority": 0-9` (higher leaves the queue first). `config.json` gained a
  `profiles` key so the bundles are tunable without code changes.
- **`error_code` on failed scans** (`stalled`, `no_live_hosts`, `tool_missing`,
  `process_died`, `internal` — the last hides the raw exception from the API
  response and logs it server-side only) and **`code` on `422` validation
  errors** (`invalid_domain`, `invalid_target`, `target_not_allowed`,
  `too_many_targets`, `unknown_parser`).
- **`GET /scans/{id}/findings`** — paginated, filterable (`tier`,
  `classification`, `q`) findings with facet counts, reading from a new
  risk-sorted `findings_index.json` instead of the full result set.
  **`GET /scans/{id}/failures`** — paginated list of files that failed to
  download or parse. `summary.by_tier` (critical/high/medium/low/info) added
  to every scan's summary.
- **Retention.** Finished scans older than `MODULE_FINDER_RETENTION_DAYS`
  (default 30; `0` disables it) are deleted automatically by the supervisor.
  `DELETE /scans/{id}/data` removes one immediately. `result_expires_at` on
  the scan status tells a client how long it has to save what it needs.
- **`GET /health`** — liveness, running/queued counts, and which recon/parser
  tools (`subfinder`, `httpx-toolkit`, `katana`, `node`, `php`, `java`) are
  actually installed.
- **`client_ref`** on `POST /scans` — an idempotency key; resubmitting the same
  one returns the original scan instead of starting a duplicate.
- **`api_version: 2`** merged into every JSON object response (not the two
  array-shaped ones: `GET /scans` and the SSE stream, which keep their
  existing shape).

### Changed

- **Default port 8000 → 8001**, so the scanner doesn't collide with a backend
  that uses 8000 on the same host (`.env`, `.env.example`, `Dockerfile`,
  `README.md`, docs).
- **Linux/POSIX required.** The API refuses to start on any other `os.name`
  (`os.setpgrp()`/`os.killpg()`, used for scan isolation and cancellation,
  don't exist on Windows). Run it in Docker or WSL.
- **Registry cache is now SQLite (WAL mode)**, one row per package, instead of
  one JSON file read and rewritten whole (`utils/registry_cache.py`). Safe for
  several scans to read/write at once; no more last-writer-wins. Falls back to
  an in-memory-only cache with a warning if its directory isn't writable,
  rather than crashing the scan (a real regression caught by end-to-end
  testing against this repo's own `.cache/`, root-owned from an earlier Docker
  run — the old JSON cache degraded the same way but only failed at flush
  time; the new one failed at connect time until this fix).
- **Recon failing outright now fails the scan** (`error_code: "no_live_hosts"`)
  instead of silently completing with an empty report.
- **URL classification uses real extension/path checks**
  (`utils/patterns.py` was already like this; recon tooling now consistently
  filters through `target_guard` too — htpx/katana output and discovered hosts
  that resolve off the public internet are dropped before the next phase).

### Tests

- `tests/core/test_target_guard.py`, `test_discovery_budget.py`,
  `test_registry_cache_sqlite.py`, `test_config.py`, `test_risk.py` (new).
- `tests/core/test_api.py` rewritten for the queue/dispatcher design: a
  blocking fake process for concurrency/stall/queue-position tests, an
  instant-complete one for simple lifecycle tests; the background supervisor
  thread is never started in tests — `_dispatch_pending()` and
  `_check_running_scans()` are called directly for determinism.

---

## [Unreleased] — 2026-10-23

An accuracy, correctness and performance overhaul. The main goal is fewer false
positives (fake "unclaimed" packages) and fewer false negatives (real packages
that were silently dropped).

### Changed — check these if you consume the output files

- **`isPublic` can now be `null`.** A registry lookup that stays inconclusive
  after retries (network error, rate limit) is now `isPublic: null` with
  classification `UNVERIFIED`. It used to default to `true`, and that result
  was cached for 7 days. Inconclusive results are no longer cached.
- **New classifications:**
  - `UNVERIFIED` (score 10, LOW): the lookup was inconclusive.
  - `NOT_FOUND_WEAK_EVIDENCE` (score 25, LOW): the name isn't on the registry,
    but it was only inferred from weak evidence: a license banner, a Python
    import name, a PHP namespace or a Java class import.
- **`SCOPED_PRIVATE_CLAIMED_ORG` dropped from HIGH (80) to MEDIUM (40).** A
  claimed scope can't be published into by outsiders. The CLI no longer calls
  it "unclaimed".
- **npm names that can't be registered** (uppercase or invalid characters) are
  classified `STDLIB_OR_LOCAL` when they 404, because nobody can claim them.
- **`private.json` / `private.jsonl` only list confusable packages.** Stdlib,
  local, unverified and weak-evidence entries are excluded.
- **Composer and Maven names are kept intact in reports.** `symfony/console`
  used to become `symfony`, and `org.springframework:spring-core` used to
  become `spring-core`, which also merged unrelated packages.
- **package-lock entries keep every installed version.** The same package at
  different versions appears once per version, so nested vulnerable copies
  reach OSV.
- **Registry lookups use canonical names.** `lodash/fp` is looked up as
  `lodash`.
- **Manifest names that match a stdlib module are now looked up.** Examples
  are the npm `events` polyfill and the PyPI `dataclasses` backport. They used
  to be pre-filtered as stdlib.
- **`environment.yml` reports only the `pip:` section.** Conda-native packages
  aren't PyPI names and produced false positives.
- **Parsers report failures.** Timeouts, daemon crashes and invalid manifests
  now return `success: false` and appear in `failures.jsonl`. A malformed
  `pom.xml` returns a failure instead of raising.
- **New evidence labels:** `PIP_EXTRA_INDEX_URL`, `NON_PUBLIC_INDEX`,
  `NON_PUBLIC_REGISTRY`, `NON_PUBLIC_REPOSITORY`, `LOCAL_LINK`, `CDNJS_URL`,
  plus `WORDPRESS_GENERATOR_META`, `WORDPRESS_FEED_GENERATOR` and
  `WORDPRESS_README`.
- **OSV vulnerabilities include `aliases`.** `summary` and `severity` are
  fetched when the batch API omits them.
- **The alive-subdomains file lists origins** (`https://host[:port]`) instead
  of bare hosts, so non-default ports and http-only hosts are kept.

### Fixed — crashes and data loss

- Mode 2 deleted the user's input alive-subdomains file at the end of a scan.
- The WordPress parser never loaded because the registry name didn't match, so
  every WordPress URL was skipped.
- Any `.har` URL crashed Phase 4 with `KeyError: 'har'`.
- Local manifest files never loaded: `json` wasn't imported in the fetcher.
- The first Ctrl+C in Phase 4 let enrichment start while workers were still
  writing, and killed daemons that were in use. In-flight tasks now get up to
  30 seconds to finish; a second Ctrl+C aborts right away.
- `NodePool` put `None` into the pool when Node couldn't start.
- When a daemon couldn't be respawned, the pool shrank silently.
- The daemon process list wasn't thread-safe.
- Busy-but-healthy daemon pools raised "all daemons may have crashed" after 60
  seconds and dropped files.
- Java and Python daemons misparsed URLs that contain `|`. The Python daemon
  also built its buffer in quadratic time.
- NetGuard blocked the scan forever when the public internet was unreachable
  from the start (internal networks). It now stays passive for that run. A
  cached DNS answer also no longer counts as "online".

### Fixed — false positives

- Relative imports (`./Button`, `../api-client`) were turned into fake npm
  packages. Aliases (`@/`, `~/`, `#`, `config`, `components/...`) are skipped.
- `requirements.txt` no longer reports pip options (`-r`, `-e`,
  `--index-url`, `--hash`) or direct/VCS references as packages.
- Python relative imports (`from .utils import x`) are no longer reported.
- HAR parsing no longer turns URL path segments (`api`, `v1`, `images`) into
  dependencies.
- Bundler detection runs once on the source text with exact fingerprints. The
  word "Invite" no longer yields `vite`.
- PHP `include`/`require` are always local files. Built-in global classes
  (`use Exception;`) are skipped.
- Java imports under the file's own package root are skipped.
- Soft-404 HTML pages are no longer recorded as WordPress plugins or themes,
  or treated as manifests on SPA catch-all hosts.
- npm user scopes (not just orgs) and scopes that already have published
  packages count as claimed.
- Banner names are lowercased and mapped to npm names (`Vue.js` → `vue`,
  `jQuery` → `jquery`).

### Fixed — false negatives

- `.mjs` and `.cjs` files are parsed as JavaScript.
- URLs with query strings route to the right parser.
- `requirements-*.txt` and `npm-shrinkwrap.json` are recognized.
- Short real packages (`vue`, `d3`, `zod`, `joi`, `pg`, `ws`) are no longer
  dropped.
- `core-js`, `libphonenumber-js`, `configstore` and other names that start
  with an alias word are no longer blocked.
- package-lock v1 (`dependencies` tree) is supported. Workspace packages use
  their declared name.
- npm aliases (`"x": "npm:real@1.0"`) report the real package.
- `pyproject.toml`: optional dependencies, dependency groups, build
  requirements and Poetry tables are read. Names with dots, extras or
  environment markers are parsed.
- `Pipfile` is parsed as TOML.
- Gradle: the Kotlin DSL `implementation("g:a:v")`, `platform()`, map notation
  and more configurations are supported, and commented-out lines are ignored.
- `pom.xml`: `${property}` versions are resolved. Plugin dependencies and
  `system`-scope entries are skipped.
- PHP grouped imports (`use A\{B, C};`) are captured.
- Python namespace packages resolve to real distributions
  (`google.cloud.storage` → `google-cloud-storage`).
- The JS parser discovers lazily loaded same-origin chunks. It also probes the
  conventional hidden `.map` next to each bundle and reads re-exports, import
  maps and scoped CDN URLs (`@scope/pkg@version`).
- WordPress core version falls back to the generator meta tag, the feed and
  `readme.html`. `version.php` is usually executed by the server and returns
  nothing.
- WordPress plugin versions fall back to the changelog when `Stable tag` is
  `trunk`.
- SPA catch-all hosts are no longer excluded from root-file discovery. Hits
  are verified against the catch-all response.
- Related-host discovery is a real bounded BFS. It used to fetch only two
  URLs. Discovered hosts are checked for liveness.
- katana crawls inside JS files (`-jc`).
- OSV results follow pagination.

### Performance

- Static assets (images, fonts, CSS, media, archives) are never downloaded.
  katana filters them with `-ef`, and Phase 4 skips them.
- URLs and discovered source maps are de-duplicated, so each is downloaded
  once.
- Guessed source maps are kept out of `failures.jsonl`.
- HTTP retries are capped at 3. Response bodies are capped by
  `MODULE_FINDER_MAX_RESPONSE_BYTES` (default 25 MiB). Responses with no
  charset are decoded as UTF-8 instead of running slow charset detection.
- The registry session pool now covers all 20 workers. npm scope lookups are
  rate-limited and de-duplicated. The registry cache is flushed every 200
  lookups and when interrupted.
- The JS extractor walks the AST iteratively, which avoids stack overflow on
  large bundles. It skips unused meriyah ranges and raw values, and only
  parses JSON from literals that look like import maps.
- HAR and source-map parsing no longer hold the global result-file lock while
  parsing.
- The four duplicated daemon loops are replaced by one shared
  `IPCPool.request()`.
- The WordPress parser no longer starts its own PHP daemon pool.

### Added

- **HTTP API** (`uv run module-finder-api`, `src/backend/api/`): `POST /scans` to
  start a scan, `GET /scans/{id}` for status, `GET /scans/{id}/events` for live
  progress (Server-Sent Events), `GET /scans/{id}/results` for results, and
  `DELETE /scans/{id}` to cancel. Each scan runs in its own process group so
  cancelling also stops recon tools and parser daemons. Optional API-key auth
  (`MODULE_FINDER_API_KEY`) and a concurrent-scan limit (`MODULE_FINDER_MAX_SCANS`).
  New dependencies: `fastapi`, `uvicorn` (`httpx` for tests).
- **Docs:** `REQ_RES.md` (exact request/response shapes and TypeScript types for
  frontends), `DEPLOY.md` (production checklist: scope, SSRF egress rules,
  single-process constraint, container limits, SSE proxying) and `INFRA.md`
  (measured per-scan footprint, single-host capacity, path to 100 concurrent scans).
- **`.env` support:** settings are read from a project-root `.env` file (no extra
  dependency). Real environment variables override it. `.env.example` documents
  every setting. `.env` is gitignored and excluded from the Docker image.
- `config.json`: `extractor.ast_timeout`, `katana.js_crawl`,
  `checker.probe_spa`, `discovery.max_depth` / `discovery.max_requests`, and
  an `enrichment` block (`enabled`, `cache_ttl_days`, `deep_search`).
- `src/backend/core/risk.py`: a single source for risk classes, scores, tiers
  and private-finding rules, shared by the resolver, reporter and CLI.
- The CLI summary has a "Local/Unverified" column. A separate notice lists
  claimed-scope packages to confirm.
- `tests/core/test_audit_regressions.py`: regression tests for the fixes above.

### Docker

- katana updated from 1.1.0 to 1.7.0. 1.7.0 is the version tested with the
  `-jc` / `-ef` flags. The archive is verified against the release checksums,
  and arm64 builds pick the matching binary.
- uv pinned to 0.12.5 (was `latest`).
- The JavaParser jar is verified by SHA-1.
- `chromium` removed: nothing uses a headless browser, and this makes the
  image much smaller.
- npm, Composer and JavaParser dependencies install from their manifests
  before the source copy, so code-only changes rebuild faster. `npm ci`
  installs exactly what the lockfile pins.
- The build validates the JS, PHP and Java daemons and imports the CLI.
- Port 8000 is exposed for the HTTP API
  (`docker run -p 8000:8000 module-finder module-finder-api`).
- `MODULE_FINDER_TLS_VERIFY` and `MODULE_FINDER_MAX_RESPONSE_BYTES` have
  documented defaults.

### Tests

- Updated tests that pinned the old behavior: inconclusive lookups defaulted
  to public, one lockfile row per package, `google.cloud` mapped to
  `google-cloud`, and a malformed POM raised an exception.
- Fixed a NetGuard test that permanently replaced `session.get` and broke
  HTTP mocking for every later test. Nothing showed this before, because the
  JS tests that depend on that mocking were skipped on hosts without Node.
