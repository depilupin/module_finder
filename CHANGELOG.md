# Changelog

All notable changes to Module Finder are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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
