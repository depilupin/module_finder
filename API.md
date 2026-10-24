# Module Finder HTTP API

The API queues dependency-confusion scans, streams their progress live, and
returns their results. Each scan runs in its own background process, so your
application never blocks on one. A built-in queue absorbs bursts above your
configured concurrency, and a safety net stops stuck scans and cleans up old
results automatically. Scan state, the queue and findings are stored in a
database: SQLite in development, Postgres in production. See
[DATABASE.md](DATABASE.md).

- [Running the API](#running-the-api)
- [Authentication](#authentication)
- [Typical flow](#typical-flow)
- [Endpoints](#endpoints)
- [Live events](#live-events)
- [Results format](#results-format)
- [Risk classifications](#risk-classifications)
- [Errors](#errors)
- [Client examples](#client-examples)
- [Limits and behaviour](#limits-and-behaviour)

---

## Running the API

Settings come from environment variables. For local runs, put them in a `.env`
file in the project root (`cp .env.example .env`). It is loaded automatically,
and variables already set in the shell take precedence.

**Must run on Linux** (Docker or WSL): scan isolation and cancellation use
`os.setpgrp()`/`os.killpg()`, which don't exist on Windows. The process refuses
to start on any other OS.

```bash
# Local (reads .env)
uv run module-finder-api

# Docker (the image contains all recon tools and parser runtimes)
docker run --rm -p 8001:8001 \
  --env-file .env \
  -v "$(pwd)/output:/app/output" -v "$(pwd)/.cache:/app/.cache" \
  module-finder module-finder-api
```

Interactive OpenAPI docs are served at `http://localhost:8001/docs`.

| Variable | Default | Purpose |
|---|---|---|
| `MODULE_FINDER_API_KEY` | unset | Required `X-API-Key` value. **Unset means no authentication**, which is only safe on localhost. |
| `MODULE_FINDER_MAX_SCANS` | `2` | Maximum number of scans running at once. Extra scans wait in the queue. |
| `MODULE_FINDER_MAX_QUEUED` | `200` | Maximum scans allowed to wait in the queue. `POST /scans` returns `429` only once this is also full. |
| `MODULE_FINDER_STALL_MINUTES` | `30` | A running scan with no progress for this long is stopped and marked `failed` (`error_code: "stalled"`). A scan that keeps making progress is never stopped by this. |
| `MODULE_FINDER_MAX_SCAN_HOURS` | `24` | Safety cap per scan. At this point the scan stops discovering new hosts/files and finishes with what it already found (`completed`, `partial: true`) — it is not killed. Overridable per request with `max_hours`. |
| `MODULE_FINDER_RETENTION_DAYS` | `30` | Finished scans older than this are deleted automatically. `0` disables cleanup. |
| `MODULE_FINDER_API_HOST` | `0.0.0.0` | Bind address. |
| `MODULE_FINDER_API_PORT` | `8001` | Bind port (chosen so it doesn't collide with a host app on 8000). |
| `MODULE_FINDER_SCANS_DIR` | `output/api` | Where each scan's files are stored. |
| `MODULE_FINDER_TLS_VERIFY` | `true` | TLS verification for target downloads and registry checks. |
| `MODULE_FINDER_MAX_RESPONSE_BYTES` | `26214400` | Largest file (in bytes) a parser downloads. |
| `MODULE_FINDER_DATABASE_URL` | SQLite at `output/scanner.db` | Where scan state, the queue and findings live. Production: a Supabase Postgres pooler URL (`postgresql+psycopg://…`); see [DATABASE.md](DATABASE.md) and [DEPLOY.md](DEPLOY.md) §11. |
| `MODULE_FINDER_DB_SCHEMA` | `scanner` | Postgres schema for the scanner's tables. Never `public` (Supabase exposes it over REST). Ignored for SQLite. |
| `MODULE_FINDER_PROGRESS_INTERVAL` | `3` | Seconds between progress snapshots saved to the database. Live events still update every second. |
| `MODULE_FINDER_ALLOW_PRIVATE_TARGETS` | `false` | Disables the SSRF guard. Only for local testing against a private-network target — never in production (see [DEPLOY.md](DEPLOY.md) §2). |

Scan tuning (threads, crawl depth, timeouts, size limits, settings profiles)
comes from `config/config.json`.

## Authentication

When `MODULE_FINDER_API_KEY` is set, every request needs this header:

```
X-API-Key: <key>
```

A missing or wrong key returns `401`.

## Typical flow

```
POST /scans                 → 202 {"id": "...", "state": "queued"}
GET  /scans/{id}/events     → live stream until the scan finishes
GET  /scans/{id}/results    → findings (once state is "completed")
```

If you don't need live updates, poll `GET /scans/{id}` until `state` is
`completed`, `failed` or `cancelled`.

---

## Endpoints

### `POST /scans` — queue a scan

**Request body**

| Field | Type | Required | Description |
|---|---|---|---|
| `mode` | `"domain"` \| `"alive_hosts"` \| `"urls"` | yes | See the modes table below. |
| `target` | string | for `domain` | Root domain, e.g. `example.com`. |
| `targets` | string[] | for `alive_hosts` / `urls` | Up to 10,000 entries. |
| `parsers` | string[] | no | Any of `js`, `php`, `python`, `java`, `wp`. Default: all. |
| `profile` | `"standard"` \| `"lean"` | no | Settings bundle. `lean` trades scan speed for a much smaller per-scan footprint — see [INFRA.md](INFRA.md) §2. Default `standard` (config.json as-is). |
| `priority` | integer 0–9 | no | Higher leaves the queue first. Default `0`. Your app maps subscription plans to this; the scanner itself knows nothing about plans. |
| `max_hours` | number | no | Per-scan override of the safety cap (default `MODULE_FINDER_MAX_SCAN_HOURS`). |
| `client_ref` | string, ≤64 chars | no | Idempotency key. Posting the same `client_ref` again returns the original scan instead of starting a duplicate — safe to retry a `POST /scans` after a network error. |

Every target (the `domain`'s target, and every entry in `targets`) is checked
against the SSRF guard at submission time: an address that doesn't resolve to
the public internet is rejected with `422` (`code: "target_not_allowed"`). This
is a convenience early-reject — the guard also runs again at actual fetch
time, since DNS can change between submission and then.

| Mode | What runs | `targets` format |
|---|---|---|
| `domain` | Subdomain enumeration → alive check → crawl → manifest probing → parsing → registry checks | — (uses `target`) |
| `alive_hosts` | Crawl → manifest probing → parsing → registry checks | Hosts or origins: `app.example.com`, `https://app.example.com:8443` |
| `urls` | Parsing → registry checks (no recon) | Full `http(s)://` URLs of JS bundles, manifests, source maps, etc. |

```json
{ "mode": "domain", "target": "example.com", "parsers": ["js", "python"], "priority": 3 }
```

```json
{ "mode": "urls", "targets": ["https://app.example.com/static/main.js", "https://app.example.com/package.json"],
  "client_ref": "scan-request-8f2a" }
```

**Response — `202 Accepted`**: a [scan status object](#scan-status-object)
with `state: "queued"` (or the already-running/finished scan matching
`client_ref`, if you sent one that was reused).

**Errors**: `422` invalid body or a blocked target (see [Errors](#errors) for
the `code` values), `429` the queue itself is full
(`MODULE_FINDER_MAX_QUEUED`) — not when `MODULE_FINDER_MAX_SCANS` is reached;
scans above that just wait in the queue.

### `GET /scans` — list scans

| Query | Description |
|---|---|
| `limit` | 1–500, default 50. Ignored when `ids` is given. |
| `ids` | Comma-separated scan ids, at most 200. Returns exactly those (skipping unknown ones), in the order given. |
| `state` | Comma-separated states to include, e.g. `queued,running`. |

Returns an array of [scan status objects](#scan-status-object). With no
`ids`/`state`, newest-updated first.

```
GET /scans?ids=d93d860c...,e04f...&state=queued,running
```

### `GET /scans/{id}` — scan status

Returns one [scan status object](#scan-status-object). `404` if the ID is
unknown.

#### Scan status object

```json
{
  "id": "d93d860c0fc7462f9e8573da973a2764",
  "state": "completed",
  "mode": "urls",
  "created_at": 1792729539.90,
  "started_at": 1792729541.11,
  "finished_at": 1792729561.17,
  "updated_at": 1792729561.17,
  "pid": 2622,
  "priority": 0,
  "progress": { "...": "see Live events — the same snapshot, persisted" },
  "summary": {
    "total_entries": 4,
    "public": 3,
    "private": 0,
    "takeover_risks": 0,
    "vulnerabilities": 0,
    "by_tier": { "critical": 0, "high": 0, "medium": 0, "low": 1, "info": 3 }
  },
  "partial": false,
  "result_expires_at": 1795321561.17,
  "api_version": 2
}
```

| Field | Present | Description |
|---|---|---|
| `state` | always | `queued` → `running` → `completed` \| `failed` \| `cancelled` |
| `queue_position` | while `queued` | 1-based position in the queue (highest priority, then oldest, first). |
| `created_at`, `started_at`, `finished_at`, `updated_at` | as reached | Unix timestamps (seconds). |
| `pid` | once running | Scan process ID. |
| `progress` | once running | Live progress snapshot — see [Live events](#live-events) for the shape; this is the same object, persisted so polling `GET /scans/{id}` works as well as streaming `/events`. |
| `summary` | `completed` | Headline counts. `takeover_risks` counts names an attacker could register; `private` also includes claimed-scope packages to review. `by_tier` breaks every finding down by severity (`critical`/`high`/`medium`/`low`/`info`). |
| `partial` | `completed` | `true` if the scan hit `max_hours` or a `config.json` size limit before it finished discovering everything — the results are real but may be incomplete. |
| `result_expires_at` | once finished | When this scan's files are deleted by the retention sweep (`MODULE_FINDER_RETENTION_DAYS`). Absent if retention is disabled. |
| `error` / `error_code` | `failed` | Human-readable reason, and a machine-readable code — see [Errors](#errors). |
| `client_ref` | if you sent one | Echoed back for correlation. |

### `GET /scans/{id}/events` — live progress

A `text/event-stream` (Server-Sent Events) response. It replays every past
event, then streams new ones as they happen, and closes once the scan reaches a
final state. Keep-alive comments (`: keepalive`) are sent during quiet periods.

To resume after a disconnect, send the last event `id` you received in the
`Last-Event-ID` header; only newer events are sent. See [Live events](#live-events)
for the payloads.

### `GET /scans/{id}/results` — full scan results

Available once `state` is `completed`. Before that it returns `409`. For a
large scan this can be several MB — if your UI only needs a page of ranked
findings, use `GET /scans/{id}/findings` instead.

```json
{
  "id": "d93d860c0fc7462f9e8573da973a2764",
  "summary": { "...": "same as the status object" },
  "findings": { "js_files": [ ... ], "package_json_files": [ ... ], "...": [ ... ] },
  "private_packages": [ { "endpoint": "https://app.example.com/main.js", "package": "@acme/billing" } ],
  "public_packages": [ ... ]
}
```

See [Results format](#results-format).

### `GET /scans/{id}/findings` — paginated, filtered findings

Available once `state` is `completed`. Findings are stored one row per finding
in the database, ranked by `riskScore` descending, and filtered, counted and
paginated there with indexes — so this stays fast regardless of scan size.

| Query | Description |
|---|---|
| `tier` | Comma-separated risk tiers, e.g. `CRITICAL,HIGH`. |
| `classification` | Comma-separated classifications (see [Risk classifications](#risk-classifications)). |
| `q` | Case-insensitive substring match on the dependency name. |
| `offset`, `limit` | Paging; `limit` capped at 200, default 50. |

```json
{
  "total": 182,
  "items": [ /* Finding, same shape as in /results, up to `limit` of them */ ],
  "facets": {
    "tier": { "CRITICAL": 2, "HIGH": 5, "LOW": 175 },
    "classification": { "UNCLAIMED_PUBLIC": 2, "SCOPED_PRIVATE_UNCLAIMED_ORG": 0, "PUBLIC": 170, "...": 0 }
  }
}
```

`facets` are computed over every finding matching your filters (not just the
current page), so you can drive filter-chip counts without re-fetching.

### `GET /scans/{id}/failures` — files that failed to download or parse

Available for a scan in any state (including still `running`), so you can show
live failure counts. Not available before `generate_report` runs for
`failures.jsonl` itself — until then it returns `{"total": 0, "items": []}`.

| Query | Description |
|---|---|
| `offset`, `limit` | Paging; `limit` capped at 200, default 50. |

```json
{ "total": 3, "items": [
  { "url": "https://app.example.com/old-bundle.js", "http_status": 404, "error": null,
    "retry_count": 2, "download_status": "failed", "parse_status": "failed" }
] }
```

### `DELETE /scans/{id}` — cancel a scan

Stops the scan and everything it started (recon tools, parser daemons). It
returns the updated status object with `state: "cancelled"`; this can take up
to about 15 seconds. Calling it on a scan that has already finished returns
that scan's status unchanged. Results aren't available for cancelled scans. A
scan still in the queue (never started) is simply marked `cancelled` with no
process to signal.

### `DELETE /scans/{id}/data` — delete a finished scan's files

Removes `MODULE_FINDER_SCANS_DIR/<id>/` immediately, ahead of the normal
retention sweep — for example when a user deletes a scan from their history.
Returns `204` with no body. `409` if the scan hasn't finished yet (cancel it
first). `404` if unknown.

### `GET /health` — liveness, capacity and installed tools

No scan-specific data; use it for a readiness probe or to show "scanning is
temporarily unavailable" instead of surfacing a failed request.

```json
{
  "ok": true,
  "database": true,
  "running": 2,
  "queued": 5,
  "max_scans": 2,
  "max_queued": 200,
  "tools": { "subfinder": true, "httpx-toolkit": true, "katana": true, "node": true, "php": false, "java": false },
  "api_version": 2
}
```

`ok` and `database` are `false` when the database can't be reached (then
`queued` is `null`); treat that as "scanning unavailable". `tools` reflects
what's actually installed on this host — `php`/`java` being
`false` means the PHP/Java parsers (and `domain`/`alive_hosts` recon, for the
missing recon tools) are unavailable, not that the API is unhealthy.

---

## Live events

Each SSE message looks like this:

```
id: 5
event: progress
data: {"seq": 5, "ts": 1792729545.2, "type": "progress", ...}
```

The `data` object always contains `seq` (same as `id`), `ts` (Unix time) and
`type` (same as `event`), plus the type-specific fields below.

| `type` | Fields | When |
|---|---|---|
| `status` | `state`; `summary`, `partial` when completed; `error`, `error_code` when failed | The scan starts and finishes. |
| `phase` | `name` (a phase key — see below) | A pipeline phase starts. |
| `progress` | `parsing`, `enrichment`, `counts`, `errors` | At most once per second while work is running. |
| `error` | `message` | A single file failed to parse. The scan continues. |
| `log` | `level` (`warning` / `error`), `message` | A warning from the scanner, e.g. a parser runtime is missing. |

**Phase keys**, in order. `recon`/`crawl`/`root_files` only run in `domain`
mode; `alive_hosts` skips `recon`; `urls` runs only the last three:

| Key | Suggested label |
|---|---|
| `recon` | Finding subdomains |
| `crawl` | Crawling for paths |
| `root_files` | Probing for manifests |
| `parsing` | Parsing files |
| `registry` | Checking registries |
| `report` | Building report |

### The persisted progress snapshot

The same snapshot is both pushed as `progress`/`phase` events **and** stored on
the scan status at `progress` (so `GET /scans/{id}` shows it without opening a
stream):

```json
{
  "phase": "parsing",
  "phase_index": 3,
  "phases": ["recon", "crawl", "root_files", "parsing", "registry", "report"],
  "counts": { "subdomains": 120, "live_hosts": 34, "files_found": 812, "blocked": 2 },
  "parsing": { "pkg": { "done": 1, "total": 1 }, "js": { "done": 120, "total": 340 } },
  "registry": { "done": 0, "total": 0 },
  "findings_so_far": { "critical": 1, "high": 0 },
  "truncated": false,
  "partial": false,
  "updated_at": 1792729545.2
}
```

| Field | Meaning |
|---|---|
| `phase` / `phase_index` / `phases` | Current phase key, its index, and the full ordered list **for this scan's mode** — `urls` scans never show `recon`/`crawl`/`root_files`, so don't hardcode a 6-step UI. |
| `counts` | `subdomains`, `live_hosts` found during recon; `files_found` during crawling/manifest probing; `blocked` — targets skipped because they didn't resolve to a public address (counted, never silently dropped). |
| `parsing` | Per-category `{done, total}`. Keys: `js`, `src` (HTML pages with inline scripts), `map`, `pkg` (package.json), `lock` (package-lock), `har`, `php`, `python`, `java`, `wp`. Totals can go up during a scan, because the parser finds new source maps and JS chunks as it reads bundles. |
| `registry` | `{done, total}` registry lookups in the `registry` phase. |
| `findings_so_far` | Count of confirmed non-public findings so far, by risk tier (same keys as `summary.by_tier`, `info` excluded since it is never a "finding"). Fills in live during the `registry` phase, before the scan completes. |
| `truncated` | `true` once a `config.json` size limit (`limits.max_hosts` / `limits.max_files`) was hit. The scan still completes; some hosts/files past the limit were skipped. |
| `partial` | `true` once the scan's time budget (`max_hours`) was hit. Also copied onto the final status/`status` event. |
| `updated_at` | When this snapshot was taken. Used internally for stall detection — a scan whose `updated_at` stops advancing for `MODULE_FINDER_STALL_MINUTES` is stopped and marked `failed`. |

---

## Results format

### `findings`

An object of arrays grouped by where each dependency was found:

| Key | Source |
|---|---|
| `js_files` | Imports and requires in JavaScript bundles |
| `source_files` | Inline `<script>` blocks and import maps in HTML pages |
| `js_map_files` | Source maps (`node_modules` paths) |
| `har_files` | HAR captures |
| `package_json_files` / `package_lock_files` | npm manifests and lockfiles |
| `python_packages` | requirements.txt, pyproject.toml, Pipfile(.lock), poetry.lock, environment.yml, `.py` imports |
| `php_packages` | composer.json / composer.lock, `.php` imports and includes |
| `java_packages` | pom.xml, build.gradle(.kts), `.java` imports |
| `wp_core` / `wp_plugins` / `wp_themes` | WordPress version, plugins and themes |

Each entry:

```json
{
  "dependency": "@acme/billing",
  "normalizedDependency": "@acme/billing",
  "version": "1.4.2",
  "filename": "https://app.example.com/static/main.js",
  "sourceEndpoint": "https://app.example.com/static/main.js",
  "sourceEndpoints": ["https://app.example.com/static/main.js"],
  "isPublic": false,
  "confusionRisk": "SCOPED_PRIVATE_UNCLAIMED_ORG",
  "classification": "SCOPED_PRIVATE_UNCLAIMED_ORG",
  "riskScore": 90,
  "riskTier": "CRITICAL",
  "riskReason": "private scoped package and its scope are unclaimed in the public registry; high confusion risk",
  "riskSummary": "SCOPED_PRIVATE_UNCLAIMED_ORG (CRITICAL): ...",
  "evidence": ["IMPORT", "RUNTIME"],
  "versionSource": "runtime",
  "confidence": 0.96,
  "runtimeObserved": true,
  "vulnerabilities": [],
  "group": "js_files"
}
```

| Field | Description |
|---|---|
| `dependency` | Package name in its ecosystem's format: npm `name` / `@scope/name`, Composer `vendor/package`, Maven `group:artifact`, PyPI distribution, WordPress slug. |
| `isPublic` | `true` = exists on the public registry; `false` = not found, or a stdlib/local module; `null` = the lookup was inconclusive. |
| `classification` / `confusionRisk` | See [Risk classifications](#risk-classifications). |
| `riskScore` / `riskTier` | 0–100 score; tier is `LOW` (<40), `MEDIUM` (40–74), `HIGH` (75–89) or `CRITICAL` (≥90). |
| `evidence` | How the dependency was found, e.g. `IMPORT`, `REQUIRE`, `PACKAGE_JSON`, `SOURCE_MAP`, `LICENSE`, `CDN_URL`. Labels such as `PIP_EXTRA_INDEX_URL`, `NON_PUBLIC_INDEX`, `NON_PUBLIC_REGISTRY` and `NON_PUBLIC_REPOSITORY` mean the project also installs from a private source — a classic dependency-confusion setup. |
| `versionSource` / `confidence` | Where the version came from (`manifest`, `runtime`, `source_map`, `license`, `cdn`, ...) and how reliable it is (0–1). |
| `vulnerabilities` | Known advisories from OSV.dev for public packages with an exact version: `{ "id", "summary", "severity", "aliases" }`. |
| `group` | Which `findings` key this row lives under — present so `GET /scans/{id}/findings`' flat list (which has no top-level grouping) still tells you the source type. |

### `private_packages`

Packages that may be exploitable or need review, one row per endpoint and
package pair:

```json
[{ "endpoint": "https://app.example.com/static/main.js", "package": "@acme/billing" }]
```

Stdlib modules, local files, inconclusive lookups and weak-evidence names are
excluded.

### `public_packages`

One row per public package, version and ecosystem:

```json
{
  "package": "react", "version": "18.2.0", "ecosystem": "npm",
  "dependencyType": "package_json", "classification": "PUBLIC",
  "sourceEndpoints": ["https://app.example.com/package.json"],
  "evidence": ["package_json", "PACKAGE_JSON", "manifest"],
  "riskScore": 0, "riskTier": "LOW"
}
```

---

## Risk classifications

| Classification | Tier | `by_tier` bucket | Meaning | Action |
|---|---|---|---|---|
| `SCOPED_PRIVATE_UNCLAIMED_ORG` | CRITICAL (90) | critical | Scoped npm package, and the scope itself is unregistered. | Anyone can claim the scope and publish the package. Report it. |
| `UNCLAIMED_PUBLIC` | HIGH (75) | high | The package name isn't registered on the public registry. | Anyone can publish it. Report it. |
| `SCOPED_PRIVATE_CLAIMED_ORG` | MEDIUM (40) | medium | Scoped package is missing, but the scope is claimed. | Confirm that the scope owner is the target. |
| `NOT_FOUND_WEAK_EVIDENCE` | LOW (25) | low | Not on the registry, but the name was only inferred (license banner, Python import name, PHP namespace, Java class). | Usually a misidentified name. Check manually if relevant. |
| `STDLIB_OR_LOCAL` | LOW (15) | info | Built-in module, local file, or alias; also npm names that can no longer be registered. | None. |
| `UNVERIFIED` | LOW (10) | low | The registry lookup failed (network error or rate limit). | Re-run the scan. |
| `PUBLIC` | LOW (0) | info | Exists on the public registry. | Check `vulnerabilities`. |

---

## Errors

Errors use FastAPI's standard shape, with an added machine-readable `code`
where one applies:

```json
{ "detail": "scan is running; results are available once completed" }
```

Validation errors (`422`) put a list in `detail`, each with its own `code`
when one of the cases below matches:

```json
{ "detail": [{ "loc": ["body"], "type": "value_error", "code": "target_not_allowed",
               "msg": "Value error, target not allowed (does not resolve to a public address): ['http://127.0.0.1/x']" }] }
```

| Status | `code` | When |
|---|---|---|
| `401` | — | Missing or wrong `X-API-Key`. |
| `404` | — | Unknown or malformed scan ID. |
| `409` | — | Results/findings requested before the scan completed, or `DELETE .../data` on a scan that hasn't finished. |
| `422` | `invalid_domain` | `mode=domain` with a malformed `target`. |
| `422` | `invalid_target` | A malformed or empty `targets` entry/list. |
| `422` | `target_not_allowed` | A target doesn't resolve to a public address (the SSRF guard — see [DEPLOY.md](DEPLOY.md) §2). |
| `422` | `too_many_targets` | More than 10,000 entries in `targets`. |
| `422` | `unknown_parser` | A name in `parsers` isn't one of `js`, `php`, `python`, `java`, `wp`. |
| `429` | — | `MODULE_FINDER_MAX_QUEUED` scans are already queued. Retry later. |
| `500` | — | The scan process couldn't be signalled during cancel. |

A **completed scan's own** `error_code` field (not an HTTP error — this is on
the [scan status object](#scan-status-object) when `state` is `failed`):

| `error_code` | Meaning |
|---|---|
| `stalled` | The scan made no progress for `MODULE_FINDER_STALL_MINUTES` and was stopped. Findings saved so far (`private.jsonl`) are still on disk even though the scan is `failed`, not `completed`. |
| `no_live_hosts` | Recon (`domain`/`alive_hosts` mode) found nothing reachable. |
| `tool_missing` | A required recon tool (`subfinder`, `httpx-toolkit`, `katana`) isn't installed — check `GET /health`'s `tools`. |
| `process_died` | The scan process exited unexpectedly (crash, or the API restarted while it was running — see [Limits and behaviour](#limits-and-behaviour)). |
| `internal` | Anything else. The `error` text is a generic, safe-to-show message; the full exception is in the server's own logs only. |

---

## Client examples

### curl

```bash
API=http://localhost:8001; KEY="X-API-Key: change-me"

ID=$(curl -s -X POST $API/scans -H "$KEY" -H 'content-type: application/json' \
      -d '{"mode":"domain","target":"example.com"}' | jq -r .id)

curl -N -H "$KEY" $API/scans/$ID/events          # live stream
curl -s -H "$KEY" $API/scans/$ID | jq .state      # poll
curl -s -H "$KEY" "$API/scans/$ID/findings?tier=CRITICAL,HIGH" | jq .items
curl -s -H "$KEY" $API/scans/$ID/results | jq '.summary, .private_packages'
curl -s -X DELETE -H "$KEY" $API/scans/$ID        # cancel
```

### Python (from a FastAPI backend, with `httpx`)

```python
import json
import httpx

API = "http://module-finder:8001"
HEADERS = {"X-API-Key": "change-me"}


async def start_scan(domain: str, client_ref: str) -> str:
    async with httpx.AsyncClient(base_url=API, headers=HEADERS) as client:
        resp = await client.post("/scans", json={"mode": "domain", "target": domain, "client_ref": client_ref})
        resp.raise_for_status()
        return resp.json()["id"]


async def follow_scan(scan_id: str):
    """Yield parsed events until the scan finishes."""
    async with httpx.AsyncClient(base_url=API, headers=HEADERS, timeout=None) as client:
        async with client.stream("GET", f"/scans/{scan_id}/events") as resp:
            async for line in resp.aiter_lines():
                if line.startswith("data: "):
                    yield json.loads(line[6:])


async def get_results(scan_id: str) -> dict:
    async with httpx.AsyncClient(base_url=API, headers=HEADERS) as client:
        resp = await client.get(f"/scans/{scan_id}/results")
        resp.raise_for_status()
        return resp.json()
```

`client_ref` makes this call safe to retry: if the request times out on your
side but actually reached the scanner, retrying with the same `client_ref`
returns the scan that was already started instead of launching a second one.

To show live progress in your own frontend, relay the stream from your backend
(for example with a FastAPI `StreamingResponse`). That keeps the API key off the
browser and lets you add your own user authorization.

### Browser

The browser's `EventSource` can't send custom headers, so it can't pass
`X-API-Key`. Proxy the stream through your backend as shown above. If you must
call the API directly, use `fetch()` with a streaming reader instead.

---

## Limits and behaviour

- **Concurrency and queueing:** at most `MODULE_FINDER_MAX_SCANS` scans run at
  once; the rest wait in a priority queue (highest `priority`, then oldest
  first) up to `MODULE_FINDER_MAX_QUEUED`. `POST /scans` returns `429` only
  once the queue itself is full.
- **Isolation:** each scan runs in its own process and process group. A crash
  affects only that scan, and cancelling (or the stall watchdog stopping a
  stuck scan) stops all of its child processes.
- **SSRF protection:** every target is checked against the public internet
  both at submission (`422 target_not_allowed`) and again at fetch time
  (silently skipped, counted in `progress.counts.blocked`) — see
  [DEPLOY.md](DEPLOY.md) §2. This is defense in depth; the egress firewall
  there is still the primary control.
- **Storage:** scan files live in `MODULE_FINDER_SCANS_DIR/<id>/`. Finished
  scans older than `MODULE_FINDER_RETENTION_DAYS` are deleted automatically;
  delete one immediately with `DELETE /scans/{id}/data`.
- **Restarts:** scans that are still `queued` survive an API restart (the
  queue lives in the database). A scan that was
  `running` during a restart is marked `failed` (`error_code: "process_died"`)
  and is not resumed.
- **Duration:** `domain` scans take minutes to hours, depending on the target's
  size and the settings in `config/config.json`. `urls` scans are usually fast.
  A scan with no progress for `MODULE_FINDER_STALL_MINUTES` is stopped; one
  that's still making progress at `MODULE_FINDER_MAX_SCAN_HOURS` finishes with
  what it has (`partial: true`) rather than running forever.
- **Network:** the scanner contacts the targets, public package registries
  (npm, PyPI, Packagist, Maven Central, WordPress.org) and OSV.dev. Registry
  results are cached for 7 days in `.cache/` (SQLite, safe for several scans
  at once); inconclusive lookups are never cached.
- **Scope:** your application is still responsible for authorizing *which*
  targets a user may scan — the SSRF guard only blocks non-public addresses,
  not unauthorized ones. Check ownership/engagement scope before calling
  `POST /scans`.
