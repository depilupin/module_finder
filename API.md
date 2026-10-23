# Module Finder HTTP API

The API starts dependency-confusion scans, streams their progress live, and
returns their results. Each scan runs in its own background process, so your
application never blocks on one.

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

```bash
# Local (reads .env)
uv run module-finder-api

# Docker (the image contains all recon tools and parser runtimes)
docker run --rm -p 8000:8000 \
  --env-file .env \
  -v "$(pwd)/output:/app/output" -v "$(pwd)/.cache:/app/.cache" \
  module-finder module-finder-api
```

Interactive OpenAPI docs are served at `http://localhost:8000/docs`.

| Variable | Default | Purpose |
|---|---|---|
| `MODULE_FINDER_API_KEY` | unset | Required `X-API-Key` value. **Unset means no authentication**, which is only safe on localhost. |
| `MODULE_FINDER_MAX_SCANS` | `2` | Maximum number of scans running at once. |
| `MODULE_FINDER_API_HOST` | `0.0.0.0` | Bind address. |
| `MODULE_FINDER_API_PORT` | `8000` | Bind port. |
| `MODULE_FINDER_SCANS_DIR` | `output/api` | Where each scan's files are stored. |
| `MODULE_FINDER_TLS_VERIFY` | `true` | TLS verification for target downloads and registry checks. |
| `MODULE_FINDER_MAX_RESPONSE_BYTES` | `26214400` | Largest file (in bytes) a parser downloads. |

Scan tuning (threads, crawl depth, timeouts, which registries to query) comes
from `config/config.json`.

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

### `POST /scans` — start a scan

**Request body**

| Field | Type | Required | Description |
|---|---|---|---|
| `mode` | `"domain"` \| `"alive_hosts"` \| `"urls"` | yes | See the modes table below. |
| `target` | string | for `domain` | Root domain, e.g. `example.com`. |
| `targets` | string[] | for `alive_hosts` / `urls` | Up to 10,000 entries. |
| `parsers` | string[] | no | Any of `js`, `php`, `python`, `java`, `wp`. Default: all. |

| Mode | What runs | `targets` format |
|---|---|---|
| `domain` | Subdomain enumeration → alive check → crawl → manifest probing → parsing → registry checks | — (uses `target`) |
| `alive_hosts` | Crawl → manifest probing → parsing → registry checks | Hosts or origins: `app.example.com`, `https://app.example.com:8443` |
| `urls` | Parsing → registry checks (no recon) | Full `http(s)://` URLs of JS bundles, manifests, source maps, etc. |

```json
{ "mode": "domain", "target": "example.com", "parsers": ["js", "python"] }
```

```json
{ "mode": "urls", "targets": ["https://app.example.com/static/main.js", "https://app.example.com/package.json"] }
```

**Response — `202 Accepted`**: a [scan status object](#scan-status-object)
with `state: "queued"`.

**Errors**: `422` invalid body, `429` scan limit reached.

### `GET /scans` — list scans

Query: `limit` (1–500, default 50). Returns an array of
[scan status objects](#scan-status-object), newest first.

### `GET /scans/{id}` — scan status

Returns one [scan status object](#scan-status-object). `404` if the ID is unknown.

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
  "summary": {
    "total_entries": 4,
    "public": 3,
    "private": 0,
    "takeover_risks": 0,
    "vulnerabilities": 0
  }
}
```

| Field | Present | Description |
|---|---|---|
| `state` | always | `queued` → `running` → `completed` \| `failed` \| `cancelled` |
| `created_at`, `started_at`, `finished_at`, `updated_at` | as reached | Unix timestamps (seconds). |
| `pid` | once running | Scan process ID. |
| `summary` | `completed` | Headline counts. `takeover_risks` counts names an attacker could register; `private` also includes claimed-scope packages to review. |
| `error` | `failed` | Failure reason. |

### `GET /scans/{id}/events` — live progress

A `text/event-stream` (Server-Sent Events) response. It replays every past
event, then streams new ones as they happen, and closes once the scan reaches a
final state. Keep-alive comments (`: keepalive`) are sent during quiet periods.

To resume after a disconnect, send the last event `id` you received in the
`Last-Event-ID` header; only newer events are sent. See [Live events](#live-events)
for the payloads.

### `GET /scans/{id}/results` — scan results

Available once `state` is `completed`. Before that it returns `409`.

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

### `DELETE /scans/{id}` — cancel a scan

Stops the scan and everything it started (recon tools, parser daemons). It
returns the updated status object with `state: "cancelled"`; this can take up
to about 15 seconds. Calling it on a scan that has already finished returns
that scan's status unchanged. Results aren't available for cancelled scans.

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
| `status` | `state`; `summary` when completed; `error` when failed | The scan starts and finishes. |
| `phase` | `name` | A pipeline phase starts (see below). |
| `progress` | `parsing`, `enrichment`, `errors` | At most once per second while work is running. |
| `error` | `message` | A single file failed to parse. The scan continues. |
| `log` | `level` (`warning` / `error`), `message` | A warning from the scanner, e.g. a parser runtime is missing. |

**Phase names** (in order; the first two only appear in `domain` and `alive_hosts` modes):

1. `Phase 1 & 2: Reconnaissance`
2. `Phase 3: Root File Discovery`
3. `Phase 4: Parallel AST Parsing & Manifest Extraction`
4. `Phase 5: Registry Enrichment (isPublic verification)`
5. `Generating report`

**Progress payload**

```json
{
  "type": "progress",
  "parsing": {
    "js":  { "done": 120, "total": 340 },
    "pkg": { "done": 3,   "total": 3 },
    "map": { "done": 40,  "total": 95 }
  },
  "enrichment": { "done": 0, "total": 0 },
  "errors": 2
}
```

`parsing` keys are file categories: `js`, `src` (HTML pages with inline
scripts), `map`, `pkg` (package.json), `lock` (package-lock), `har`, `php`,
`python`, `java`, `wp`. Totals can go up during a scan, because the parser finds
new source maps and JS chunks as it reads bundles. `enrichment` tracks registry
lookups in Phase 5.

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
  "vulnerabilities": []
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

| Classification | Tier | Meaning | Action |
|---|---|---|---|
| `SCOPED_PRIVATE_UNCLAIMED_ORG` | CRITICAL (90) | Scoped npm package, and the scope itself is unregistered. | Anyone can claim the scope and publish the package. Report it. |
| `UNCLAIMED_PUBLIC` | HIGH (75) | The package name isn't registered on the public registry. | Anyone can publish it. Report it. |
| `SCOPED_PRIVATE_CLAIMED_ORG` | MEDIUM (40) | Scoped package is missing, but the scope is claimed. | Confirm that the scope owner is the target. |
| `NOT_FOUND_WEAK_EVIDENCE` | LOW (25) | Not on the registry, but the name was only inferred (license banner, Python import name, PHP namespace, Java class). | Usually a misidentified name. Check manually if relevant. |
| `STDLIB_OR_LOCAL` | LOW (15) | Built-in module, local file, or alias; also npm names that can no longer be registered. | None. |
| `UNVERIFIED` | LOW (10) | The registry lookup failed (network error or rate limit). | Re-run the scan. |
| `PUBLIC` | LOW (0) | Exists on the public registry. | Check `vulnerabilities`. |

---

## Errors

Errors use FastAPI's standard shape:

```json
{ "detail": "scan is running; results are available once completed" }
```

Validation errors (`422`) put a list in `detail`:

```json
{ "detail": [{ "loc": ["body"], "msg": "Value error, mode=domain requires a valid 'target' domain, e.g. example.com", "type": "value_error" }] }
```

| Status | When |
|---|---|
| `401` | Missing or wrong `X-API-Key`. |
| `404` | Unknown scan ID. |
| `409` | Results requested before the scan completed (or for a failed or cancelled scan). |
| `422` | Invalid request body: bad mode, domain, host, URL or parser name. |
| `429` | `MODULE_FINDER_MAX_SCANS` scans are already running. Retry later. |
| `500` | The scan process couldn't be signalled during cancel. |

---

## Client examples

### curl

```bash
API=http://localhost:8000; KEY="X-API-Key: change-me"

ID=$(curl -s -X POST $API/scans -H "$KEY" -H 'content-type: application/json' \
      -d '{"mode":"domain","target":"example.com"}' | jq -r .id)

curl -N -H "$KEY" $API/scans/$ID/events          # live stream
curl -s -H "$KEY" $API/scans/$ID | jq .state      # poll
curl -s -H "$KEY" $API/scans/$ID/results | jq '.summary, .private_packages'
curl -s -X DELETE -H "$KEY" $API/scans/$ID        # cancel
```

### Python (from a FastAPI backend, with `httpx`)

```python
import json
import httpx

API = "http://module-finder:8000"
HEADERS = {"X-API-Key": "change-me"}


async def start_scan(domain: str) -> str:
    async with httpx.AsyncClient(base_url=API, headers=HEADERS) as client:
        resp = await client.post("/scans", json={"mode": "domain", "target": domain})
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

To show live progress in your own frontend, relay the stream from your backend
(for example with a FastAPI `StreamingResponse`). That keeps the API key off the
browser and lets you add your own user authorization.

### Browser

The browser's `EventSource` can't send custom headers, so it can't pass
`X-API-Key`. Proxy the stream through your backend as shown above. If you must
call the API directly, use `fetch()` with a streaming reader instead.

---

## Limits and behaviour

- **Concurrency:** at most `MODULE_FINDER_MAX_SCANS` scans run at once. There's
  no queue; extra requests get `429`.
- **Isolation:** each scan runs in its own process and process group. A crash
  affects only that scan, and cancelling stops all of its child processes.
- **Storage:** scan files live in `MODULE_FINDER_SCANS_DIR/<id>/` and are kept
  until you delete them.
- **Restarts:** if the API restarts while scans are running, those scans are
  marked `failed` ("scan process exited unexpectedly"). They are not resumed.
- **Duration:** `domain` scans take minutes to hours, depending on the target's
  size and the settings in `config/config.json`. `urls` scans are usually fast.
- **Network:** the scanner contacts the targets, public package registries
  (npm, PyPI, Packagist, Maven Central, WordPress.org) and OSV.dev. Registry
  results are cached for 7 days in `.cache/`; inconclusive lookups are never
  cached.
- **Scope:** the API doesn't check that you're authorized to scan a target.
  Validate targets in your application before calling `POST /scans`.
