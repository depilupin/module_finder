# Request / Response Reference

Exactly what each endpoint accepts and returns, so you can build a frontend for
it. All examples are real responses captured from the running API.

> **Call this API from your backend, not from the browser.** It authenticates
> with a server-side key (`X-API-Key`), and the browser's `EventSource` can't
> send headers. Your FastAPI app should proxy these endpoints and add its own
> user authentication. Unless noted otherwise, the shapes below are what your
> proxy receives and can pass through unchanged.

> Where this data is stored (scan status and findings in the scanner's own
> database, result files on disk) is described in [DATABASE.md](DATABASE.md).
> Your frontend doesn't need it: everything comes through these endpoints.

- [Conventions](#conventions)
- [TypeScript types](#typescript-types)
- [1. Queue a scan — `POST /scans`](#1-queue-a-scan--post-scans)
- [2. List scans — `GET /scans`](#2-list-scans--get-scans)
- [3. Scan status — `GET /scans/{id}`](#3-scan-status--get-scansid)
- [4. Live events — `GET /scans/{id}/events`](#4-live-events--get-scansidevents)
- [5. Results — `GET /scans/{id}/results`](#5-results--get-scansidresults)
- [6. Findings page — `GET /scans/{id}/findings`](#6-findings-page--get-scansidfindings)
- [7. Failures page — `GET /scans/{id}/failures`](#7-failures-page--get-scansidfailures)
- [8. Cancel — `DELETE /scans/{id}`](#8-cancel--delete-scansid)
- [9. Delete data — `DELETE /scans/{id}/data`](#9-delete-data--delete-scansiddata)
- [10. Health — `GET /health`](#10-health--get-health)
- [Errors (all endpoints)](#errors-all-endpoints)
- [Building the UI](#building-the-ui)

---

## Conventions

| Item | Value |
|---|---|
| Base URL | `http://<scanner-host>:8001` |
| Auth header | `X-API-Key: <key>`, on every request when a key is configured |
| Request body | JSON, `Content-Type: application/json` (only `POST /scans` has a body) |
| Timestamps | Unix epoch **seconds** as floats, e.g. `1792729539.9074957`. In JS: `new Date(ts * 1000)` |
| Scan IDs | 32 lowercase hex characters, e.g. `d93d860c0fc7462f9e8573da973a2764` |
| Optional fields | Missing from the JSON (not `null`) until they apply. Exception: `isPublic` can be `null`. |
| Response envelope | Every JSON **object** response gets an `api_version: 2` field merged in (added by server middleware; harmless to ignore). The two array-shaped responses — `GET /scans` and the SSE stream — are never wrapped, so their shape is exactly as documented. |

---

## TypeScript types

Copy these into your frontend.

```ts
// ── Requests ──────────────────────────────────────────────────────────────
export type ScanMode = "domain" | "alive_hosts" | "urls";
export type Parser = "js" | "php" | "python" | "java" | "wp";
export type Profile = "standard" | "lean";

interface CreateScanCommon {
  parsers?: Parser[];
  profile?: Profile;          // default "standard"
  priority?: number;          // 0-9, default 0; higher leaves the queue first
  max_hours?: number;         // per-scan override of the server's safety cap
  client_ref?: string;        // idempotency key, <=64 chars
}

export type CreateScanRequest = CreateScanCommon &
  ( { mode: "domain"; target: string }
  | { mode: "alive_hosts" | "urls"; targets: string[] } );

// ── Scan status ───────────────────────────────────────────────────────────
export type ScanState = "queued" | "running" | "completed" | "failed" | "cancelled";
export type ErrorCode = "stalled" | "no_live_hosts" | "tool_missing" | "process_died" | "internal";

export interface ByTier { critical: number; high: number; medium: number; low: number; info: number }

export interface ScanSummary {
  total_entries: number;   // all findings rows
  public: number;          // found on public registries
  private: number;         // possible confusion targets (incl. claimed scopes to review)
  takeover_risks: number;  // names anyone can register right now
  vulnerabilities: number; // OSV advisories across public packages
  by_tier: ByTier;
}

export type PhaseKey = "recon" | "crawl" | "root_files" | "parsing" | "registry" | "report";
export interface Counter { done: number; total: number }
export type ParsingCategory =
  "js" | "src" | "map" | "pkg" | "lock" | "har" | "php" | "python" | "java" | "wp";

export interface ProgressSnapshot {
  phase: PhaseKey | null;
  phase_index: number | null;
  phases: PhaseKey[];                               // only the phases THIS scan's mode runs
  counts: { subdomains: number; live_hosts: number; files_found: number; blocked: number };
  parsing: Partial<Record<ParsingCategory, Counter>>;
  registry: Counter;
  findings_so_far: Partial<Record<"critical" | "high" | "medium" | "low", number>>;
  truncated: boolean;   // a config.json size limit (max_hosts/max_files) was hit
  partial: boolean;     // the time budget (max_hours) was hit
  updated_at: number;
}

export interface ScanStatus {
  id: string;
  state: ScanState;
  mode: ScanMode;
  created_at: number;
  updated_at: number;
  priority?: number;
  client_ref?: string;
  queue_position?: number;   // present only while state === "queued"
  pid?: number;              // present once running
  started_at?: number;       // present once running
  progress?: ProgressSnapshot; // present once running
  finished_at?: number;      // present when completed / cancelled / failed
  summary?: ScanSummary;     // present when completed
  partial?: boolean;         // present when completed
  result_expires_at?: number; // present once finished, unless retention is disabled
  error?: string;            // present when failed — safe to show
  error_code?: ErrorCode;    // present when failed
  api_version: 2;
}

// ── Live events (SSE `data:` payloads) ────────────────────────────────────
interface EventBase { seq: number; ts: number }

export type ScanEvent =
  | (EventBase & { type: "status"; state: "running" | "completed" | "failed" | "cancelled";
                   summary?: ScanSummary; partial?: boolean; error?: string; error_code?: ErrorCode })
  | (EventBase & { type: "phase"; name: PhaseKey })
  | (EventBase & { type: "progress"; parsing: Partial<Record<ParsingCategory, Counter>>;
                   enrichment: Counter; counts: ProgressSnapshot["counts"]; errors: number })
  | (EventBase & { type: "error"; message: string })
  | (EventBase & { type: "log"; level: "warning" | "error" | "critical"; message: string });

// ── Results ───────────────────────────────────────────────────────────────
export type Classification =
  | "PUBLIC" | "STDLIB_OR_LOCAL" | "UNVERIFIED" | "NOT_FOUND_WEAK_EVIDENCE"
  | "SCOPED_PRIVATE_CLAIMED_ORG" | "UNCLAIMED_PUBLIC" | "SCOPED_PRIVATE_UNCLAIMED_ORG";
export type RiskTier = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface Vulnerability {
  id: string;            // e.g. "GHSA-xxxx-xxxx-xxxx"
  summary: string;
  severity: string;      // "HIGH" | "MODERATE" | ... | CVSS vector | "UNKNOWN"
  aliases: string[];     // e.g. ["CVE-2024-1234"]
}

export type FindingGroup =
  | "js_files" | "js_map_files" | "har_files" | "package_json_files" | "package_lock_files"
  | "source_files" | "php_packages" | "python_packages" | "java_packages"
  | "wp_core" | "wp_plugins" | "wp_themes";

export interface Finding {
  dependency: string;            // npm, vendor/package, group:artifact, PyPI name, WP slug
  normalizedDependency: string;
  version: string;               // "" when unknown; may be a range like "^1.2.0"
  filename: string;              // URL the dependency was found in
  sourceEndpoint: string;
  sourceEndpoints: string[];     // every URL it was found in
  isPublic: boolean | null;      // null = registry lookup inconclusive
  confusionRisk: Classification;
  classification: Classification;
  riskScore: number;             // 0–100
  riskTier: RiskTier;
  riskReason: string;
  riskSummary: string;
  evidence: string[];            // e.g. ["IMPORT", "PIP_EXTRA_INDEX_URL"]
  versionSource?: string;        // "manifest" | "runtime" | "source_map" | "license" | "cdn" | ...
  confidence?: number;           // 0–1
  runtimeObserved?: boolean;
  vulnerabilities: Vulnerability[];
  group?: FindingGroup;          // present on rows from GET /findings (not nested, so needed)
}

export interface PrivatePackage { endpoint: string; package: string }

export interface PublicPackage {
  package: string;
  normalizedDependency: string;
  version: string;
  ecosystem: "npm" | "pypi" | "packagist" | "maven" | "wordpress" | "local" | "unknown";
  dependencyType: string;        // the finding's source type, e.g. "package_json", "js"
  runtimeObserved: boolean;
  classification: Classification;
  source: string;
  sourceEndpoint: string;
  sourceEndpoints: string[];
  subpaths: string[];
  evidence: string[];
  versionSource: string;
  confidence: number;
  riskScore: number;
  riskReason: string;
  riskTier: RiskTier;
  riskSummary: string;
}

export interface ScanResults {
  id: string;
  summary: ScanSummary;
  findings: Record<FindingGroup, Finding[]>;  // all 12 keys always present (may be [])
  private_packages: PrivatePackage[];
  public_packages: PublicPackage[];
  api_version: 2;
}

export interface FindingsPage {
  total: number;
  items: Finding[];
  facets: { tier: Partial<Record<RiskTier, number>>; classification: Partial<Record<Classification, number>> };
  api_version: 2;
}

export interface Failure {
  url: string;
  http_status: number | null;
  error: string | null;
  retry_count: number;
  download_status: "not_started" | "success" | "failed";
  parse_status: "not_started" | "not_run" | "success" | "failed";
}

export interface FailuresPage { total: number; items: Failure[]; api_version: 2 }

export interface HealthStatus {
  ok: boolean;          // false when the database is unreachable
  database: boolean;
  running: number;
  queued: number | null; // null when the database is unreachable
  max_scans: number;
  max_queued: number;
  tools: { subfinder: boolean; "httpx-toolkit": boolean; katana: boolean; node: boolean; php: boolean; java: boolean };
  api_version: 2;
}

// ── Errors ────────────────────────────────────────────────────────────────
export type ValidationCode =
  | "invalid_domain" | "invalid_target" | "target_not_allowed" | "too_many_targets" | "unknown_parser";
export interface ApiError { detail: string; api_version: 2 }
export interface ValidationError {
  detail: { type: string; loc: (string | number)[]; msg: string; code?: ValidationCode }[];
  api_version: 2;
}
```

---

## 1. Queue a scan — `POST /scans`

### Request

```http
POST /scans
X-API-Key: <key>
Content-Type: application/json
```

| Field | Type | Required | Rules |
|---|---|---|---|
| `mode` | `"domain"` \| `"alive_hosts"` \| `"urls"` | yes | |
| `target` | string | when `mode = "domain"` | A valid domain, e.g. `example.com`. Trimmed and lowercased. Must resolve to a public address (see `target_not_allowed` below). Ignored in other modes. |
| `targets` | string[] | when `mode` is `"alive_hosts"` or `"urls"` | 1–10,000 items. Blank items are dropped. Every item must resolve to a public address. Ignored for `domain`. |
| `parsers` | string[] | no | Any of `js`, `php`, `python`, `java`, `wp`. Omit or send `null` for all. |
| `profile` | `"standard"` \| `"lean"` | no | Settings bundle; default `"standard"`. `"lean"` runs noticeably lighter (and a bit slower) — good for cost-sensitive plans. |
| `priority` | integer | no | 0–9, default 0. Higher leaves the queue first. Map your subscription tiers to this; the scanner has no concept of plans itself. |
| `max_hours` | number | no | Overrides the server's default safety cap for this one scan. |
| `client_ref` | string | no | ≤64 chars. Send your own request ID here; retrying the same `client_ref` after a timeout returns the original scan instead of starting a second one. |

What each mode expects in `targets`:

| Mode | Accepts | Examples |
|---|---|---|
| `alive_hosts` | Host, optional scheme, optional port | `app.example.com`, `https://app.example.com:8443` |
| `urls` | Full `http://` or `https://` URLs | `https://app.example.com/static/main.js` |

Every target (and the `domain` target) is resolved and checked against the
SSRF guard **when you submit the request**, not just later when the scanner
fetches it — an address that doesn't resolve to the public internet is
rejected immediately with `422`. See [target_not_allowed](#errors-all-endpoints).

```json
{ "mode": "domain", "target": "example.com" }
```
```json
{ "mode": "alive_hosts", "targets": ["app.example.com", "https://api.example.com:8443"], "parsers": ["js"] }
```
```json
{ "mode": "urls", "targets": ["https://app.example.com/static/main.js", "https://app.example.com/package.json"],
  "client_ref": "scan-req-8f2a", "priority": 3 }
```

### Response `202 Accepted` → `ScanStatus`

```json
{
  "id": "e58414cf3bbb4159be899fcfe1655f30",
  "state": "queued",
  "mode": "urls",
  "created_at": 1792731263.770578,
  "priority": 0,
  "client_ref": "scan-req-8f2a",
  "updated_at": 1792731263.77063,
  "queue_position": 1,
  "api_version": 2
}
```

Save `id`. If a slot is free, the scan usually moves out of `queued` within a
second or two; under load it waits at `queue_position` until one frees up.

If you sent a `client_ref` that matches an existing scan, you get that scan's
**current** status back (whatever state it's actually in) instead of a fresh
`queued` one — same `202`, same shape.

### Other responses

| Status | Body | Show the user |
|---|---|---|
| `422` | `ValidationError` | Map `detail[].msg` (or `detail[].code` — see below) to the form. |
| `429` | `{"detail": "queue is full (200 scans waiting); try again later", "api_version": 2}` | "Scanner is at capacity — try again shortly." This is the *queue* being full, not the running-scan limit; a busy scanner just queues your scan instead. |
| `401` | `{"detail": "invalid or missing X-API-Key", "api_version": 2}` | Backend misconfiguration; this shouldn't reach end users. |

Real `422` examples:

```json
{ "detail": [{ "type": "missing", "loc": ["body", "mode"], "msg": "Field required" }] }
```
```json
{ "detail": [{ "type": "literal_error", "loc": ["body", "mode"],
               "msg": "Input should be 'domain', 'alive_hosts' or 'urls'" }] }
```
```json
{ "detail": [{ "type": "value_error", "loc": ["body"], "code": "invalid_domain",
               "msg": "Value error, mode=domain requires a valid 'target' domain, e.g. example.com" }] }
```
```json
{ "detail": [{ "type": "value_error", "loc": ["body"], "code": "target_not_allowed",
               "msg": "Value error, target not allowed (does not resolve to a public address): ['http://127.0.0.1/x.js']" }] }
```

Cross-field errors (`loc: ["body"]`) start with `"Value error, "`; strip that
prefix before showing them. `code` (when present — use it over string-matching
`msg`):

| `code` | Meaning |
|---|---|
| `invalid_domain` | `mode=domain` with a malformed `target`. |
| `invalid_target` | `targets` missing/empty, or an entry doesn't look like a valid host/URL. |
| `target_not_allowed` | A target doesn't resolve to the public internet (loopback, private range, link-local, cloud metadata, or unresolvable). This is a security control, not a bug — explain it as "that target can't be scanned" rather than a generic error. |
| `too_many_targets` | More than 10,000 entries in `targets`. |
| `unknown_parser` | A name in `parsers` isn't `js`/`php`/`python`/`java`/`wp`. |

---

## 2. List scans — `GET /scans`

### Request

```http
GET /scans?limit=50
GET /scans?ids=d93d860c...,e58414cf...
GET /scans?state=queued,running
X-API-Key: <key>
```

| Query | Type | Default | Rules |
|---|---|---|---|
| `limit` | int | `50` | 1–500. Ignored when `ids` is given. |
| `ids` | string | — | Comma-separated scan ids, at most 200. Returns exactly those (unknown ones silently skipped), in the order you listed them. **Use this to fetch just one user's scans** rather than paging through everyone's. |
| `state` | string | — | Comma-separated states to keep, e.g. `queued,running` for an "ongoing scans" view. |

### Response `200` → `ScanStatus[]`

A bare array — **not** wrapped with `api_version` (see [Conventions](#conventions)).
With no `ids`, newest-updated first; no pagination cursor beyond `limit`.

```json
[
  { "id": "d93d860c0fc7462f9e8573da973a2764", "state": "completed", "mode": "urls",
    "created_at": 1792729539.90, "updated_at": 1792729561.17, "pid": 2622,
    "started_at": 1792729541.11, "finished_at": 1792729561.17,
    "summary": { "total_entries": 4, "public": 3, "private": 0, "takeover_risks": 0, "vulnerabilities": 0,
                 "by_tier": { "critical": 0, "high": 0, "medium": 0, "low": 1, "info": 3 } } }
]
```

---

## 3. Scan status — `GET /scans/{id}`

### Request

```http
GET /scans/d93d860c0fc7462f9e8573da973a2764
X-API-Key: <key>
```

### Response `200` → `ScanStatus`

Which fields are present depends on `state`:

| `state` | Fields present |
|---|---|
| `queued` | `id`, `state`, `mode`, `created_at`, `updated_at`, `priority`, `queue_position` |
| `running` | + `pid`, `started_at`, `progress` |
| `completed` | + `finished_at`, `summary`, `partial`, `result_expires_at` |
| `failed` | + `error`, `error_code` (+ `finished_at`, `result_expires_at` unless the process died with no record) |
| `cancelled` | + `finished_at`, `result_expires_at` |

`queued`:
```json
{ "id": "e584...", "state": "queued", "mode": "urls", "priority": 3,
  "created_at": 1792731263.77, "updated_at": 1792731263.77, "queue_position": 2, "api_version": 2 }
```

`running` (real example, mid-scan):
```json
{
  "id": "d93d860c...", "state": "running", "mode": "urls",
  "created_at": 1792782438.70, "updated_at": 1792782445.87, "pid": 42337, "started_at": 1792782439.83,
  "progress": {
    "phase": "registry", "phase_index": 1, "phases": ["parsing", "registry", "report"],
    "counts": { "subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0 },
    "parsing": { "pkg": { "done": 1, "total": 1 }, "js": { "done": 1, "total": 1 }, "map": { "done": 1, "total": 1 } },
    "registry": { "done": 1, "total": 3 },
    "findings_so_far": {},
    "truncated": false, "partial": false,
    "updated_at": 1792782445.80
  },
  "api_version": 2
}
```
Note `phases` here is only 3 long — `urls` mode never runs `recon`/`crawl`/`root_files`.
Build your stepper from `phases`/`phase_index`, not a hardcoded 6-step list.

`completed`:
```json
{
  "id": "beda6258...", "state": "completed", "mode": "urls",
  "created_at": 1792782438.70, "updated_at": 1792782449.88, "pid": 42337, "started_at": 1792782439.83,
  "finished_at": 1792782449.88,
  "summary": { "total_entries": 4, "public": 0, "private": 0, "takeover_risks": 0, "vulnerabilities": 0,
               "by_tier": { "critical": 0, "high": 0, "medium": 0, "low": 4, "info": 0 } },
  "partial": false, "result_expires_at": 1795374449.88,
  "api_version": 2
}
```

`failed` (stalled):
```json
{ "id": "…", "state": "failed", "mode": "domain", "finished_at": 1792729600.1,
  "error": "no progress for over 30 minutes", "error_code": "stalled", "api_version": 2 }
```

`failed` (the API restarted while it was running):
```json
{ "id": "…", "state": "failed", "error": "scan process exited unexpectedly", "error_code": "process_died", "api_version": 2 }
```

### Other responses

`404` → `{"detail": "scan not found", "api_version": 2}` for unknown or malformed IDs.

---

## 4. Live events — `GET /scans/{id}/events`

### Request

```http
GET /scans/d93d860c0fc7462f9e8573da973a2764/events
X-API-Key: <key>
Accept: text/event-stream
Last-Event-ID: 7          (optional; resume after event 7)
```

### Response `200` — `Content-Type: text/event-stream`

The response is a stream, not one JSON document. It replays every past event,
then sends new ones as they happen, and **closes when the scan reaches
`completed`, `failed` or `cancelled`**. Each message:

```
id: 5
event: progress
data: {"seq": 5, "ts": 1792729541.72, "type": "progress", "parsing": {"pkg": {"done": 0, "total": 1}, "js": {"done": 0, "total": 1}}, "enrichment": {"done": 0, "total": 0}, "counts": {"subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0}, "errors": 0}

```

During quiet periods the server sends `: keepalive` comment lines every 15
seconds. Ignore them. SSE payloads are never wrapped with `api_version`.

A real complete stream for a short scan (`data` payloads, `ts` omitted):

```json
{"seq": 1,  "type": "status", "state": "running"}
{"seq": 2,  "type": "log", "level": "warning", "message": "PHP is not installed on this system. PHP AST parser will be disabled."}
{"seq": 4,  "type": "phase", "name": "parsing"}
{"seq": 5,  "type": "progress", "parsing": {"pkg": {"done": 0, "total": 1}, "js": {"done": 0, "total": 1}}, "enrichment": {"done": 0, "total": 0}, "counts": {"subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0}, "errors": 0}
{"seq": 6,  "type": "phase", "name": "registry"}
{"seq": 8,  "type": "progress", "parsing": {"pkg": {"done": 1, "total": 1}, "js": {"done": 1, "total": 1}, "map": {"done": 1, "total": 1}}, "enrichment": {"done": 3, "total": 3}, "counts": {"subdomains": 0, "live_hosts": 0, "files_found": 0, "blocked": 0}, "errors": 0}
{"seq": 12, "type": "phase", "name": "report"}
{"seq": 13, "type": "status", "state": "completed", "summary": {"total_entries": 4, "public": 0, "private": 0, "takeover_risks": 0, "vulnerabilities": 0, "by_tier": {"critical": 0, "high": 0, "medium": 0, "low": 4, "info": 0}}, "partial": false}
```

### Event types

| `type` | Fields | Frequency | UI use |
|---|---|---|---|
| `status` | `state`; `summary`, `partial` (completed); `error`, `error_code` (failed) | 2 per scan | Switch the screen state. On `completed`, fetch results. |
| `phase` | `name` (a `PhaseKey`) | a few per scan | Stepper / current-step label. |
| `progress` | `parsing`, `enrichment`, `counts`, `errors` | At most once per second | Progress bars. **Each event is a full snapshot**, so replace previous values instead of adding to them. |
| `error` | `message` | Per failed file | Optional "N files failed" counter or log panel. The scan continues. |
| `log` | `level`, `message` | Occasional | Warnings panel (e.g. a missing parser runtime). |

`phase.name` values, in order. `recon`/`crawl`/`root_files` only run for
`domain` mode; `alive_hosts` skips `recon`; `urls` runs only the last three:

| `name` | Suggested label |
|---|---|
| `recon` | Finding subdomains |
| `crawl` | Crawling for paths |
| `root_files` | Probing for manifests |
| `parsing` | Parsing files |
| `registry` | Checking registries |
| `report` | Building report |

`progress.parsing` keys and labels: `js` JS bundles · `src` HTML pages ·
`map` source maps · `pkg` package.json · `lock` package-lock · `har` HAR files ·
`php` PHP · `python` Python · `java` Java · `wp` WordPress. Only categories with
work are present. **`total` can go up during a scan**, because new source maps
and JS chunks are discovered while parsing.

`progress.counts`: `subdomains`/`live_hosts` (recon), `files_found` (crawl/manifest
probing), `blocked` (targets skipped because they resolved off the public
internet — this is normal, not an error; show it as an informational count if
you show it at all).

This same object is also what you get at `status` on the
[scan status object](#3-scan-status--get-scansid) — so a client that only
polls (never opens `/events`) still sees live progress.

### Other responses

`404` → `{"detail": "scan not found"}` (sent before the stream starts).

---

## 5. Results — `GET /scans/{id}/results`

### Request

```http
GET /scans/d93d860c0fc7462f9e8573da973a2764/results
X-API-Key: <key>
```

### Response `200` → `ScanResults`

Only when `state` is `completed`. **Size:** large domains can produce
thousands of findings (multiple MB of JSON) — if you only need a ranked page
of findings for a details view, prefer
[`GET /scans/{id}/findings`](#6-findings-page--get-scansidfindings) instead.

```json
{
  "id": "d93d860c0fc7462f9e8573da973a2764",
  "summary": { "...": "same as the status object" },
  "findings": {
    "js_files": [ /* Finding */ ],
    "js_map_files": [], "har_files": [],
    "package_json_files": [ /* Finding */ ],
    "package_lock_files": [], "source_files": [], "php_packages": [], "python_packages": [],
    "java_packages": [], "wp_core": [], "wp_plugins": [], "wp_themes": []
  },
  "private_packages": [ { "endpoint": "https://app.example.com/static/main.js", "package": "@acme/billing" } ],
  "public_packages": [ /* PublicPackage */ ],
  "api_version": 2
}
```

A real `Finding` (from `findings.package_json_files`):

```json
{
  "filename": "http://127.0.0.1:8765/package.json",
  "sourceEndpoint": "http://127.0.0.1:8765/package.json",
  "sourceEndpoints": ["http://127.0.0.1:8765/package.json"],
  "dependency": "mf-internal-billing-zq7x",
  "normalizedDependency": "mf-internal-billing-zq7x",
  "version": "1.0.0",
  "isPublic": null,
  "confusionRisk": "UNVERIFIED",
  "vulnerabilities": [],
  "classification": "UNVERIFIED",
  "versionSource": "manifest",
  "confidence": 1.0,
  "runtimeObserved": false,
  "evidence": ["PACKAGE_JSON"],
  "riskScore": 10,
  "riskReason": "registry lookup was inconclusive (network error or rate limit); re-run to verify",
  "riskTier": "LOW",
  "riskSummary": "UNVERIFIED (LOW): registry lookup was inconclusive (network error or rate limit); re-run to verify",
  "group": "package_json_files"
}
```

A real `PublicPackage`:

```json
{
  "package": "react", "normalizedDependency": "react", "version": "18.2.0",
  "ecosystem": "npm", "dependencyType": "package_json", "runtimeObserved": false,
  "classification": "PUBLIC",
  "source": "http://127.0.0.1:8765/package.json",
  "sourceEndpoint": "http://127.0.0.1:8765/package.json",
  "sourceEndpoints": ["http://127.0.0.1:8765/package.json"],
  "subpaths": [], "evidence": ["package_json", "PACKAGE_JSON", "manifest"],
  "versionSource": "manifest", "confidence": 1.0,
  "riskScore": 0, "riskReason": "public package confirmed in canonical registry",
  "riskTier": "LOW", "riskSummary": "PUBLIC (LOW): public package confirmed in canonical registry"
}
```

Field meanings and display hints:

| Field | Display |
|---|---|
| `classification` | Badge. Colours: CRITICAL/HIGH → red, MEDIUM → amber, LOW → grey/green. |
| `riskTier` + `riskScore` | Sort by `riskScore` descending to put takeover risks first (already the sort order used by `GET /findings`). |
| `riskReason` | Tooltip or detail text. |
| `isPublic` | `true` "Public", `false` "Not on registry", `null` "Unverified". |
| `sourceEndpoints` | "Found in" list (links). |
| `evidence` | Chips. Highlight `PIP_EXTRA_INDEX_URL`, `NON_PUBLIC_INDEX`, `NON_PUBLIC_REGISTRY`, `NON_PUBLIC_REPOSITORY` (the project also installs from a private source). |
| `version` | May be empty or a range (`^1.2.0`, `>=2.0`). Show it as-is. |
| `vulnerabilities` | Count badge; expand to show `id`, `severity`, `summary`, `aliases`. Link `https://osv.dev/vulnerability/<id>`. |

Classification meanings:

| Classification | Tier | `by_tier` bucket | Meaning for the user |
|---|---|---|---|
| `SCOPED_PRIVATE_UNCLAIMED_ORG` | CRITICAL | critical | Private scoped package, and the scope is unregistered — anyone can claim both. |
| `UNCLAIMED_PUBLIC` | HIGH | high | Package name isn't registered — anyone can publish it. |
| `SCOPED_PRIVATE_CLAIMED_ORG` | MEDIUM | medium | Scope is claimed; verify that it belongs to the target. |
| `NOT_FOUND_WEAK_EVIDENCE` | LOW | low | Probably a misidentified name. |
| `STDLIB_OR_LOCAL` | LOW | info | Built-in or local module. |
| `UNVERIFIED` | LOW | low | Lookup failed; re-scan to confirm. |
| `PUBLIC` | LOW | info | Exists publicly. |

### Other responses

| Status | Body |
|---|---|
| `409` | `{"detail": "scan is <state>; results are available once completed", "api_version": 2}` (the state word varies: `queued`, `running`, `failed`, `cancelled`) |
| `404` | `{"detail": "scan not found", "api_version": 2}` |

---

## 6. Findings page — `GET /scans/{id}/findings`

For a History/details table: ranked, filterable, paginated, with the facet
counts for your filter chips — without downloading the full `/results` payload.

### Request

```http
GET /scans/{id}/findings?tier=CRITICAL,HIGH&q=billing&offset=0&limit=25
X-API-Key: <key>
```

| Query | Type | Default | Rules |
|---|---|---|---|
| `tier` | string | — | Comma-separated `RiskTier` values. |
| `classification` | string | — | Comma-separated `Classification` values. |
| `q` | string | — | Case-insensitive substring match on `dependency`. |
| `offset` | int | `0` | |
| `limit` | int | `50` | Capped at 200. |

### Response `200` → `FindingsPage`

Available only once `state` is `completed` (otherwise `409`, same as `/results`).

```json
{
  "total": 4,
  "items": [ /* Finding[], up to `limit`, pre-sorted by riskScore descending */ ],
  "facets": { "tier": { "LOW": 4 }, "classification": { "UNVERIFIED": 4 } },
  "api_version": 2
}
```

`facets` are computed over every finding matching your **other** filters (not
just the current page) — use them to show "(12)" next to each filter chip
without a second request.

### Other responses

Same as [Results](#5-results--get-scansidresults): `409` before completion, `404` unknown scan.

---

## 7. Failures page — `GET /scans/{id}/failures`

The "files we couldn't read" tab. Available for a scan in **any** state
(including still running), so you can show failures accumulating live.

### Request

```http
GET /scans/{id}/failures?offset=0&limit=50
X-API-Key: <key>
```

| Query | Type | Default | Rules |
|---|---|---|---|
| `offset` | int | `0` | |
| `limit` | int | `50` | Capped at 200. |

### Response `200` → `FailuresPage`

```json
{
  "total": 1,
  "items": [
    { "url": "https://t/broken.js", "http_status": null, "error": "timeout",
      "retry_count": 0, "download_status": "not_started", "parse_status": "not_started" }
  ],
  "api_version": 2
}
```

### Other responses

`404` → unknown scan.

---

## 8. Cancel — `DELETE /scans/{id}`

### Request

```http
DELETE /scans/d93d860c0fc7462f9e8573da973a2764
X-API-Key: <key>
```

No body.

### Response `200` → `ScanStatus`

```json
{ "id": "…", "state": "cancelled", "mode": "urls", "created_at": 1792729700.1, "updated_at": 1792729712.3,
  "pid": 2837, "started_at": 1792729701.2, "finished_at": 1792729712.3, "result_expires_at": 1795321712.3,
  "api_version": 2 }
```

- It can take **up to about 15 seconds** to respond while the scan shuts down.
  Show a "Cancelling…" state.
- Calling it on a finished scan returns that scan's status unchanged, so it's
  safe to retry.
- Cancelling a scan that was still **queued** (never started) just marks it
  `cancelled` immediately — there's no process to wait for.
- Cancelled scans have no results (`/results` returns `409`).

### Other responses

| Status | Body |
|---|---|
| `404` | `{"detail": "scan not found", "api_version": 2}` |
| `500` | `{"detail": "cannot signal scan process", "api_version": 2}` (rare; a server problem) |

---

## 9. Delete data — `DELETE /scans/{id}/data`

For a user-initiated "delete this scan" in History — removes the scan's files
right away, ahead of the automatic retention sweep.

### Request

```http
DELETE /scans/d93d860c0fc7462f9e8573da973a2764/data
X-API-Key: <key>
```

### Response `204 No Content`

No body. After this, `GET /scans/{id}` returns `404`.

### Other responses

| Status | Body |
|---|---|
| `409` | `{"detail": "cancel the scan before deleting its data", "api_version": 2}` — the scan hasn't finished yet. |
| `404` | `{"detail": "scan not found", "api_version": 2}` |

---

## 10. Health — `GET /health`

For your own backend's readiness check, or to show "scanning is temporarily
unavailable" in the console instead of a failed request.

### Request

```http
GET /health
X-API-Key: <key>
```

### Response `200` → `HealthStatus`

```json
{
  "ok": true, "database": true, "running": 1, "queued": 0, "max_scans": 2, "max_queued": 200,
  "tools": { "subfinder": true, "httpx-toolkit": true, "katana": true, "node": true, "php": false, "java": false },
  "api_version": 2
}
```

If `ok` is `false` (with `"database": false`), the scanner can't reach its
database — show "scanning is temporarily unavailable". `tools.php`/`tools.java` being `false` means those parsers (and the
corresponding recon tools) aren't installed on this host — not that the server
is unhealthy. Use `running`/`queued` vs. `max_scans`/`max_queued` to show
capacity, e.g. a "scanner is busy" banner when `queued` is high.

---

## Errors (all endpoints)

| Status | Body | Cause |
|---|---|---|
| `401` | `{"detail": "invalid or missing X-API-Key", "api_version": 2}` | Missing or wrong key |
| `404` | `{"detail": "scan not found", "api_version": 2}` | Unknown or malformed scan ID |
| `409` | `{"detail": "scan is <state>; ...", "api_version": 2}` | Results/findings requested too early, or deleting data before the scan finished |
| `422` | `ValidationError` (see [§1](#1-queue-a-scan--post-scans) for `code` values) | Bad body or query |
| `429` | `{"detail": "queue is full (<N> scans waiting); try again later", "api_version": 2}` | The queue (`MODULE_FINDER_MAX_QUEUED`) is full |
| `500` | `{"detail": "...", "api_version": 2}` | Server error |

Every error body has a `detail` field. It's a string, except for `422`, where
it's a list, each item optionally carrying a `code`.

A **completed scan's own** `error_code` (not an HTTP error — a field on the
scan status / `status` event when `state` is `failed`):

| `error_code` | Meaning | Show the user |
|---|---|---|
| `stalled` | No progress for `MODULE_FINDER_STALL_MINUTES`; the server stopped it. | "The scan got stuck and was stopped. Try again?" |
| `no_live_hosts` | Recon found nothing reachable. | "We couldn't find anything live for that target." |
| `tool_missing` | A recon tool isn't installed on the server. | "Scanning is temporarily unavailable." (an ops issue, not the user's fault) |
| `process_died` | Crashed, or the server restarted mid-scan. | "Something went wrong. Try again?" |
| `internal` | Anything else — `error` is a generic safe message; details are server-side only. | "Something went wrong. Try again?" |

---

## Building the UI

### Screen states

```
            POST /scans
 [Form] ───────────────▶ [Queued] ──status:running──▶ [Running] ──status:completed──▶ [Results]
   ▲  ▲                       │                          │   │
   │  └── 422: show errors    │                          │   └──status:failed────▶ [Failed: error + error_code]
   └───── 429: "busy, retry"  └──────── DELETE ──────────┴──────────────────────────▶ [Cancelled]
```

A `queued` scan shows `queue_position`; update it by polling or re-reading the
`status` field each time you see any event for it (position isn't pushed live
on its own — poll `GET /scans/{id}` every few seconds while queued).

### Recommended flow

1. **Submit** `POST /scans` (with a `client_ref` so a retried request can't
   double-submit) and route to `/scans/:id`.
2. **Open the event stream** for that scan through your backend proxy.
   - On a `progress` event, replace the bar values (and `counts`).
   - On a `phase` event, update the stepper — build it from the scan's own
     `phases`/`phase_index`, since `urls` scans skip the recon phases.
   - On `error` / `log` events, append to a collapsible log.
   - On a `status` event with `completed`, close the stream and fetch
     `/findings` (paginated) or `/results` (everything).
   - On a `status` event with `failed`, show `error`/`error_code`; with
     `cancelled`, just show cancelled.
3. **If the stream drops**, reconnect with `Last-Event-ID` (EventSource does this
   automatically). If reconnecting keeps failing, poll `GET /scans/{id}` every
   few seconds instead — it carries the same `progress` snapshot.
4. **When a user opens an old scan**, call `GET /scans/{id}` first. If it has
   already finished, skip the stream and go straight to results.
5. **History list:** use `GET /scans?ids=...` with the specific IDs your
   backend knows about for that user, not an unfiltered `GET /scans`.

### Progress bar maths

```ts
function overallProgress(p: ProgressSnapshot): number | null {
  const counters = [...Object.values(p.parsing), p.registry].filter(c => c && c.total > 0) as Counter[];
  const total = counters.reduce((s, c) => s + c.total, 0);
  const done = counters.reduce((s, c) => s + Math.min(c.done, c.total), 0);
  return total ? Math.round((done / total) * 100) : null; // null → indeterminate bar
}
```

There are no `parsing`/`registry` counters during `recon`/`crawl`/`root_files`,
so show an indeterminate bar with the phase label until the first one with
numbers in it. Totals can grow, so the percentage can occasionally move
backwards — clamp it in the UI if that bothers you. If `progress.truncated` or
`progress.partial` is ever `true`, show a small "scan was limited" note near
the bar (and again on the finished state, where it's `partial` on the scan
status itself).

### Browser example (through your backend proxy)

```ts
// Your backend exposes /api/scans/:id/events (proxying the scanner + adding user auth).
const es = new EventSource(`/api/scans/${id}/events`, { withCredentials: true });

es.addEventListener("progress", e => setProgress(JSON.parse((e as MessageEvent).data)));
es.addEventListener("phase",    e => setPhase(JSON.parse((e as MessageEvent).data).name));
es.addEventListener("error",    e => {
  // Named server "error" events carry data; a connection error does not.
  const msg = (e as MessageEvent).data;
  if (msg) addLog(JSON.parse(msg).message);
});
es.addEventListener("log",      e => addLog(JSON.parse((e as MessageEvent).data).message));
es.addEventListener("status",   e => {
  const ev = JSON.parse((e as MessageEvent).data);
  setState(ev.state);
  if (ev.state === "completed") { es.close(); loadFindings(id); }
  if (ev.state === "failed" || ev.state === "cancelled") es.close();
});
```

> The server's `error` event type has the same name as `EventSource`'s
> connection-error event. Tell them apart by checking `e.data`, as shown above.
> Also, a stream that ends normally makes `EventSource` try to reconnect. Call
> `es.close()` on the final `status` event so it doesn't.
