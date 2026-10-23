# Request / Response Reference

Exactly what each endpoint accepts and returns, so you can build a frontend for
it. All examples are real responses captured from the running API.

> **Call this API from your backend, not from the browser.** It authenticates
> with a server-side key (`X-API-Key`), and the browser's `EventSource` can't
> send headers. Your FastAPI app should proxy these endpoints and add its own
> user authentication. Unless noted otherwise, the shapes below are what your
> proxy receives and can pass through unchanged.

- [Conventions](#conventions)
- [TypeScript types](#typescript-types)
- [1. Start a scan — `POST /scans`](#1-start-a-scan--post-scans)
- [2. List scans — `GET /scans`](#2-list-scans--get-scans)
- [3. Scan status — `GET /scans/{id}`](#3-scan-status--get-scansid)
- [4. Live events — `GET /scans/{id}/events`](#4-live-events--get-scansidevents)
- [5. Results — `GET /scans/{id}/results`](#5-results--get-scansidresults)
- [6. Cancel — `DELETE /scans/{id}`](#6-cancel--delete-scansid)
- [Errors (all endpoints)](#errors-all-endpoints)
- [Building the UI](#building-the-ui)

---

## Conventions

| Item | Value |
|---|---|
| Base URL | `http://<scanner-host>:8000` |
| Auth header | `X-API-Key: <key>`, on every request when a key is configured |
| Request body | JSON, `Content-Type: application/json` (only `POST /scans` has a body) |
| Timestamps | Unix epoch **seconds** as floats, e.g. `1792729539.9074957`. In JS: `new Date(ts * 1000)` |
| Scan IDs | 32 lowercase hex characters, e.g. `d93d860c0fc7462f9e8573da973a2764` |
| Optional fields | Missing from the JSON (not `null`) until they apply. Exception: `isPublic` can be `null`. |

---

## TypeScript types

Copy these into your frontend.

```ts
// ── Requests ──────────────────────────────────────────────────────────────
export type ScanMode = "domain" | "alive_hosts" | "urls";
export type Parser = "js" | "php" | "python" | "java" | "wp";

export type CreateScanRequest =
  | { mode: "domain"; target: string; parsers?: Parser[] }
  | { mode: "alive_hosts" | "urls"; targets: string[]; parsers?: Parser[] };

// ── Scan status ───────────────────────────────────────────────────────────
export type ScanState = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface ScanSummary {
  total_entries: number;   // all findings rows
  public: number;          // found on public registries
  private: number;         // possible confusion targets (incl. claimed scopes to review)
  takeover_risks: number;  // names anyone can register right now
  vulnerabilities: number; // OSV advisories across public packages
}

export interface ScanStatus {
  id: string;
  state: ScanState;
  mode: ScanMode;
  created_at: number;
  updated_at: number;
  pid?: number;            // present once running
  started_at?: number;     // present once running
  finished_at?: number;    // present when completed / cancelled (usually failed too)
  summary?: ScanSummary;   // present when completed
  error?: string;          // present when failed
}

// ── Live events (SSE `data:` payloads) ────────────────────────────────────
interface EventBase { seq: number; ts: number }

export interface Counter { done: number; total: number }
export type ParsingCategory =
  "js" | "src" | "map" | "pkg" | "lock" | "har" | "php" | "python" | "java" | "wp";

export type ScanEvent =
  | (EventBase & { type: "status"; state: "running" | "completed" | "failed" | "cancelled";
                   summary?: ScanSummary; error?: string })
  | (EventBase & { type: "phase"; name: string })
  | (EventBase & { type: "progress"; parsing: Partial<Record<ParsingCategory, Counter>>;
                   enrichment: Counter; errors: number })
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
}

export type FindingGroup =
  | "js_files" | "js_map_files" | "har_files" | "package_json_files" | "package_lock_files"
  | "source_files" | "php_packages" | "python_packages" | "java_packages"
  | "wp_core" | "wp_plugins" | "wp_themes";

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
}

// ── Errors ────────────────────────────────────────────────────────────────
export interface ApiError { detail: string }
export interface ValidationError {
  detail: { type: string; loc: (string | number)[]; msg: string; input: unknown; ctx?: object }[];
}
```

---

## 1. Start a scan — `POST /scans`

### Request

```http
POST /scans
X-API-Key: <key>
Content-Type: application/json
```

| Field | Type | Required | Rules |
|---|---|---|---|
| `mode` | `"domain"` \| `"alive_hosts"` \| `"urls"` | yes | |
| `target` | string | when `mode = "domain"` | A valid domain, e.g. `example.com`. Trimmed and lowercased. Ignored in other modes. |
| `targets` | string[] | when `mode` is `"alive_hosts"` or `"urls"` | 1–10,000 items. Blank items are dropped. Ignored for `domain`. |
| `parsers` | string[] | no | Any of `js`, `php`, `python`, `java`, `wp`. Omit or send `null` for all. |

What each mode expects in `targets`:

| Mode | Accepts | Examples |
|---|---|---|
| `alive_hosts` | Host, optional scheme, optional port | `app.example.com`, `https://app.example.com:8443` |
| `urls` | Full `http://` or `https://` URLs | `https://app.example.com/static/main.js` |

```json
{ "mode": "domain", "target": "example.com" }
```
```json
{ "mode": "alive_hosts", "targets": ["app.example.com", "https://api.example.com:8443"], "parsers": ["js"] }
```
```json
{ "mode": "urls", "targets": ["https://app.example.com/static/main.js", "https://app.example.com/package.json"] }
```

### Response `202 Accepted` → `ScanStatus`

```json
{
  "id": "e58414cf3bbb4159be899fcfe1655f30",
  "state": "queued",
  "mode": "urls",
  "created_at": 1792731263.770578,
  "updated_at": 1792731263.77063
}
```

Save `id`. The scan moves to `running` within about a second.

### Other responses

| Status | Body | Show the user |
|---|---|---|
| `422` | `ValidationError` | Map `detail[].msg` to the form (see below). |
| `429` | `{"detail": "2 scans already running; try again later"}` | "Scanner is busy — try again shortly." |
| `401` | `{"detail": "invalid or missing X-API-Key"}` | Backend misconfiguration; this shouldn't reach end users. |

Real `422` examples:

```json
{ "detail": [{ "type": "missing", "loc": ["body", "mode"], "msg": "Field required", "input": {} }] }
```
```json
{ "detail": [{ "type": "literal_error", "loc": ["body", "mode"],
               "msg": "Input should be 'domain', 'alive_hosts' or 'urls'", "input": "nope",
               "ctx": { "expected": "'domain', 'alive_hosts' or 'urls'" } }] }
```
```json
{ "detail": [{ "type": "value_error", "loc": ["body"],
               "msg": "Value error, mode=domain requires a valid 'target' domain, e.g. example.com",
               "input": { "mode": "domain", "target": "bad" }, "ctx": { "error": {} } }] }
```

Cross-field errors (`loc: ["body"]`) start with `"Value error, "`; strip that
prefix before showing them. The messages you can get:

- `mode=domain requires a valid 'target' domain, e.g. example.com`
- `mode=alive_hosts requires a non-empty 'targets' list` (also for `urls`)
- `invalid targets: [...]` (lists up to 5 bad entries)
- `unknown parsers: [...]`

---

## 2. List scans — `GET /scans`

### Request

```http
GET /scans?limit=50
X-API-Key: <key>
```

| Query | Type | Default | Rules |
|---|---|---|---|
| `limit` | int | `50` | 1–500. Anything else returns `422`. |

### Response `200` → `ScanStatus[]`

Newest first (by last update). Each item has the same shape as
[scan status](#3-scan-status--get-scansid). There's no pagination cursor; use
`limit`.

```json
[
  { "id": "d93d860c0fc7462f9e8573da973a2764", "state": "completed", "mode": "urls",
    "created_at": 1792729539.90, "updated_at": 1792729561.17, "pid": 2622,
    "started_at": 1792729541.11, "finished_at": 1792729561.17,
    "summary": { "total_entries": 4, "public": 3, "private": 0, "takeover_risks": 0, "vulnerabilities": 0 } }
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
| `queued` | `id`, `state`, `mode`, `created_at`, `updated_at` |
| `running` | + `pid`, `started_at` |
| `completed` | + `finished_at`, `summary` |
| `failed` | + `error` (+ `finished_at` unless the process died unexpectedly) |
| `cancelled` | + `finished_at` |

`completed`:
```json
{
  "id": "d93d860c0fc7462f9e8573da973a2764",
  "state": "completed",
  "mode": "urls",
  "created_at": 1792729539.9074957,
  "updated_at": 1792729561.1790996,
  "pid": 2622,
  "started_at": 1792729541.117038,
  "finished_at": 1792729561.178457,
  "summary": { "total_entries": 4, "public": 3, "private": 0, "takeover_risks": 0, "vulnerabilities": 0 }
}
```

`failed` (the process died, for example because the API restarted):
```json
{ "id": "…", "state": "failed", "mode": "domain", "created_at": 1792729539.9, "updated_at": 1792729600.1,
  "pid": 2622, "started_at": 1792729541.1, "error": "scan process exited unexpectedly" }
```

### Other responses

`404` → `{"detail": "scan not found"}` for unknown or malformed IDs.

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
data: {"seq": 5, "ts": 1792729541.72, "type": "progress", "parsing": {"pkg": {"done": 0, "total": 1}, "js": {"done": 0, "total": 1}}, "enrichment": {"done": 0, "total": 0}, "errors": 0}

```

During quiet periods the server sends `: keepalive` comment lines every 15
seconds. Ignore them.

A real complete stream for a short scan (`data` payloads, `ts` omitted):

```json
{"seq": 1,  "type": "status", "state": "running"}
{"seq": 2,  "type": "log", "level": "warning", "message": "PHP is not installed on this system. PHP AST parser will be disabled."}
{"seq": 4,  "type": "phase", "name": "Phase 4: Parallel AST Parsing & Manifest Extraction"}
{"seq": 5,  "type": "progress", "parsing": {"pkg": {"done": 0, "total": 1}, "js": {"done": 0, "total": 1}}, "enrichment": {"done": 0, "total": 0}, "errors": 0}
{"seq": 6,  "type": "phase", "name": "Phase 5: Registry Enrichment (isPublic verification)"}
{"seq": 8,  "type": "progress", "parsing": {"pkg": {"done": 1, "total": 1}, "js": {"done": 1, "total": 1}, "map": {"done": 1, "total": 1}}, "enrichment": {"done": 1, "total": 1}, "errors": 0}
{"seq": 12, "type": "phase", "name": "Generating report"}
{"seq": 13, "type": "status", "state": "completed", "summary": {"total_entries": 4, "public": 3, "private": 0, "takeover_risks": 0, "vulnerabilities": 0}}
```

### Event types

| `type` | Fields | Frequency | UI use |
|---|---|---|---|
| `status` | `state`; `summary` (completed); `error` (failed) | 2 per scan | Switch the screen state. On `completed`, fetch results. |
| `phase` | `name` | 1–5 per scan | Stepper / current-step label. |
| `progress` | `parsing`, `enrichment`, `errors` | At most once per second | Progress bars. **Each event is a full snapshot**, so replace previous values instead of adding to them. |
| `error` | `message` | Per failed file | Optional "N files failed" counter or log panel. The scan continues. |
| `log` | `level`, `message` | Occasional | Warnings panel (e.g. a missing parser runtime). |

`phase.name` values, in order. The first two only appear for `domain` and
`alive_hosts`; the second also needs live hosts:

| `name` | Suggested label |
|---|---|
| `Phase 1 & 2: Reconnaissance` | Discovering hosts & crawling |
| `Phase 3: Root File Discovery` | Probing for manifests |
| `Phase 4: Parallel AST Parsing & Manifest Extraction` | Parsing files |
| `Phase 5: Registry Enrichment (isPublic verification)` | Checking registries |
| `Generating report` | Building report |

`progress.parsing` keys and labels: `js` JS bundles · `src` HTML pages ·
`map` source maps · `pkg` package.json · `lock` package-lock · `har` HAR files ·
`php` PHP · `python` Python · `java` Java · `wp` WordPress. Only categories with
work are present. **`total` can go up during a scan**, because new source maps
and JS chunks are discovered while parsing.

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

Only when `state` is `completed`.

```json
{
  "id": "d93d860c0fc7462f9e8573da973a2764",
  "summary": { "total_entries": 4, "public": 3, "private": 0, "takeover_risks": 0, "vulnerabilities": 0 },
  "findings": {
    "js_files": [ /* Finding */ ],
    "js_map_files": [], "har_files": [],
    "package_json_files": [ /* Finding */ ],
    "package_lock_files": [], "source_files": [], "php_packages": [], "python_packages": [],
    "java_packages": [], "wp_core": [], "wp_plugins": [], "wp_themes": []
  },
  "private_packages": [ { "endpoint": "https://app.example.com/static/main.js", "package": "@acme/billing" } ],
  "public_packages": [ /* PublicPackage */ ]
}
```

A real `Finding`:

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
  "riskSummary": "UNVERIFIED (LOW): registry lookup was inconclusive (network error or rate limit); re-run to verify"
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
| `riskTier` + `riskScore` | Sort by `riskScore` descending to put takeover risks first. |
| `riskReason` | Tooltip or detail text. |
| `isPublic` | `true` "Public", `false` "Not on registry", `null` "Unverified". |
| `sourceEndpoints` | "Found in" list (links). |
| `evidence` | Chips. Highlight `PIP_EXTRA_INDEX_URL`, `NON_PUBLIC_INDEX`, `NON_PUBLIC_REGISTRY`, `NON_PUBLIC_REPOSITORY` (the project also installs from a private source). |
| `version` | May be empty or a range (`^1.2.0`, `>=2.0`). Show it as-is. |
| `vulnerabilities` | Count badge; expand to show `id`, `severity`, `summary`, `aliases`. Link `https://osv.dev/vulnerability/<id>`. |

Classification meanings:

| Classification | Tier | Meaning for the user |
|---|---|---|
| `SCOPED_PRIVATE_UNCLAIMED_ORG` | CRITICAL | Private scoped package, and the scope is unregistered — anyone can claim both. |
| `UNCLAIMED_PUBLIC` | HIGH | Package name isn't registered — anyone can publish it. |
| `SCOPED_PRIVATE_CLAIMED_ORG` | MEDIUM | Scope is claimed; verify that it belongs to the target. |
| `NOT_FOUND_WEAK_EVIDENCE` | LOW | Probably a misidentified name. |
| `STDLIB_OR_LOCAL` | LOW | Built-in or local module. |
| `UNVERIFIED` | LOW | Lookup failed; re-scan to confirm. |
| `PUBLIC` | LOW | Exists publicly. |

**Size:** large domains can produce thousands of findings (multiple MB of
JSON). Paginate and filter on the client, or slice the data in your backend.

### Other responses

| Status | Body |
|---|---|
| `409` | `{"detail": "scan is running; results are available once completed"}` (the state word varies: `queued`, `running`, `failed`, `cancelled`) |
| `404` | `{"detail": "scan not found"}` |

---

## 6. Cancel — `DELETE /scans/{id}`

### Request

```http
DELETE /scans/d93d860c0fc7462f9e8573da973a2764
X-API-Key: <key>
```

No body.

### Response `200` → `ScanStatus`

```json
{ "id": "…", "state": "cancelled", "mode": "urls", "created_at": 1792729700.1, "updated_at": 1792729712.3,
  "pid": 2837, "started_at": 1792729701.2, "finished_at": 1792729712.3 }
```

- It can take **up to about 15 seconds** to respond while the scan shuts down.
  Show a "Cancelling…" state.
- Calling it on a finished scan returns that scan's status unchanged, so it's
  safe to retry.
- Cancelled scans have no results (`/results` returns `409`).

### Other responses

| Status | Body |
|---|---|
| `404` | `{"detail": "scan not found"}` |
| `500` | `{"detail": "cannot signal scan process"}` (rare; a server problem) |

---

## Errors (all endpoints)

| Status | Body | Cause |
|---|---|---|
| `401` | `{"detail": "invalid or missing X-API-Key"}` | Missing or wrong key |
| `404` | `{"detail": "scan not found"}` | Unknown or malformed scan ID |
| `409` | `{"detail": "scan is <state>; results are available once completed"}` | Results requested too early |
| `422` | `ValidationError` | Bad body or query |
| `429` | `{"detail": "<N> scans already running; try again later"}` | Concurrency limit |
| `500` | `{"detail": "..."}` | Server error |

Every error body has a `detail` field. It's a string, except for `422`, where
it's a list.

---

## Building the UI

### Screen states

```
            POST /scans
 [Form] ───────────────▶ [Queued] ──status:running──▶ [Running] ──status:completed──▶ [Results]
   ▲  ▲                       │                          │   │
   │  └── 422: show errors    │                          │   └──status:failed────▶ [Failed: error]
   └───── 429: "busy, retry"  └──────── DELETE ──────────┴──────────────────────────▶ [Cancelled]
```

### Recommended flow

1. **Submit** `POST /scans` and route to `/scans/:id`.
2. **Open the event stream** for that scan through your backend proxy.
   - On a `progress` event, replace the bar values.
   - On a `phase` event, update the stepper.
   - On `error` / `log` events, append to a collapsible log.
   - On a `status` event with `completed`, close the stream and fetch `/results`.
   - On a `status` event with `failed` or `cancelled`, show the state, plus `error` if present.
3. **If the stream drops**, reconnect with `Last-Event-ID` (EventSource does this
   automatically). If reconnecting keeps failing, poll `GET /scans/{id}` every
   few seconds instead.
4. **When a user opens an old scan**, call `GET /scans/{id}` first. If it has
   already finished, skip the stream and go straight to results.

### Progress bar maths

```ts
function overallProgress(p: Extract<ScanEvent, { type: "progress" }>): number | null {
  const counters = [...Object.values(p.parsing), p.enrichment].filter(c => c && c.total > 0) as Counter[];
  const total = counters.reduce((s, c) => s + c.total, 0);
  const done = counters.reduce((s, c) => s + Math.min(c.done, c.total), 0);
  return total ? Math.round((done / total) * 100) : null; // null → indeterminate bar
}
```

There are no progress events during recon (phases 1–3), so show an
indeterminate bar with the phase label until the first `progress` event.
Totals can grow, so the percentage can occasionally move backwards. Clamp it in
the UI if that bothers you.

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
  if (ev.state === "completed") { es.close(); loadResults(id); }
  if (ev.state === "failed" || ev.state === "cancelled") es.close();
});
```

> The server's `error` event type has the same name as `EventSource`'s
> connection-error event. Tell them apart by checking `e.data`, as shown above.
> Also, a stream that ends normally makes `EventSource` try to reconnect. Call
> `es.close()` on the final `status` event so it doesn't.
