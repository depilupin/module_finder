# Module Finder HTTP API Reference

Module Finder exposes a minimal, locked-down HTTP API.

---

## Authentication & Secret Prefix

- **Required server env vars** (the API refuses to start if either is missing):
  - `MODULE_FINDER_API_KEY` — secret key validated via `secrets.compare_digest` against the `X-API-Key` header.
  - `MODULE_FINDER_API_PREFIX` — random/gibberish URL prefix (no leading/trailing slashes).
- **OpenAPI / Swagger disabled:** `/docs`, `/redoc`, and `/openapi.json` are disabled so the prefix and routes are never exposed.
- **Log redaction:** Access logs redact the prefix as `/<prefix>/...`.
- **Exception:** `GET /health` is unauthenticated and unprefixed for Render / Docker / Caddy liveness probes.

---

## Endpoints

### 1. `GET /health`
Minimal liveness probe (no auth, no prefix, leaks zero internal state).

- **Response (`200 OK`):**
  ```json
  {"ok": true}
  ```

---

### 2. `POST /<prefix>/batch-request`
Queues a batch of targets for scanning.

- **Headers:** `X-API-Key: <key>`, `Content-Type: application/json`
- **Request Body:**

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `targets` | `string[]` | Yes | — | 1–10,000 domains, hosts, or URLs (`mode="domain"` also accepts full `https://...` URLs and normalizes them to bare domains; non-public/SSRF targets rejected with `422`) |
| `mode` | `"domain" \| "alive_hosts" \| "urls"` | No | `"domain"` | `domain`: 1 scan per domain (full recon); `alive_hosts` / `urls`: 1 scan for the target list |
| `parsers` | `string[] \| null` | No | all | Subset of `["js", "php", "python", "java", "wp", "ecosystem"]` |
| `profile` | `"standard" \| "lean" \| null` | No | `"standard"` | Resource tuning profile (`lean` lowers concurrency for 2–4 GB hosts) |
| `priority` | `int` (`0..9`) | No | `0` | Higher priority scans leave the queue first |
| `max_hours` | `float \| null` | No | env (`48`) | Per-scan deadline override in hours (max `336`) |
| `headers` | `object \| null` | No | `null` | Custom HTTP headers (e.g. `Cookie`, `Authorization`, `X-Bug-Bounty`) sent to targets across `httpx-toolkit`, `katana`, `checker`, and Phase 4 fetchers (never sent to public registries; overrides built-in Chrome `User-Agent`/`Accept`/`Accept-Language` defaults) |
| `exclude_hosts` | `string[] \| null` | No | `null` | Out-of-scope host patterns (exact or wildcard, e.g. `"*.staging.example.com"`) |

- **Response (`202 Accepted`):**
  ```json
  {
    "batch_id": "a1b2c3...",
    "count": 2,
    "scans": [
      {"scan_id": "...", "target": "example.com", "state": "queued"},
      {"scan_id": "...", "target": "target2.com", "state": "queued"}
    ]
  }
  ```
- **Errors:** `401` (bad/missing key), `422` (invalid/blocked target or parser), `429` (queue capacity reached).

---

### 3. `GET /<prefix>/status`
Returns JSON showing what targets are currently running, left in the queue, done, or failed.

- **Headers:** `X-API-Key: <key>`
- **Query Parameters:**
  - `batch_id` *(optional)* — filter to a single batch.
  - `limit` *(optional, default `500`, max `2000`)* — max recent scans to inspect.
- **Response (`200 OK`):**
  ```json
  {
    "counts": {"running": 1, "left": 1, "done": 2, "failed": 0},
    "running": [
      {"scan_id": "...", "batch_id": "...", "target": "example.com", "mode": "domain", "phase": "parsing", "progress": {...}, "started_at": 1731990000.0}
    ],
    "left": [
      {"scan_id": "...", "batch_id": "...", "target": "target2.com", "mode": "domain", "queue_position": 1, "created_at": 1731990001.0}
    ],
    "done": [
      {"scan_id": "...", "batch_id": "...", "target": "done.com", "mode": "domain", "summary": {...}, "partial": false, "finished_at": 1731990500.0}
    ],
    "failed": []
  }
  ```

---

### 4. `GET /<prefix>/batch-get`
Streams scan results directly from disk as **JSONL** (`Content-Type: application/x-ndjson`, $O(1)$ server RAM).

- **Headers:** `X-API-Key: <key>`
- **Query Parameters (all optional):**
  - *(no params)* — streams **all completed targets so far**.
  - `scan_id` — stream results for one specific scan (`404` if unknown, `409` if not yet completed unless `only=failures`).
  - `target` — filter to completed scans matching this target domain/label.
  - `batch_id` — filter to completed scans from this batch.
  - `only` — `"all"` (default, `scan_result.jsonl`), `"private"` (`private.jsonl`), or `"failures"` (`failures.jsonl`).
- **Response (`200 OK`, `application/x-ndjson`):** One JSON object per line, with `scan_id` and `target` stamped on every line. See [REQ_RES.md](REQ_RES.md) for full line schemas.

---

### 5. `DELETE /<prefix>/delete`
Reclaims disk space by deleting scan artifacts and DB records.

- **Headers:** `X-API-Key: <key>`
- **Query Parameters (all optional):**
  - *(no params)* — deletes all **finished** scans (completed/failed/cancelled) and orphaned output folders, leaving running scans untouched.
  - `scan_id` — delete one specific scan.
  - `batch_id` — delete all scans in a batch.
  - `include_cache=true` — also wipes `.cache/` (`registry_cache.db`, `vuln_feeds.db`).
  - `force=true` — cancels and deletes currently running/queued scans too.
- **Response (`200 OK`):**
  ```json
  {
    "deleted_scans": 4,
    "skipped_running": 1,
    "cache_cleared": false,
    "freed_bytes": 14829012,
    "freed_mb": 14.14
  }
  ```
