# Required Changes: integrating Module Finder with the ThreadScan app

This file lists what has to change in the scanner (`url_scan_service/module_finder`)
so the ThreadScan website can use it properly. It covers safety, the console flow
and growth.

**How the pieces fit**

```
Browser (console)  ->  ThreadScan backend  ->  Module Finder API (this service)
                       logins, plans,          runs scans, stores progress
                       who owns which scan     and results on disk
```

- Only the ThreadScan backend talks to the scanner. The scanner stays on a
  private network and never sees users, plans or logins.
- The scanner stays **simple**: one machine, files on disk, one process per scan.
- It stays **scalable** because the backend only depends on the HTTP API
  described here. Later, the inside can move to a queue with many worker
  machines (see [Later](#later-when-one-machine-is-not-enough)) without changing
  the backend or the console.

**The console flow this must support**

1. The user starts a **New scan**. It appears in **Ongoing scans**.
2. Clicking an ongoing scan shows its **progress live**.
3. When it finishes, it moves to **History**.
4. Clicking a scan in History shows **its full details**.

**Priorities**

| Priority | Meaning |
|---|---|
| **Must** | Needed before any real user can scan. |
| **Should** | Needed for the console flow to work well. |
| **Later** | Only when one machine is no longer enough. |

---

## Must: before any real user

### 1. Run on port 8001, on Linux

**Problem.** The scanner's `.env` sets `MODULE_FINDER_API_PORT=8000`. That is the
ThreadScan backend's port. The backend expects the scanner at
`http://127.0.0.1:8001` (`SCANNER_URL`). The scanner also uses Linux-only calls
(`os.setpgrp`, `os.killpg`), so it can't run on Windows directly.

**Change.**
- Set `MODULE_FINDER_API_PORT=8001` in `.env` and `.env.example`.
- When the API starts, stop with a clear message if `os.name != "posix"`:
  "Module Finder must run on Linux (Docker or WSL)."
- Add a short "Run with the ThreadScan app" section to `how_to_run.md`. It covers
  the Kali WSL setup and making sure `SCANNER_API_KEY` in the backend matches
  `MODULE_FINDER_API_KEY` here.

**Done when** the backend and the scanner run at the same time, and starting a
scan from the console reaches the scanner.

### 2. Block internal addresses inside the scanner

**Problem.** The scanner will fetch any address. That includes `localhost`,
private networks and the cloud metadata service (`169.254.169.254`). The address
can come from:

- a user's target (`alive_hosts` and `urls` modes accept IP addresses and `localhost`),
- a redirect (`requests` follows redirects automatically),
- a link inside the target's own files: a `sourceMappingURL`, a JavaScript chunk,
  or a link found during discovery,
- a subdomain that resolves to an internal IP (`domain` mode).

`DEPLOY.md` §2 already asks for an egress firewall. That stays the main
protection. The scanner needs its own check too, because the firewall can be
missing or set up wrong, for example on a developer machine.

**Change.** Add one module, `utils/target_guard.py`, with one function:

```python
def check_url(url: str) -> None:
    """Raise BlockedTarget if the URL is not a public http(s) address."""
```

Rules:
- Only allow `http` and `https`.
- Resolve the host name, then reject it if **any** of its IPs is private,
  loopback, link-local, multicast, reserved or unspecified. Use Python's
  `ipaddress` module. This covers `10/8`, `172.16/12`, `192.168/16`,
  `127/8`, `169.254/16`, `::1`, `fc00::/7` and `fe80::/10`.
- Reject cloud metadata names, such as `metadata.google.internal`.
- Allow exceptions only through `MODULE_FINDER_ALLOW_PRIVATE_TARGETS=true`, for
  local testing. The default is `false`.

Call it in every place that leaves the machine with a target-controlled address:

| Where | What to do |
|---|---|
| `api/app.py` `ScanRequest` | Check the domain and every target. Reject with `422` and code `target_not_allowed`. |
| `utils/fetcher.py` `in_memory_fetch` | Check before each request. Turn off automatic redirects, follow up to 5 by hand, and check each new address. |
| `services/recon/enumeration.py` `_fetch_text` | Same as the fetcher. It also follows redirects today. |
| `services/recon/checker.py` | Check each host before probing for root files. |
| Live-host list from httpx, and crawl output from katana | Drop lines whose host fails the check before they reach the next phase. |
| Follow-up URLs from the JS parser (`_map_discovery`, `_js_discovery`) | Check in the orchestrator before adding them to the queue. |

Blocked addresses are not errors. Skip them and count them in the progress
snapshot (`blocked`, see change 5) so they show up in the scan details.

**Done when** tests show that each source in the table refuses
`http://127.0.0.1`, `http://169.254.169.254/latest/meta-data/` and a domain that
resolves to `10.0.0.1`.

### 3. No local file reads through the API

**Problem.** `in_memory_fetch` reads a file from the scanner's own disk when the
address doesn't start with `http`. That's useful in the command-line tool, but
no address that comes from the API should ever be read from disk.

**Change.** Add a process-wide switch, `allow_local_files`. It defaults to
`False`, and only the command-line tool (`src/frontend/cli.py`) turns it on.
When it is off, `in_memory_fetch` refuses addresses that aren't `http`/`https`.
The `urls` mode is not affected, because the worker writes its input file and
the pipeline reads it with `open()`.

**Done when** a scan cannot read any file from the scanner's disk, whatever the
target's files contain.

### 4. Stop stuck scans, never working ones

**Problem.** Nothing stops a scan that hangs. `subfinder` and `katana` run
without a timeout. One stuck scan holds a scan slot forever, and there are only
`MODULE_FINDER_MAX_SCANS=2` slots.

A short fixed limit, such as one hour, would be the wrong fix. Large targets
can honestly need many hours, and cutting them off would throw away a real
hunter's work. The goal is to catch scans that are **stuck**, not scans that are
**slow**.

**Change.**

1. **Stuck detection (the main rule).** A scan counts as stuck only when its
   progress snapshot (change 5) hasn't changed for
   `MODULE_FINDER_STALL_MINUTES` (default `30`). Progress means any new host,
   file, parsed file or registry lookup. A scan that keeps making progress is
   never stopped by this rule, however long it runs. A watchdog thread in the
   API stops a stuck scan's process group. The scan ends as `failed` with
   `error_code: "stalled"`, and the findings saved so far (`private.jsonl`) stay
   available.

2. **A generous safety cap, which finishes instead of failing.**
   `MODULE_FINDER_MAX_SCAN_HOURS` (default `24`) only guards against endless
   loops. When the cap is reached, the scan is **not** killed. It stops
   discovering new hosts and files, then parses and checks everything it
   already found, and ends as `completed` with `partial: true`. The user keeps
   a full report of everything found. The backend can raise or lower the cap
   for each scan with an optional `max_hours` field on `POST /scans`, so paid
   plans can get more time.

3. **Per-tool limits that only catch hangs.** These are in `config/config.json`
   and are set well above normal run times:
   - `subfinder`: `-max-time` (minutes, default `60`)
   - `katana`: `-crawl-duration` (default `6h`)
   - `httpx`: `timeout`, applied to the `subfinder | httpx` pipe as well (default `2h`)

   When a tool reaches its limit, the scan moves to the next phase with what the
   tool found so far. It does not fail.

4. **Size limits, so a huge target can't grow forever.** The defaults are high
   and the backend can override them per scan:
   - `limits.max_hosts` (default `2000` live hosts)
   - `limits.max_files` (default `100000` files to parse)

   Hosts or files above the limit are skipped. The progress snapshot reports
   `truncated: true`, and the console says so, so the user knows to narrow the
   target.

5. **The user stays in control.** The user can stop any scan from the console
   at any time (`DELETE /scans/{id}`). Stopping keeps the findings saved so far.

Long scans holding slots is handled by the queue and priorities (changes 6 and
8), not by cutting scans short. The backend can also limit how many scans one
user runs at once.

**Done when:**
- a scan that keeps making progress runs to the end, even after many hours;
- a scan with no progress for 30 minutes is stopped and its slot is freed;
- a scan that reaches the safety cap ends as `completed` with `partial: true`
  and a full report of what it found.

### 5. Live progress in the scan status

**Problem.** The console can only show a moving bar. The scanner knows the
current phase and file counts, but only sends them as Server-Sent Events
(`/events`). Passing an event stream through the backend's cookie login adds
work. The console already re-checks status every few seconds anyway.

**Change.** Keep `/events` as it is, and also save a **progress snapshot** in
`status.json`. `GET /scans/{id}` then returns it. The worker updates the
snapshot at most once per second, in the same place it emits `progress` events
today (`_Progress._flush`).

```json
"progress": {
  "phase": "parsing",
  "phase_index": 4,
  "phases": ["recon", "crawl", "root_files", "parsing", "registry", "report"],
  "counts": {
    "subdomains": 120,
    "live_hosts": 34,
    "files_found": 812,
    "blocked": 2
  },
  "parsing": { "done": 410, "total": 812, "failed": 6 },
  "registry": { "done": 0, "total": 0 },
  "findings_so_far": { "critical": 1, "high": 0 },
  "truncated": false,
  "updated_at": 1792729545.2
}
```

What has to change:
- **Fixed phase keys instead of messages.** Today `on_phase` sends text like
  "Phase 1 & 2: Reconnaissance", which covers two steps. The recon service must
  report `recon` and `crawl` separately. Every phase must send its key.
- **Counts from recon.** The number of subdomains, live hosts and files found.
  The recon service writes these files, so it can count lines as it goes.
- **`findings_so_far`.** Count the lines added to `private.jsonl` by risk tier
  while registry checks run. That way the user sees findings before the scan ends.
- **Skipped phases.** In `urls` mode, `recon`, `crawl` and `root_files` are left
  out of `phases`. The console then shows only the steps that run.

**Done when** `GET /scans/{id}` during a scan shows the phase moving forward and
the counts going up.

### 6. A queue instead of "busy"

**Problem.** When both slots are busy, `POST /scans` returns `429` and the user
sees "the scanner is busy".

**Change.**
- `POST /scans` always accepts the scan as `queued`, up to
  `MODULE_FINDER_MAX_QUEUED` waiting scans (default `200`). Only above that
  limit does it return `429`.
- A single **dispatcher** thread in the API starts queued scans whenever a slot
  is free. It picks the highest `priority` first, then the oldest (see change 8).
- The queue is simply the `status.json` files with `state: "queued"`. After a
  restart, the dispatcher finds them again, so no queued scan is lost.
- `GET /scans/{id}` shows `queue_position` while the scan is waiting.
- Fix `_reconcile`. Today it marks a `queued` scan with no process as `failed`
  after 5 seconds. A queued scan has no process yet, so only `running` scans may
  be checked this way.

The dispatcher is the only part that knows how scans are started. Moving to
many worker machines later only replaces it (see [Later](#later-when-one-machine-is-not-enough)).

**Done when** starting 5 scans at once gives 2 running and 3 waiting. The
waiting ones start one by one, and none of them fails.

---

## Should: for the console flow to work well

### 7. Fetch only the scans you need

**Problem.** To list one user's scans, the backend asks for the newest 500 scans
of **all** users (`GET /scans?limit=500`). It does this every 5 seconds while
something runs, and each call reads 500 `status.json` files.

**Change.** Add `GET /scans?ids=a,b,c`, with at most 200 IDs. It returns those
scans in that order, and unknown IDs are left out. Also add an optional
`state=queued,running` filter.

**Done when** the backend makes one call with exactly the user's scan IDs.

### 8. Scan profile and priority for each request

**Problem.** `config.json` applies to every scan. Plans can't get different speeds,
and paid users can't go first in the queue.

**Change.** Add two optional fields to `POST /scans`:

| Field | Values | Effect |
|---|---|---|
| `profile` | `"lean"` (default) or `"standard"` | Picks a settings block in `config.json` under `profiles`. Sizes come from `INFRA.md` §2: lean uses 4 Node daemons and 16 download threads, standard uses the current defaults. |
| `priority` | `0` to `9` (default `0`) | Higher numbers leave the queue first. |

The scanner still knows nothing about plans. The backend maps each plan to a
profile and a priority.

### 9. Clear error codes

**Problem.** A failed scan only has free text in `error`, such as a Python
exception. A bad target gives a generic `422`. The backend has to guess what to
show the user.

**Change.**
- Failed scans get `error_code`, plus a short `error` that is safe to show:

  | `error_code` | When |
  |---|---|
  | `stalled` | Change 4 stopped a scan that made no progress for too long. |
  | `no_live_hosts` | Recon found nothing reachable. |
  | `tool_missing` | `subfinder`, `httpx-toolkit` or `katana` isn't installed. |
  | `process_died` | The scan process exited unexpectedly. |
  | `internal` | Anything else. The full exception goes to the logs only. |

- `422` replies get a `code` for each problem: `invalid_domain`,
  `invalid_target`, `target_not_allowed`, `too_many_targets` or
  `unknown_parser`.

### 10. Findings in pages, for the History details page

**Problem.** `GET /scans/{id}/results` returns everything at once, including all
public packages. For a large site that is several MB. The backend waits up to
60 seconds for it, and the browser has to sort it.

**Change.**
- When the report is written, also write `findings_index.json`. It is a flat
  list of every finding, sorted by `riskScore` (highest first).
- Add `GET /scans/{id}/findings` with these options:
  - `tier` (`CRITICAL,HIGH,...`)
  - `classification`
  - `q` (package name search)
  - `offset` and `limit` (at most 200)

  It returns `{ total, items, facets }`. `facets` holds the counts for each tier
  and classification, used for the filter chips.
- Add `GET /scans/{id}/failures` to list the files that couldn't be downloaded or
  parsed, in pages, from `failures.jsonl`.
- Add the counts by risk tier to `summary`:
  `by_tier: { critical, high, medium, low, info }`. The History list then
  shows them without loading the results.
- Keep `GET /scans/{id}/results` unchanged, for full downloads and exports.

### 11. Results that last as long as the app needs them

**Problem.** `DEPLOY.md` §8 says scans are never deleted. A cleanup job that
deletes folders would break History without warning.

**Change.**
- `MODULE_FINDER_RETENTION_DAYS` (default `30`). A daily thread in the API
  deletes **finished** scans older than that. It never deletes queued or
  running scans.
- `DELETE /scans/{id}/data` deletes one finished scan's files right away, for
  example when a user deletes it.
- Add `result_expires_at` to the status, so the backend knows how long the files
  will exist.
- The backend saves the summary and the findings it needs before
  `result_expires_at` (see the app-side list below). History then keeps working
  after the scanner deletes its files.

### 12. Safe shared registry cache

**Problem.** `.cache/registry_cache.json` is one file that each scan reads whole
and rewrites whole. With two or more scans at once, the last one to write wins,
and the other scans' lookups are lost.

**Change.** Move the cache to a SQLite file, `.cache/registry_cache.db`, in WAL
mode, with one row per `(registry, name)`. It keeps the 7-day expiry. SQLite is
built into Python, many processes can safely share it, and it needs no server.

### 13. Health check

Add `GET /health`. It uses the same API key and returns:

```json
{
  "ok": true,
  "running": 2,
  "queued": 3,
  "max_scans": 2,
  "tools": { "subfinder": true, "httpx": true, "katana": true, "node": true, "php": false, "java": false }
}
```

With this, the backend can show "Scanning is temporarily unavailable" instead of
a failed request. It also replaces the `GET /scans?limit=1` workaround in
`DEPLOY.md` §9.

### 14. No duplicate scans from double clicks

Add an optional `client_ref` (text, at most 64 characters) to `POST /scans`. The
backend sends its own request ID. If a scan with the same `client_ref` already
exists, the scanner returns that scan instead of starting a new one. A retry
after a network error then can't start the same scan twice.

---

## API summary after these changes

| Method and path | Status | Purpose |
|---|---|---|
| `POST /scans` | Changed | Queues a scan. New optional fields: `profile`, `priority`, `max_hours`, `client_ref`. Replies `202`, or `429` only when the queue is full. |
| `GET /scans` | Changed | New `ids` and `state` filters. |
| `GET /scans/{id}` | Changed | Adds `progress`, `partial`, `queue_position`, `error_code`, `result_expires_at` and `summary.by_tier`. |
| `GET /scans/{id}/events` | Same | Live event stream, unchanged. |
| `GET /scans/{id}/results` | Same | Full results, for download. |
| `GET /scans/{id}/findings` | New | Findings in pages, with filters. |
| `GET /scans/{id}/failures` | New | Files that failed to download or parse. |
| `DELETE /scans/{id}` | Same | Cancels a scan. |
| `DELETE /scans/{id}/data` | New | Deletes a finished scan's files. |
| `GET /health` | New | Up or down, capacity and installed tools. |

Every existing field keeps its meaning, so the current backend keeps working
while the changes land. Add `"api_version": 2` to every reply, so the backend
can tell which scanner version it is talking to. Update `API.md` and
`REQ_RES.md` with each change.

---

## App side: what the backend and console do with this

These changes are outside this service, but the integration isn't finished
without them.

**Backend (`threadscan-backend/src/services/scan`)**
- Pass `progress`, `queue_position`, `error_code` and `summary.by_tier` through
  to the console.
- List scans with `GET /scans?ids=...` (change 7).
- Map each plan to a `profile`, a `priority` and a `max_hours` (changes 4 and 8). Enforce the daily scan
  limit for each plan, for example 3 a day on Community. The scanner never
  enforces plan limits.
- Turn each `error_code` into a plain message (change 9).
- Forward `GET /findings` and `GET /failures` for the History details page,
  after checking that the user owns the scan (change 10).
- Save each finished scan's summary and findings in the app database before
  `result_expires_at` (change 11).
- Send a `client_ref` with every new scan (change 14).

**Console (`threadscan-frontend/src/console`)**
- **Ongoing scans:** show the current phase and the counts from `progress`, and
  the queue position while waiting.
- **Scan page:** show the phases as steps, with done/total for parsing and
  registry checks, plus findings so far.
- **History details:** show the findings table in pages, with tier and
  classification filters, plus a "Files we couldn't read" tab.

---

## Later: when one machine is not enough

None of this is needed now. Everything above keeps the API stable, so these
changes stay inside the scanner:

1. **Queue:** replace the dispatcher (change 6) with a Redis queue. The API only
   adds scans to the queue.
2. **Workers:** run the scan workers on separate machines. Each one takes a scan
   from the queue and runs today's `worker.run_scan`.
3. **Shared state:** move `status.json` and progress into Redis or Postgres, and
   move result files into object storage such as S3. The API reads from there.
4. **Shared limits:** move the registry rate limits and the cache into Redis, so
   all workers together stay under npm's and PyPI's limits (`INFRA.md` §4).

`INFRA.md` §5 has the full design and the capacity numbers.

---

## Suggested order

| Step | Changes | Result |
|---|---|---|
| 1 | 1 | The app can reach the scanner. |
| 2 | 2, 3, 4 | Safe to let real users scan. |
| 3 | 5, 6, 9 | Ongoing scans shows live progress, and nobody sees "busy". |
| 4 | 7, 10, 11, 13 | History details work, and keep working. |
| 5 | 8, 12, 14 | Plans get different speeds, and parallel scans stay correct. |

Each step needs tests in `tests/core/test_api.py`, or a new test file next to it.
Run `uv run pytest tests/core/ tests/services/` before moving on.
