# Deployment Checklist

What to decide and configure before running the Module Finder API in
production. For capacity and scaling, see [INFRA.md](INFRA.md). For the API
contract, see [API.md](API.md) and [REQ_RES.md](REQ_RES.md).

---

## 1. Legal & scope (do this first)

- [ ] **Only scan targets you're authorized to test.** The scanner enumerates
      subdomains, crawls sites, downloads files and probes paths. Against
      third parties without permission, that can be illegal and will draw
      abuse reports.
- [ ] **Enforce scope in your FastAPI app before calling `POST /scans`.** The
      scanner API doesn't check authorization: it scans whatever it's given.
      Tie each target to a verified owner or engagement (DNS TXT record,
      signed scope document, allow-list).
- [ ] Publish a contact address and set reverse DNS for your egress IPs, so
      target owners can reach you instead of filing abuse reports.
- [ ] Decide how long to keep results. They describe targets' internal package
      names and infrastructure, so treat them as sensitive.

## 2. Network placement & SSRF

- [ ] **Keep the scanner API private.** Put it on an internal network that only
      your FastAPI backend can reach. Don't expose port 8001 to the internet.
- [ ] **A built-in guard (`utils/target_guard.py`) already rejects non-public
      targets.** Every target is checked at `POST /scans` (`422
      target_not_allowed`) and again at every actual fetch (silently skipped,
      counted in `progress.counts.blocked`): cloud metadata endpoints
      (`169.254.169.254`, `fd00:ec2::254`), RFC 1918 ranges, loopback and
      link-local addresses, `localhost`, and `.internal`/`.local` names. Set
      `MODULE_FINDER_ALLOW_PRIVATE_TARGETS=true` only for local testing against
      a private-network target — never in production.
- [ ] **Block the same destinations at the egress firewall too (still the most
      important control).** The in-app guard checks DNS at request time, but DNS
      can change between that check and the actual fetch (DNS rebinding) — it is
      defense in depth, not a replacement for a real egress boundary. Without
      firewall rules, a cleverly timed DNS answer could still reach:
  - cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`)
  - RFC 1918 / internal services (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - loopback and link-local (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`)
  - your own database, Redis, Kubernetes API, etc.

  Deny these at the network layer (security group / NetworkPolicy / iptables)
  for the scanner containers.
- [ ] Run the scanner on a **separate network segment** from your app's
      database and secrets. It parses untrusted JavaScript, PHP, Python and
      Java from the internet.
- [ ] Use **dedicated egress IPs** for scanning, so target WAF bans don't affect
      your main app's outbound traffic.

## 3. Authentication & secrets

- [ ] Set `MODULE_FINDER_API_KEY` to a long random value:
      `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
      If it's unset, **anyone who can reach the port can start scans**.
- [ ] Use a different key per environment (dev / staging / prod), and keep it
      in your secret manager, not in the image. `.env` is excluded from the
      Docker build. Pass it at run time (`--env-file`, Kubernetes Secret, ECS
      secrets).
- [ ] Plan key rotation. Only one key is supported, so rotating means changing
      it on the scanner and your backend together (expect a short window of
      `401`s).
- [ ] `/docs` and `/openapi.json` **don't require the key**. They reveal only the
      API schema, not scan data. Keeping the API private (§2) covers this. If
      you also want them off, create the app with
      `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)` in
      `src/backend/api/app.py`.
- [ ] Never send the API key to browsers. Your backend proxies the scanner and
      handles user authentication (see [REQ_RES.md](REQ_RES.md)).

## 4. Process model — important constraints

- [ ] **Linux only.** The API uses `os.setpgrp()`/`os.killpg()` to isolate and
      cancel each scan's process tree; these don't exist on Windows, and the
      process refuses to start there. Run it in Docker or WSL.
- [ ] **Run exactly one API process.** Start it with `uv run module-finder-api`
      (one uvicorn worker). Don't add `--workers N`, don't run several replicas
      behind a load balancer, and don't use gunicorn with several workers.
      Running scans are tracked in memory and by local process ID, so with
      several API processes the concurrency limit is per process, cancel
      breaks, and scans get falsely marked failed. See [INFRA.md §4](INFRA.md#4-why-the-current-design-is-single-host-only).
- [ ] **A built-in queue absorbs bursts.** `POST /scans` always queues (up to
      `MODULE_FINDER_MAX_QUEUED`) rather than rejecting as soon as
      `MODULE_FINDER_MAX_SCANS` is busy; a single in-process supervisor thread
      starts queued scans as slots free up, by priority then age. Scans still
      `queued` when the API restarts are picked up again automatically (the
      queue lives in the database); scans that were already
      `running` are not — they're marked `failed` ("scan process exited
      unexpectedly", `error_code: "process_died"`) and are not resumed. Deploy
      when as few scans as possible are mid-run.
- [ ] **Stuck scans stop themselves.** A scan with no progress for
      `MODULE_FINDER_STALL_MINUTES` (default 30) is stopped and marked
      `failed` (`error_code: "stalled"`); one still making progress at
      `MODULE_FINDER_MAX_SCAN_HOURS` (default 24) finishes with what it has
      (`partial: true`) instead of running forever. Tune both for your traffic
      — large `domain` scans legitimately take hours.
- [ ] Set `MODULE_FINDER_MAX_SCANS` to what the host can actually run. Measure
      it as in [INFRA.md §6](INFRA.md#6-how-to-find-your-real-numbers-load-test).
      The default `2` fits a ~6 GB / 4 vCPU host. Send busier/paying workloads
      through the request's `profile: "lean"` and `priority` fields rather than
      just raising this — see [API.md](API.md).

## 5. Container settings

- [ ] **Run with an init process:** `docker run --init` (or `tini` /
      `shareProcessNamespace` in Kubernetes). Each scan spawns many child
      processes, and an init reaps orphans so zombies don't pile up.
- [ ] **Resource limits:**

  | Setting | Value |
  |---|---|
  | Memory | ≥ `MAX_SCANS × 2.5 GB + 1 GB` (default profile) |
  | CPU | ≥ `MAX_SCANS × 1.5` vCPU |
  | PIDs | `--pids-limit` ≥ `MAX_SCANS × 150` |
  | Open files | `--ulimit nofile=65536:65536` |
- [ ] **Volumes:** mount `/app/output` (scan results) and `/app/.cache`
      (the registry cache, now a WAL-mode SQLite database — safe for several
      scans to read/write at once) on persistent storage. Both must be
      writable by the container user. If `.cache/` isn't writable (e.g. it
      ended up root-owned from an earlier run), the scanner logs a warning and
      falls back to an in-memory-only cache for that run rather than failing
      the scan — but fix the permissions so lookups actually persist.
- [ ] **Runs as root.** The image currently runs as root and `chmod 777`s its data
      directories. For production, consider a non-root user (add `USER` to the
      Dockerfile and `chown` `/app/output` and `/app/.cache`).
- [ ] **Base image is `kali-rolling`.** Builds aren't reproducible over time.
      Rebuild on a schedule to get security fixes, and pin by image digest
      (`FROM kalilinux/kali-rolling@sha256:...`) when you need repeatability.
      katana, uv and JavaParser are already pinned and checksum-verified.
- [ ] **Config:** `config/config.json` is built into the image. To tune pools
      per environment, mount your own over
      `/app/config/config.json`.

Example:

```bash
docker run -d --name module-finder-api --init --restart unless-stopped \
  --env-file /etc/module-finder/prod.env \
  --memory 8g --cpus 4 --pids-limit 1000 --ulimit nofile=65536:65536 \
  -p 127.0.0.1:8001:8001 \
  -v /srv/module-finder/output:/app/output \
  -v /srv/module-finder/cache:/app/.cache \
  module-finder module-finder-api
```

## 6. Reverse proxy & live streaming (SSE)

The events endpoint keeps a long-lived HTTP connection open. Proxies and load
balancers between your frontend, your backend and the scanner must not buffer
it or time it out.

- [ ] Nginx:
  ```nginx
  location /scans/ {
      proxy_pass http://module-finder:8001;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_buffering off;          # stream events immediately
      proxy_cache off;
      proxy_read_timeout 1h;        # long scans
  }
  ```
- [ ] Load balancer idle timeout must be **over 15 s**. The scanner sends a
      keep-alive comment every 15 s, so the AWS ALB default of 60 s is fine.
- [ ] Your FastAPI proxy should stream the response through
      (`StreamingResponse` over an `httpx` stream) rather than reading it whole.
- [ ] `DELETE /scans/{id}` can take ~15 s. Allow at least 30 s on the proxy for it.
- [ ] Terminate TLS at your proxy. The scanner speaks plain HTTP and should
      only be reachable over a private network (§2).

## 7. Outbound dependencies

The scanner needs outbound internet access to:

| Destination | Why |
|---|---|
| Targets (any host) | Recon, crawling, downloads |
| `registry.npmjs.org`, `pypi.org`, `repo.packagist.org`, `packagist.org`, `search.maven.org`, `api.wordpress.org` | Checking whether packages are public |
| `api.osv.dev` | Vulnerability lookups |
| subfinder passive sources (crt.sh, etc.) | Subdomain discovery |
| `1.1.1.1:443`, `cloudflare.com:443`, `8.8.8.8:53` | Connectivity checks (the check turns itself off if these are unreachable at start-up) |

- [ ] If registries are unreachable or throttle you, findings come back
      `UNVERIFIED` instead of failing. Monitor the share of `UNVERIFIED`
      results.
- [ ] Configure subfinder provider API keys for better subdomain coverage
      and fewer bans (mount `~/.config/subfinder/provider-config.yaml` for
      the container user).
- [ ] `MODULE_FINDER_TLS_VERIFY=true` (the default) for production. Only disable
      it for specific engagements with self-signed targets.

## 8. Storage & retention

- [ ] Finished scans older than `MODULE_FINDER_RETENTION_DAYS` (default 30) are
      deleted automatically by a background sweep — no cron job needed. Set it
      to `0` to disable automatic cleanup if your product needs to keep
      everything (then add your own job).
- [ ] Each scan's status carries `result_expires_at` once it's finished, so
      your backend can save anything it needs (summary, findings) before that
      time and keep working after the scanner deletes its files.
- [ ] A user-initiated delete should call `DELETE /scans/{id}/data` (removes a
      finished scan's files immediately) rather than waiting for the sweep.
- [ ] Back up results only if your product needs history beyond what your
      backend already saved. The scanner itself has no other state to back up
      (the registry cache can be rebuilt).
- [ ] Plan disk for results (KB–tens of MB per scan) plus the registry cache.

## 9. Observability

- [ ] **Health check:** `GET /health` (it needs the API key like every other
      endpoint) returns `{"ok": true, "database": true, "running": N,
      "queued": N, "tools": {...}}`. `ok` and `database` turn `false` when the
      database is unreachable. Use it for your orchestrator's readiness probe,
      and `tools` to spot a missing recon binary before users hit it.
- [ ] **Logs:** API access logs and scanner warnings go to stdout/stderr, so
      collect container logs. Per-scan detail is in `output/api/<id>/events.jsonl`,
      and per-file parse failures are in `failures.jsonl` (also queryable via
      `GET /scans/{id}/failures`).
- [ ] **Alert on:**
  - a rising `failed` rate, especially `error_code: "stalled"` (usually a
    recon tool or target misbehaving) or `tool_missing` (a dependency missing
    from the image)
  - `GET /health`'s `queued` staying high relative to `max_queued`
  - a high share of `UNVERIFIED` findings
  - `progress.counts.blocked` being consistently non-zero for a target (many
    of its discovered hosts/links resolve off the public internet — expected
    occasionally, worth a look if it dominates)
  - container memory near its limit or OOM kills
  - disk usage
  - frequent `429`s (raise `MODULE_FINDER_MAX_QUEUED`, or scale out per
    [INFRA.md §7](INFRA.md#7-recommended-rollout))

## 10. Pre-launch verification

- [ ] `docker build` succeeds. It validates the JS, PHP and Java daemons and
      imports the CLI, so a broken build fails early.
- [ ] Run a `urls` scan against a staging target you own and confirm that
      results, live events, findings pagination and cancel all work through
      your backend proxy.
- [ ] Run a `domain` scan against a domain you own, and check that recon tools
      run (subfinder, httpx-toolkit, katana) and the scan finishes.
- [ ] `POST /scans` with `{"mode": "urls", "targets": ["http://169.254.169.254/"]}`
      and with a target of `http://127.0.0.1:8001/` and confirm both get `422`
      with `code: "target_not_allowed"` (§2). Separately, confirm the egress
      firewall itself also blocks these at the network layer.
- [ ] Confirm that requests without `X-API-Key` get `401`.
- [ ] `GET /health` shows `"database": true`, and the Supabase table editor
      shows `scans`/`findings` under the `scanner` schema, not `public`.
      `scanner` isn't in *API settings → Exposed schemas*.
- [ ] Submit more scans than `MODULE_FINDER_MAX_SCANS` at once and confirm the
      extra ones queue with a `queue_position` and start once a slot frees up.
- [ ] Restart the container during a scan and confirm the scan is marked
      `failed` (`error_code: "process_died"`) and your UI handles it.
- [ ] Run `MAX_SCANS` scans in parallel and watch memory and CPU (see
      [INFRA.md §6](INFRA.md#6-how-to-find-your-real-numbers-load-test)).

## 11. Database (Supabase)

Scan state, the queue and paginated findings live in a SQL database
(`src/backend/database/`). Without `MODULE_FINDER_DATABASE_URL` it's a
local SQLite file (`output/scanner.db`), which is fine for development and a
single machine. In production, point it at a dedicated Supabase project.
The full reference (tables, connections, schema changes, testing,
troubleshooting) is [DATABASE.md](DATABASE.md). This section is the
deployment checklist.

- [ ] **One-time setup** in the Supabase SQL editor (as the `postgres` user):
  ```sql
  -- The scanner's own login. Use a long random password.
  create role module_finder login password '<long-random-password>';
  -- Its own schema, owned by that role. The scanner creates its tables in it.
  create schema scanner authorization module_finder;
  ```
  The role owns only its schema, so it can't create anything elsewhere, and
  the scanner never needs the `postgres` user or the service-role key. It
  starts fine without permission to create schemas, as long as `scanner`
  already exists (tested).
- [ ] **Never use the `public` schema, and don't expose `scanner`.** Supabase
      serves `public` (and any schema listed under *API settings → Exposed
      schemas*) through its REST API to anyone with the project's anon key.
      Scan data (targets, internal package names, findings) must not be
      reachable that way. Keep `MODULE_FINDER_DB_SCHEMA=scanner` and leave it
      out of the exposed list.
- [ ] **Connect through the pooler**, with the psycopg driver and SSL:
  ```
  MODULE_FINDER_DATABASE_URL=postgresql+psycopg://module_finder.<project-ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres?sslmode=require
  ```
  Port 6543 is transaction mode. Prepared statements, which transaction mode
  doesn't support, are already disabled. Each scan process opens connections
  only per query (no pool), and the API keeps a small pool (5 + 5 overflow), so
  you need roughly `10 + MAX_SCANS` connections at peak.
- [ ] **Tables are created on startup, never altered.** There are no migrations
      yet (Alembic isn't set up). Startup creates `scans` and `findings` if
      they're missing. A future change to an existing table needs a manual
      `ALTER TABLE` in the SQL editor, run before deploying the new version
      (see [DATABASE.md](DATABASE.md#changing-the-schema-no-migrations-yet)).
- [ ] **Progress writes:** each running scan saves a progress snapshot every
      `MODULE_FINDER_PROGRESS_INTERVAL` seconds (default 3). Raise it if
      database load matters more than how fresh the console's progress is.
- [ ] **Files still live on disk.** Full results, `events.jsonl` and
      `failures.jsonl` stay in `MODULE_FINDER_SCANS_DIR`. Keep that on a
      persistent volume. Retention and `DELETE /scans/{id}/data` remove both the
      database rows and the files.
- [ ] **Backups:** a dedicated project means the scanner's data isn't mixed
      with your app's. Use Supabase's backups if you need scan history beyond
      what your backend already copies before `result_expires_at`.

---

## Quick reference: environment variables

| Variable | Production value |
|---|---|
| `MODULE_FINDER_API_KEY` | Long random secret (required) |
| `MODULE_FINDER_MAX_SCANS` | Measured per-host capacity |
| `MODULE_FINDER_MAX_QUEUED` | High enough to absorb your traffic's bursts (default 200) |
| `MODULE_FINDER_STALL_MINUTES` | Default 30; raise it if legitimate scans sit idle between phases longer than that |
| `MODULE_FINDER_MAX_SCAN_HOURS` | Default 24; your largest expected `domain` scan should finish comfortably inside this |
| `MODULE_FINDER_RETENTION_DAYS` | How long you want finished scans kept (default 30; `0` disables cleanup) |
| `MODULE_FINDER_API_HOST` / `MODULE_FINDER_API_PORT` | `0.0.0.0` / `8001` inside the container; publish only on a private interface |
| `MODULE_FINDER_SCANS_DIR` | Path on the persistent volume (default `/app/output/api`) |
| `MODULE_FINDER_TLS_VERIFY` | `true` |
| `MODULE_FINDER_MAX_RESPONSE_BYTES` | `26214400` (25 MiB) unless targets ship larger bundles |
| `MODULE_FINDER_ALLOW_PRIVATE_TARGETS` | `false` — always, in production |
| `MODULE_FINDER_DATABASE_URL` | Supabase pooler URL for the scanner's own role (see §11) |
| `MODULE_FINDER_DB_SCHEMA` | `scanner` — never `public` |
| `MODULE_FINDER_PROGRESS_INTERVAL` | `3` seconds (raise it to reduce database writes) |

All of them are documented in [.env.example](.env.example).
