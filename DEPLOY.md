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
      your FastAPI backend can reach. Don't expose port 8000 to the internet.
- [ ] **Block internal destinations at the egress firewall (most important).**
      `urls` and `alive_hosts` accept any host, including IP literals,
      `localhost` and private ranges. In `domain` mode, discovered subdomains
      can also resolve to internal IPs. Without egress rules, a user could make
      the scanner fetch:
  - cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`)
  - RFC 1918 / internal services (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - loopback and link-local (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`)
  - your own database, Redis, Kubernetes API, etc.

  Deny these at the network layer (security group / NetworkPolicy / iptables)
  for the scanner containers. Rejecting them in your app is a useful extra
  check, but DNS can change after you validate a name, so it isn't enough on
  its own.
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

- [ ] **Run exactly one API process.** Start it with `uv run module-finder-api`
      (one uvicorn worker). Don't add `--workers N`, don't run several replicas
      behind a load balancer, and don't use gunicorn with several workers.
      Running scans are tracked in memory and by local process ID, so with
      several API processes the concurrency limit is per process, cancel
      breaks, and scans get falsely marked failed. See [INFRA.md §4](INFRA.md#4-why-the-current-design-is-single-host-only).
- [ ] **Restarts and deploys fail every running scan** ("scan process exited
      unexpectedly"). Scans aren't resumed. Deploy when no scans are running,
      or tell users to re-run.
- [ ] Set `MODULE_FINDER_MAX_SCANS` to what the host can actually run. Measure
      it as in [INFRA.md §6](INFRA.md#6-how-to-find-your-real-numbers-load-test).
      The default `2` fits a ~6 GB / 4 vCPU host.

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
      (registry cache) on persistent storage. Both must be writable by the
      container user. On the dev machine `.cache/` ended up root-owned from an
      earlier Docker run, which silently disables caching.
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
  -p 127.0.0.1:8000:8000 \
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
      proxy_pass http://module-finder:8000;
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

- [ ] Scans are kept forever in `MODULE_FINDER_SCANS_DIR/<id>/`, and there's no
      delete endpoint. Add a cleanup job, for example:
      `find /srv/module-finder/output/api -mindepth 1 -maxdepth 1 -mtime +30 -exec rm -rf {} +`
- [ ] Back up results only if your product needs history. The scanner itself
      has no other state to back up (the registry cache can be rebuilt).
- [ ] Plan disk for results (KB–tens of MB per scan) plus the registry cache.

## 9. Observability

There are no built-in health or metrics endpoints yet.

- [ ] **Health check:** use `GET /scans?limit=1` with the API key. It returns
      `200` when the API is up and authentication works. It doesn't check
      storage or scan capacity. Add a dedicated `/health` route if your
      orchestrator needs one.
- [ ] **Logs:** API access logs and scanner warnings go to stdout/stderr, so
      collect container logs. Per-scan detail is in `output/api/<id>/events.jsonl`,
      and per-file parse failures are in `failures.jsonl`.
- [ ] **Alert on:**
  - scans stuck in `running` far longer than usual
  - rising `failed` rate
  - a high share of `UNVERIFIED` findings
  - container memory near its limit or OOM kills
  - disk usage
  - frequent `429`s (raise capacity or add a queue — see [INFRA.md §7](INFRA.md#7-recommended-rollout))

## 10. Pre-launch verification

- [ ] `docker build` succeeds. It validates the JS, PHP and Java daemons and
      imports the CLI, so a broken build fails early.
- [ ] Run a `urls` scan against a staging target you own and confirm that
      results, live events and cancel all work through your backend proxy.
- [ ] Run a `domain` scan against a domain you own, and check that recon tools
      run (subfinder, httpx-toolkit, katana) and the scan finishes.
- [ ] Try to scan `http://169.254.169.254/` and `http://127.0.0.1:8000/` and
      confirm both are **blocked** (§2).
- [ ] Confirm that requests without `X-API-Key` get `401`.
- [ ] Restart the container during a scan and confirm the scan is marked
      `failed` and your UI handles it.
- [ ] Run `MAX_SCANS` scans in parallel and watch memory and CPU (see
      [INFRA.md §6](INFRA.md#6-how-to-find-your-real-numbers-load-test)).

---

## Quick reference: environment variables

| Variable | Production value |
|---|---|
| `MODULE_FINDER_API_KEY` | Long random secret (required) |
| `MODULE_FINDER_MAX_SCANS` | Measured per-host capacity |
| `MODULE_FINDER_API_HOST` / `MODULE_FINDER_API_PORT` | `0.0.0.0` / `8000` inside the container; publish only on a private interface |
| `MODULE_FINDER_SCANS_DIR` | Path on the persistent volume (default `/app/output/api`) |
| `MODULE_FINDER_TLS_VERIFY` | `true` |
| `MODULE_FINDER_MAX_RESPONSE_BYTES` | `26214400` (25 MiB) unless targets ship larger bundles |

All of them are documented in [.env.example](.env.example).
