# Deploying Module Finder (API-Only)

Module Finder ships as a single **API-only** Linux Docker image (`tini` + `uvicorn` + `subfinder` + `httpx-toolkit` + `katana` + `gau` + Node/PHP/Java AST daemons). The same image runs on **any Linux VPS** (recommended) or **Render**.

---

## 1. Generate Required Secrets

The API **refuses to boot** unless both of these are set:

```bash
# Secret sent in the X-API-Key header
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# Gibberish URL route prefix (min 12 chars; all endpoints live under /<prefix>/...)
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

OpenAPI (`/docs`, `/redoc`, `/openapi.json`) is disabled, and the prefix is redacted from logs (`/<prefix>/...`).

---

## 2. Option A — VPS Deployment (Docker Compose + Caddy + Dozzle) *(Recommended)*

**Recommended VPS size:** 4 vCPU / 8 GB RAM (fits `MODULE_FINDER_MAX_SCANS=2` comfortably).

1. **Create `.env` and persistent directories:**
   ```bash
   cp .env.example .env
   nano .env   # set MODULE_FINDER_API_KEY, MODULE_FINDER_API_PREFIX, API_DOMAIN
   mkdir -p output .cache
   chmod 777 output .cache
   ```

2. **Point your DNS `A` record** for `API_DOMAIN` (e.g. `scanner.yourdomain.com`) to your VPS IP so Caddy can provision TLS automatically.

3. **Start the stack (Module Finder + Caddy + Dozzle):**
   ```bash
   docker compose up -d --build
   ```

4. **Viewing live logs & managing containers with Dozzle:**
   - Dozzle is configured with `DOZZLE_ENABLE_ACTIONS=true` (start/stop/restart containers).
   - **Default (most secure — SSH tunnel, zero public exposure):**
     ```bash
     ssh -L 8080:127.0.0.1:8080 user@your-vps
     ```
     Then open `http://127.0.0.1:8080` locally to watch live container logs.
   - **Optional HTTPS subdomain:** Generate a bcrypt password hash with:
     ```bash
     docker run --rm caddy:2.9-alpine caddy hash-password --plaintext 'your-strong-password'
     ```
     Set `DOZZLE_DOMAIN`, `DOZZLE_USER`, `DOZZLE_PASS_HASH` in `.env`, uncomment the Dozzle block in `Caddyfile`, and reload Caddy:
     ```bash
     docker compose restart caddy
     ```

5. **VPS Firewall (`ufw` / `iptables`):**
   - **Inbound:** Allow only `22` (SSH), `80`, and `443`. Port `8001` is not published on the host, and Dozzle is bound to `127.0.0.1:8080`.
   - **Outbound (egress SSRF defense-in-depth):** Block container egress to RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT/Alibaba IMDS (`100.64.0.0/10`), link-local/AWS/GCP IMDS (`169.254.0.0/16`, `fd00:ec2::254`), and loopback (`127.0.0.0/8`, `::1`).

---

## 3. Option B — Render Deployment (Docker Web Service)

1. Create a new **Web Service** on Render pointing to this repo with:
   - **Runtime:** Docker
   - **Root Directory:** `tools/module_finder`
   - **Instance Type:** **Standard (2 GB) minimum** for `MODULE_FINDER_MAX_SCANS=1` with `lean` profile, or **Pro (4 GB+)** for full scans. *(Free/Starter instances spin down and will OOM-kill full domain scans.)*
2. **Add Environment Variables in Render:**
   - `MODULE_FINDER_API_KEY` — random 32+ char secret
   - `MODULE_FINDER_API_PREFIX` — random 24+ char gibberish prefix
   - `MODULE_FINDER_MAX_SCANS` — `1` (on 2–4 GB) or `2` (on 8 GB)
   - `MODULE_FINDER_DATABASE_URL` — external Postgres URL (e.g. Supabase) **or** use SQLite on a Render Persistent Disk
   - *(Do **not** set `PORT` manually — Render injects `PORT` and `app.py` binds to it automatically.)*
3. **Add a Persistent Disk** mounted at `/app/output` (and optionally set cache/DB inside it) so scan artifacts survive redeploys.
4. **Set Health Check Path** in Render to `/health` (returns `200 {"ok": true}` without auth or prefix).
5. **Logs on Render:** Use Render's built-in Log Stream UI and Shell tab (Dozzle requires `/var/run/docker.sock`, which is only available on a VPS, not on Render).

---

## 4. Important Runtime Constraints & Tunable Environment Variables

- **Run exactly one API process (`--workers 1`, single replica).** Running scans are tracked in memory and isolated by process group (`os.setpgrp()` / `os.killpg()`). Multiple replicas or uvicorn workers will break concurrency limits and cancellation.
- **Linux only.** Uses POSIX process groups (`tini` is baked into `Dockerfile` to reap child processes cleanly on both VPS and Render). Giving the container ≥256 MB `/dev/shm` (`shm_size: 256m` in Compose) enables RAM-backed tmpfs temp files (`fast_mkstemp`) to avoid overlayfs disk churn.
- **Legal & scope:** Only scan authorized targets. Use per-scan `exclude_hosts` to enforce out-of-scope subdomains.

### Optional Tuning Variables
| Variable | Default | Purpose |
|---|---|---|
| `MODULE_FINDER_MAX_SCANS` | `2` | Max concurrent scan worker processes |
| `MODULE_FINDER_MAX_QUEUED` | `200` | Max queued scans before `429` |
| `MODULE_FINDER_STALL_MINUTES` | `30` | Kill & fail a running scan after this many minutes without progress |
| `MODULE_FINDER_SILENT_RECON_MAX_MINUTES` | `60` | Max minutes the Phase 1–3 heartbeat extends a silent recon/crawl phase before letting the stall watchdog fire |
| `MODULE_FINDER_OFFLINE_WAIT_SECONDS` | `120` | Max seconds a worker waits in `net_guard.wait_for_connection()` during an outage |
| `MODULE_FINDER_PREWARM_FEEDS` | `true` | Pre-warm `vuln_feeds.db` (KEV, Exploit-DB, Wordfence) asynchronously on startup & every 23h |
| `MODULE_FINDER_HOST_RPS` | `20.0` | Per-host request pacing cap (automatically backs off on `429` / `Retry-After`) |
| `MODULE_FINDER_MAX_SCAN_HOURS` | `48` | Default per-scan deadline (`partial: true` on expiry) |
| `MODULE_FINDER_RETENTION_DAYS` | `30` | Auto-delete finished scans older than N days (`0` disables) |
