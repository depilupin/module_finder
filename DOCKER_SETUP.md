# Docker Setup & Deployment Guide — Module Finder Engine

This guide covers building, testing, and deploying **Module Finder v2.5** as a containerized microservice on your Hostinger Kali VPS.

---

## 1. Overview & Architecture

`module_finder` is a high-performance, multi-language zero-disk AST dependency scanner and supply chain intelligence engine.

In containerized deployment:
- **Base image**: `kalilinux/kali-rolling` (provides native `subfinder`, `httpx-toolkit`, and Kali packaging).
- **Runtimes included**:
  - **Node.js**: Meriyah AST daemon pool.
  - **PHP 8.x**: `nikic/php-parser` daemon.
  - **OpenJDK 17**: Pre-compiled `javaparser` AST daemon.
  - **Python 3.13 + LibCST**: Concrete syntax tree parser.
  - **Katana 1.7.0**: Crawling and route extraction.
- **Service mode**: Runs as an isolated HTTP REST service on port `8001` (managed by `worker.py` and `app.py`).

```
                Private Docker Network (threadscan_net)
  ┌───────────────────────────┐         ┌───────────────────────────────┐
  │    threadscan-backend     │ ──────► │         module_finder         │
  │   (FastAPI on :8000)      │         │     (FastAPI on :8001)        │
  └───────────────────────────┘         └───────────────────────────────┘
                                                       │
                                        ┌──────────────┴──────────────┐
                                        ▼                             ▼
                                /app/output (Volume)           /app/.cache (Volume)
                              - private.jsonl                - registry_cache.json
                              - scan_result.json             - token buckets
                              - scanner.db
```

---

## 2. CLI Mode vs. API Mode

The Docker container can be run in two modes:

| Mode | Command | Purpose |
| :--- | :--- | :--- |
| **Interactive CLI** (Default) | `uv run module-finder` | Standalone manual recon in the terminal |
| **HTTP API Mode** (Production) | `uv run module-finder-api` | Microservice controlled by `threadscan-backend` |

In production, Docker Compose automatically overrides the command to run `module-finder-api`.

---

## 3. Persistent Volumes (Critical)

`module_finder` writes scan artifacts and caching data to disk. You must mount two host volumes:

1. **`/app/output`**: Holds `scanner.db`, `private.jsonl` (incremental findings), `failures.jsonl`, and `events.jsonl`.
2. **`/app/.cache`**: Holds `registry_cache.json` (7-day cached lookup results from npm, PyPI, Packagist, Maven, and OSV.dev).

If these volumes are not mounted, all cached lookups and scan histories will be wiped on container restart.

---

## 4. Environment Variables Reference

Configure these in your VPS `.env` file:

| Variable | Description | Default / Recommended |
| :--- | :--- | :--- |
| `MODULE_FINDER_API_HOST` | Listening host inside container | `0.0.0.0` |
| `MODULE_FINDER_API_PORT` | Listening port inside container | `8001` |
| `MODULE_FINDER_API_KEY` | Shared secret key required for API access | *Matches backend `SCANNER_API_KEY`* |
| `MODULE_FINDER_MAX_SCANS` | Maximum concurrent scans | `2` (adjust according to VPS CPU/RAM) |
| `MODULE_FINDER_MAX_QUEUED` | Maximum scans waiting in queue | `200` |
| `MODULE_FINDER_STALL_MINUTES` | Watchdog timeout for stuck scans | `30` |
| `MODULE_FINDER_RETENTION_DAYS`| Retention period for detailed results | `30` |
| `MODULE_FINDER_DATABASE_URL` | Scanner database URL (optional) | `sqlite:////app/output/scanner.db` |
| `MODULE_FINDER_ALLOW_PRIVATE_TARGETS` | Allow scanning local/private IPs | `false` (keep `false` in production!) |

---

## 5. Building & Running Locally

### Step 1: Build the Docker Image
```bash
docker build -t module-finder .
```

### Step 2: Run in API Mode (with persistence)
```bash
mkdir -p output .cache

docker run -d \
  --name module_finder \
  -p 8001:8001 \
  -v "$(pwd)/output:/app/output" \
  -v "$(pwd)/.cache:/app/.cache" \
  -e MODULE_FINDER_API_KEY="my-secret-key" \
  module-finder \
  module-finder-api
```

### Step 3: Check Engine Health & Tool Availability
```bash
curl -H "X-API-Key: my-secret-key" http://localhost:8001/health
```

Expected JSON response:
```json
{
  "ok": true,
  "database": true,
  "running": 0,
  "queued": 0,
  "max_scans": 2,
  "tools": {
    "subfinder": true,
    "httpx-toolkit": true,
    "katana": true,
    "node": true,
    "php": true,
    "java": true
  }
}
```

---

## 6. Automated CI/CD (GitHub Actions)

A pre-configured GitHub Actions workflow lives in `.github/workflows/deploy.yml`.

### On `git push origin main`:
1. GitHub Actions runner builds the Kali-based container image.
2. Pushes the image to `ghcr.io/<your-username>/module-finder:latest`.
3. SSHs into your Hostinger Kali VPS and runs:
   ```bash
   cd /home/deploy/threadscan
   echo "$GITHUB_TOKEN" | docker login ghcr.io -u <user> --password-stdin
   docker compose pull module_finder
   docker compose up -d module_finder
   docker image prune -f
   ```

### Required GitHub Secrets:
Add under **Settings → Secrets and variables → Actions**:
- `HOSTINGER_VPS_IP`
- `HOSTINGER_VPS_USER`
- `HOSTINGER_SSH_PRIVATE_KEY`

---

## 7. Docker Compose Setup (Hostinger Kali VPS)

On your Kali VPS, place `module_finder` inside `/home/deploy/threadscan/docker-compose.yml`:

```yaml
services:
  module_finder:
    image: ghcr.io/<your-username>/module-finder:latest
    container_name: threadscan_module_finder
    restart: always
    command: ["module-finder-api"]
    env_file:
      - .env
    environment:
      - MODULE_FINDER_API_HOST=0.0.0.0
      - MODULE_FINDER_API_PORT=8001
    expose:
      - "8001"
    volumes:
      - ./scanner_output:/app/output
      - ./scanner_cache:/app/.cache
    networks:
      - threadscan_net

networks:
  threadscan_net:
    driver: bridge
```

> **Security Note**: Notice `expose: ["8001"]` instead of `ports: ["8001:8001"]`. `module_finder` is completely hidden from the internet; only the `backend` container on `threadscan_net` can access it.

---

## 8. VPS Sizing & Optimization Tips (Kali Linux)

1. **4GB Swap Space Required**:
   When Katana and Java AST parsers run concurrently, memory demand spikes. If your VPS has 4GB–8GB RAM, run:
   ```bash
   sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
   ```
2. **Inspect Process Daemon Status**:
   To see active scans and running subprocesses inside the container:
   ```bash
   docker exec -it threadscan_module_finder ps aux
   ```
3. **Inspect Output Files Directly on Host**:
   Scan results are preserved on the VPS host filesystem in `./scanner_output/`:
   ```bash
   ls -la /home/deploy/threadscan/scanner_output/
   ```
