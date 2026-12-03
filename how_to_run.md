# How to Run Module Finder

Module Finder is **API-only** and runs on **Linux** (Docker, VPS, Render, or WSL).

---

## 1. Configure `.env`

```bash
cd tools/module_finder
cp .env.example .env
```

Generate and set the two required secrets in `.env`:
```bash
# MODULE_FINDER_API_KEY
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# MODULE_FINDER_API_PREFIX (min 12 chars)
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

---

## 2. Run on a VPS with Docker Compose (Recommended)

Includes **Module Finder + Caddy (HTTPS) + Dozzle (live container logs & actions)**:

```bash
mkdir -p output .cache
chmod 777 output .cache
docker compose up -d --build
```

Verify liveness:
```bash
curl https://<your-API_DOMAIN>/health
# {"ok":true}
```

Open Dozzle via SSH tunnel:
```bash
ssh -L 8080:127.0.0.1:8080 user@your-vps
# Open http://127.0.0.1:8080
```

---

## 3. Run Locally on Linux / WSL (without Docker)

Requires Python 3.13+, `uv`, `subfinder`, `httpx-toolkit`, `katana`, `node`, `php`, `java`, and optionally `gau`.

```bash
cd tools/module_finder
uv sync --extra fast
uv run module-finder-api
```

*(Using `--extra fast` installs `httpx[http2]`, `orjson`, and `brotli` for HTTP/2 multiplexing and fast JSON; omit it for the minimal dependency set.)*

The API listens on `0.0.0.0:8001` (or `$PORT` / `$MODULE_FINDER_API_PORT`).

---

## 4. Run on Render

See [DEPLOY.md §3](DEPLOY.md#3-option-b--render-deployment-docker-web-service). Set **Health Check Path** to `/health` and configure `MODULE_FINDER_API_KEY` + `MODULE_FINDER_API_PREFIX` in the Render Environment tab.

---

## 5. Optional Local Web Interface (`web_interface/`)

A lightweight zero-dependency web hub (`/` → `/modulefinder`) is included in `../../web_interface/` for submitting batches, monitoring live progress, streaming/downloading JSONL results, and cleaning up scans:

```bash
cd /path/to/GRAY
python3 web_interface/server.py
# Open http://127.0.0.1:8085/ -> click "Module Finder" (/modulefinder)
```

`server.py` automatically loads `MODULE_FINDER_API_PREFIX` and `MODULE_FINDER_API_KEY` from `tools/module_finder/.env` if present (editable in the UI).
