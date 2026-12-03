# Docker Setup (Module Finder + Caddy + Dozzle)

Module Finder ships as a single API-only Linux image (`Dockerfile`) plus a VPS stack (`docker-compose.yml` + `Caddyfile`).

---

## 1. What's Inside the Image (`Dockerfile`)

- **Base:** `kalilinux/kali-rolling` with `tini -s` (`/usr/bin/tini -s -- /app/.venv/bin/module-finder-api`) for clean zombie/child-process reaping on both VPS and Render.
- **Recon tools:** `subfinder`, `httpx-toolkit`, pinned `katana` (`v1.7.0`, SHA-256 verified), pinned `gau` (`v2.2.4`, SHA-256 verified).
- **Python fast runtime extras:** `httpx[http2]` (HTTP/2 multiplexed downloads & `asyncio` Phase 5 registry checks), `orjson` (C/Rust JSON), and `brotli` (Brotli HTTP decompression), plus automatic Linux `/dev/shm` tmpfs temp-file allocation when ≥128 MiB is free.
- **Parser runtimes:**
  - Node.js + optional Rust `oxc-parser` (with `meriyah` fallback, `--max-old-space-size=256`, `loc: false`, `onComment`, `EXECUTE_FILE` temp-file IPC over zero-thread POSIX `select.select()` pipes)
  - PHP + `nikic/php-parser` (`-d memory_limit=192M`, `EXECUTE_FILE` temp-file IPC)
  - OpenJDK headless + `javaparser-core-3.25.4.jar` (`-Xmx192m`, SHA-1 verified, pre-compiled `Daemon.class` with `Throwable` guard)
  - In-process Python stdlib `ast.parse()` (20×–50× fast path, with `libcst` fallback ≤ 2 MiB), WordPress, and pure-Python Go/Rust/Ruby/NuGet manifest parsers (zero extra daemons)
- **Security:** Runs as non-root user `scanner` (`chmod -R a+rX /root /app` so `uv`'s Python symlink is executable) with persistent `/app/output` and `/app/.cache` volumes.

---

## 2. VPS Stack (`docker-compose.yml`)

| Service | Image / Build | Purpose | Network / Ports |
|---|---|---|---|
| `module-finder` | `./Dockerfile` | Scanner HTTP API (`8001`) | Internal `scanner_net` only (`expose: 8001`) |
| `caddy` | `caddy:2.9-alpine` | Automatic HTTPS reverse proxy (`Caddyfile`) | Public `80`, `443` |
| `dozzle` | `amir20/dozzle:v8` | Live container logs & container actions (`start`/`stop`/`restart`) | `127.0.0.1:8080` (SSH tunnel) or optional Caddy `basic_auth` |

### Build & Start
```bash
cp .env.example .env
# Edit .env: set MODULE_FINDER_API_KEY, MODULE_FINDER_API_PREFIX, API_DOMAIN
mkdir -p output .cache
docker compose up -d --build
```

### Accessing Dozzle
- **SSH tunnel (default, safest):**
  ```bash
  ssh -L 8080:127.0.0.1:8080 user@your-vps
  # Open http://127.0.0.1:8080
  ```
- **HTTPS subdomain (optional):** Generate a bcrypt hash (`docker run --rm caddy:2.9-alpine caddy hash-password --plaintext 'password'`), set `DOZZLE_DOMAIN`, `DOZZLE_USER`, `DOZZLE_PASS_HASH` in `.env`, uncomment the Dozzle block in `Caddyfile`, and run `docker compose restart caddy`.

---

## 3. Standalone Docker Run (or Render)

```bash
docker build -t module-finder .
docker run -d --name module-finder \
  -p 8001:8001 \
  --env-file .env \
  -v "$(pwd)/output:/app/output" \
  -v "$(pwd)/.cache:/app/.cache" \
  --ulimit nofile=65536:65536 \
  module-finder
```

On **Render**, Render builds `Dockerfile` directly and injects `PORT` (which `app.py` honors automatically). Set **Health Check Path** to `/health`.
