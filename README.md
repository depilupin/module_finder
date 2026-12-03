# Module Finder (API-Only)

**Module Finder** is an API-driven passive dependency, manifest, and vulnerability fingerprinter for bug-bounty reconnaissance and supply-chain triage.

Given target domains, alive hosts, or URLs, it runs a 5-phase pipeline and streams enriched **JSONL** (`application/x-ndjson`) findings covering **dependency confusion takeovers** and **known/exploited CVEs**.

---

## Key Capabilities

- **API-only, locked-down surface:** All scan endpoints (`/batch-request`, `/status`, `/batch-get`, `/delete`) live under a secret gibberish URL prefix (`MODULE_FINDER_API_PREFIX`) and require `X-API-Key` (`MODULE_FINDER_API_KEY`). OpenAPI/Swagger docs are disabled.
- **5-Phase Pipeline:**
  1. **Reconnaissance (Two-Stage Port Probing + Zero-Host Rescue):** `subfinder` (optional `-pc` provider keys, SSRF-filtered before probing, always seeding the apex domain) → `httpx-toolkit` **Stage 1a** on standard web ports (`https:443,http:80`, `-timeout 8 -retries 1`, realistic Chrome headers) → **Stage 1b** on dev/staging ports (`https:8443,http:8080,8000,3000,8888,9000` with `-fc 400`, keyed by `host:port`) → parallel BFS host discovery (`max_requests=250`, linear-time regex extraction) → **Stage 1d** automatic gentle fallback (`-timeout 12 -retries 2`) + OpenSSL probe fallback if 0 hosts answered. Meanwhile `gau --subs --fp --timeout 45 --retries 2` launches concurrently at `t=0`.
  2. **Crawling & Archives:** `katana -jc -fs rdn -timeout 10 -retry 1` (`12h` cap, realistic Chrome headers) overlapping with `t=0` `gau` (`45m` cap) and parallel Phase 3 root-file probing, with URL sanitization (`sanitize_discovered_url` stripping trailing `%5C`/quotes, mid-path regex leaks like `main%5C.js`, and `/cdn-cgi/challenge-platform/` traps), two-tier crawl-scope enforcement (in-scope HTML pages + external `<script src>` / `.map` assets), and dynamic-only parametric route-template bounding (`route_template_key` — never drops static named routes like `/admin` or `/checkout`).
  3. **Root Manifest Probing (Parallel with Phase 2):** SPA-calibrated probing (`-retries 1`, redirect-following content verification) across 41 manifest paths for JS, PHP, Python, Java, Go, Rust, Ruby, .NET/NuGet, and WordPress manifests.
  4. **Priority-Tiered Lazy Parallel Parsing (Zero-Base64 `/dev/shm` Temp-File IPC & HTTP/2):**
     - **Priority Task Queue:** Tier 0 (Manifests & Lockfiles) → Tier 1 (JS Bundles & Explicit Source Maps) → Tier 2 (HTML `src` Pages, with capped sampling on `/blog/` and `/docs/` sections so embedded WordPress/Docusaurus apps are captured) → Low-Priority Speculative `.js.map` probes, plus content-hashed chunk deduplication (`/static/chunks/<name>-<hash>.js`), `.js` content-hash AST caching (preserving relative `.map`/chunk discoveries across mirrors), and per-host `blake2b` inline `<script>` AST deduplication.
     - **JavaScript / TypeScript:** Optional Rust `oxc-parser` (validated ESTree AST) with `meriyah` fallback (`parseScript`-first on non-ESM, `onComment`, `loc: false`, `--max-old-space-size=256`, zero-thread `select.select()` POSIX `IPCPool`), static Next.js & Webpack runtime chunk-map discovery (no headless browser), same-root-domain & static CDN JS following, external `<script src="...">` queuing, `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `.npmrc`, `asset-manifest.json`, `Content-Type`-gated low-RAM `.js.map` `"sources"` extraction, `.har`, inline `<script>` + passive HTML WordPress asset extraction.
     - **Python:** In-process C-backed stdlib `ast.parse()` first (with `libcst` fallback up to 2 MiB) + `requirements*.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `environment.yml`.
     - **PHP:** `nikic/php-parser` AST (`memory_limit=192M`) + `composer.json`, `composer.lock`.
     - **Java:** `javaparser` AST (`-Xmx192m`, `Throwable`-guarded) + `pom.xml`, `build.gradle`, `build.gradle.kts`.
     - **WordPress:** `version.php`, plugin `readme.txt`, theme `style.css`, and passive `/wp-content/` HTML extraction.
     - **Go / Rust / Ruby / .NET (pure Python, zero daemons):** `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `Gemfile`, `Gemfile.lock`, `*.csproj`, `packages.config`, `packages.lock.json`.
  5. **Async Registry & Vulnerability Enrichment (rate-limit-friendly, low-RAM):**
     - `asyncio` + `httpx.AsyncClient(http2=True)` registry checks (with `Retry-After` cooldowns, `net_guard` awareness, and sync HTTP/1.1 fallback on transport errors) across **npm** (+ org/user scope checks), **PyPI**, **Packagist**, **Maven Central**, **WordPress.org** (separate plugin/theme namespaces), **Go Proxy**, **crates.io** (≤ 1 req/s), **RubyGems**, and **NuGet**, backed by chunked SQL `IN` `bulk_get()` caching (`registry_cache.db`).
     - Concurrent **OSV.dev** (1,000-query batches with retry + 200-item split fallback, exact + range lower-bound, persistent `osv_detail` cache) + **Wordfence Intelligence** (WordPress CVEs), followed by parallel **CISA KEV**, **Exploit-DB** (stream-indexed CSV, 120s deadline), and **FIRST.org EPSS** — bulk feeds pre-warmed at API startup & every 23h in SQLite WAL (`vuln_feeds.db`) with per-feed download locks.
     - CVE-aware risk scoring (`riskScore` / `riskTier`) and `orjson`-accelerated streaming JSONL output (`scan_result.jsonl`, `private.jsonl`).
- **WAF Resilience, Hang Protection & Low-RAM Architecture:** HTTP/2 multiplexing (`httpx[http2]`) with automatic HTTP/1.1 fallback, bounded retry on `429`/`502`/`503`/`504`, ticket-slot per-host rate limiter (`MODULE_FINDER_HOST_RPS=20.0`), 6-browser User-Agent rotation, 300s single-flight DNS cache with `EAI_AGAIN` retry (no negative-cache poisoning), `/dev/shm` tmpfs streaming temp files (`fetch_to_temp_file()`), `DiskSet` URL deduplication (`65,536`-entry hot cache), Slowloris wall-clock download deadlines, execution-time Phase 4 task reaper, bounded silent recon heartbeat (`MODULE_FINDER_SILENT_RECON_MAX_MINUTES=60`), non-blocking progress DB flushes, buffered `FailureTracker`, 2-pass streaming Phase 5, and streaming JSONL finalization ($O(1)$ RAM).
- **Optional Local Web Interface (`../../web_interface/`):** Lightweight zero-dependency Python dashboard with `/` tools hub and `/modulefinder` control panel (batch submit, live status polling, JSONL streaming viewer/download, scan cleanup).

---

## Documentation

| Document | Purpose |
|---|---|
| [API.md](API.md) | Endpoint specifications, auth, query parameters, status codes |
| [REQ_RES.md](REQ_RES.md) | Concrete `curl`, JSON, and JSONL request/response examples |
| [how_to_run.md](how_to_run.md) | Quickstart for local Linux/WSL, VPS Docker Compose, and Render |
| [DEPLOY.md](DEPLOY.md) | Production deployment guide (VPS + Caddy + Dozzle, Render) |
| [DOCKER_SETUP.md](DOCKER_SETUP.md) | Dockerfile, `docker-compose.yml`, `Caddyfile`, and Dozzle setup |
| [DATABASE.md](DATABASE.md) | SQL schema (`scans`, `findings`) and SQLite disk caches |
| [INFRA.md](INFRA.md) | Memory/CPU sizing, profiles (`standard` / `lean`), single-process rules |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
