# Infrastructure & Resource Sizing

Module Finder is architected for **maximum coverage at low RAM** while running as a single API coordinator process that spawns one isolated worker process group per active scan.

---

## 1. Memory, CPU & Throughput Optimizations Built In

- **Lazy parser pools:** Node.js, PHP, and JVM daemons are only spawned in Phase 4 when at least one URL for that language is actually queued (saves ~300–500 MB RAM on single-language targets).
- **Zero-base64 `/dev/shm` temp-file IPC (`EXECUTE_FILE`), zero-thread POSIX `select()`, & heap caps:** Downloads stream straight to Linux `/dev/shm` tmpfs when ≥128 MiB is free (`utils/fast_io.py`, falling back to system temp) and pass the file path to daemons over binary pipes read via `select.select()` — eliminating base64 encode/decode (+33% CPU/RAM), per-file reader threads, and Docker overlayfs churn. Node is capped at `--max-old-space-size=256` (optional Rust `oxc-parser` + Meriyah `loc: false`, `onComment`, `parseScript`-first), JVM at `-Xmx192m`, and PHP at `memory_limit=192M`.
- **HTTP/2 multiplexing & `asyncio` Phase 5:** Target downloads multiplex via `httpx.Client(http2=True)` (with automatic HTTP/1.1 `requests.Session` fallback and bounded `429`/`5xx` retry); Phase 5 registry verification runs via `asyncio` + `httpx.AsyncClient(http2=True)` with `Retry-After` pacing and HTTP/1.1 fallback.
- **Fast `.js.map` `"sources"` extraction & MIME pre-gating:** Rejects HTML/non-map `Content-Type` headers before downloading bodies, and slices `"sources": [...]` directly via `JSONDecoder.raw_decode` without parsing massive `"mappings"` or `"sourcesContent"` fields.
- **In-process Python AST (`ast.parse()` fast path + `libcst` fallback):** C-backed stdlib `ast.parse()` handles standard Python files 20×–50× faster with zero child daemons; `libcst` runs only on syntax fallback for files ≤ 2 MiB.
- **Pure-Python Go / Rust / Ruby / NuGet parser:** Zero extra daemons or runtimes.
- **Disk-backed URL dedup (`DiskSet`, 64K hot set on `/dev/shm`) & priority-tiered streaming queues:** 500k+ URLs use < 5 MB Python RAM while keeping up to 65,536 hashes in memory (`~2 MB`) and prioritizing manifests (`Tier 0`) → JS/maps (`Tier 1`) → HTML `src` pages (`Tier 2`) → deferred speculative `.js.map` probes.
- **High-throughput zero-coverage-loss deduplication:** Content-hashed bundler chunks (`/static/chunks/<name>-<hash>.js`) are deduplicated across localized paths on the same host, `.js` bundles reuse cached AST rows by `blake2b` digest while still re-emitting relative `.map`/chunk discoveries for each URL, dynamic parametric HTML route siblings (IDs/hashes/long slugs) are bounded without dropping static routes, `/blog/` & `/docs/` sections are capped per host, and identical inline `<script>` blocks are deduplicated per host.
- **Phase overlap & `orjson` streaming:** `gau` launches at `t=0` alongside Phase 1, Phase 3 root-file probing overlaps with Phase 2 `katana` crawling, Phase 5 uses 2-pass streaming + `orjson` + chunked SQL `IN` `bulk_get()` + 1,000-query OSV batching (`osv_detail` cached), and `GET /<prefix>/batch-get` streams straight from disk ($O(1)$ RAM).
- **Pre-warmed shared SQLite vulnerability feeds (`vuln_feeds.db`):** CISA KEV, Exploit-DB (stream-indexed CSV), and Wordfence are pre-warmed asynchronously at API startup and every 23h using per-feed locks (~0 MB RAM per worker).

---

## 2. Recommended Host Sizing

| Host Profile | RAM / vCPU | Recommended Settings |
|---|---|---|
| **Render Standard / Small VPS** | 2–4 GB / 2 vCPU | `MODULE_FINDER_MAX_SCANS=1`, request `"profile": "lean"` |
| **Mid VPS (Recommended)** | 8 GB / 4 vCPU | `MODULE_FINDER_MAX_SCANS=2`, `"profile": "standard"` |
| **Heavy VPS** | 16 GB / 8 vCPU | `MODULE_FINDER_MAX_SCANS=4`, `"profile": "standard"` |

### Profiles (`config/config.json`)
- **`standard`:** `max_workers=50`, `network_timeout=15`, `node_pool_size=4`, `php_pool_size=2`, `java_pool_size=2`, `httpx`: `threads=50`, `timeout=8`, `retries=1`, `ports="https:443,http:80,https:8443,http:8080,8000,3000,8888,9000"`, `katana`: `concurrency=20`, `parallelism=10`, `timeout=10`, `retry=1`, `checker`: `threads=80`, `timeout=6`, `limits.max_hosts=null`, `limits.max_files=null` (uncapped coverage).
- **`lean`:** `max_workers=16`, `node_pool_size=4`, `php_pool_size=2`, `java_pool_size=1`, `httpx.threads=25`, `checker.threads=25`, `katana`: `concurrency=5`, `parallelism=3`.

---

## 3. Single-Process Rule

Run **exactly one API process** (`--workers 1`, single container replica). Active scan process groups (`os.setpgrp()` / `os.killpg()`) and concurrency slots are tracked in-process by `src/backend/api/runtime.py`.
