# Infrastructure & Scaling

What it takes to raise `MODULE_FINDER_MAX_SCANS` from the default `2` toward
`100`, and why simply changing the number doesn't work.

**Short version**
- One scan uses **about 0.9–1.7 GB of RAM while idle** (measured below) and a few
  GB at peak, plus significant CPU while parsing.
- On one machine, `MAX_SCANS` is limited by RAM and CPU: about **2 on a 6 GB /
  4 vCPU box** at default settings.
- The current API design **only works on one machine**. Going to 100 concurrent
  scans needs a different architecture (queue + workers + shared state) and the
  code changes listed in [Path to 100 concurrent scans](#5-path-to-100-concurrent-scans).
- Check whether you need 100 scans **running at once**, or just 100 scans
  **accepted at once**. A queue that runs 10–20 at a time is far cheaper, and
  for most products it feels the same.

---

## 1. What one scan consumes

### Processes

At default settings, each scan starts:

| Component | Count | Source |
|---|---|---|
| Scan process (Python, the pipeline) | 1 | `src/backend/api/worker.py` |
| Node.js JS-parser daemons | 15 | `extractor.node_pool_size` |
| Python AST daemons (libcst) | 5 | `extractor.python_pool_size` |
| PHP AST daemons | 5 | `extractor.php_pool_size` (only if PHP is installed) |
| Java AST daemons (JVM) | 5 | `extractor.java_pool_size` (only if a JDK is installed) |
| subfinder, httpx-toolkit, katana | 1 each, in turn | Recon phases (`domain` / `alive_hosts` modes) |

Threads inside the scan process: up to 50 download workers
(`extractor.max_workers`), 20 registry-lookup workers, and one reader thread per
active daemon call.

### Memory (measured)

Measured on a live scan at default settings (Linux, Node 22, Python 3.13), with
PHP and Java not installed:

| Process | Count | RSS |
|---|---|---|
| Node daemons | 15 | **709 MB** |
| Python AST daemons | 5 | **105 MB** |
| Scan process | 1 | **51 MB** |
| **Total (idle, JS + Python only)** | 21 | **≈ 865 MB** |

Estimated additions, not measured here:

| Addition | Estimate |
|---|---|
| 5 PHP daemons | +100 MB |
| 5 JVM daemons | +300–750 MB (JVM heaps) |
| Node daemons parsing large minified bundles | each can grow by 100–400 MB while parsing |
| Download buffers | up to 50 × 25 MB (`MODULE_FINDER_MAX_RESPONSE_BYTES`) in the worst case |
| subfinder / httpx / katana during recon | +100–500 MB |

**Planning budget per scan:** about **2.5 GB at default settings**, or about **1 GB
with the lean profile** below. Check these against your own load test (§6).

### CPU

Parsing is CPU-bound. 15 Node daemons can use 15 cores at once on bundle-heavy
targets. Averaged over a scan, plan for **1–2 vCPU per scan at default
settings** and **0.5–1 vCPU with the lean profile**. Recon phases mostly wait on
the network.

### Network (per scan, at peak)

| Source | Concurrent connections |
|---|---|
| Download workers | up to 50 |
| httpx (alive check, root-file probing) | up to 50 |
| katana (`concurrency × parallelism`) | up to 50 |
| Registry and OSV lookups | up to 20 |
| **Total** | **≈ 170 sockets** |

### Disk

Results are small: KB to tens of MB per scan in `output/api/<id>/`. The registry
cache (`.cache/registry_cache.json`) grows with every unique package seen.
Nothing is deleted automatically.

---

## 2. Tuning the per-scan footprint

Every knob is in `config/config.json` (`extractor`, `httpx`, `checker`,
`katana`). Smaller pools mean slower scans, but more of them fit on a machine.

| Setting | Default | Lean profile | Effect |
|---|---|---|---|
| `extractor.node_pool_size` | 15 | 4 | Largest memory and CPU lever (≈ 47 MB idle per daemon) |
| `extractor.python_pool_size` | 5 | 2 | ≈ 21 MB per daemon |
| `extractor.php_pool_size` | 5 | 2 | |
| `extractor.java_pool_size` | 5 | 1 | Each one is a JVM; or drop `java` from `parsers` |
| `extractor.max_workers` | 50 | 16 | Download threads and buffers |
| `httpx.threads`, `checker.threads` | 50 | 25 | Outbound connections |
| `katana.concurrency` × `parallelism` | 10 × 5 | 5 × 3 | Crawl connections |

Another lever is per request: send only the `parsers` a target needs (for
example `["js"]` for a SPA). Parsers that aren't enabled don't start daemons.

A `POST /scans` request can also pick `"profile": "lean"` to use the lean
settings above for just that scan — map cost-sensitive plans to it rather than
changing the global default. `config.json`'s own `profiles` key lets you tune
what "lean" means without touching code; `"standard"` (the default) is always
`config.json` as-is.

---

## 3. Single-host capacity

```
max_scans ≈ min( 0.8 × RAM_GB / per_scan_GB ,  vCPU / per_scan_vCPU )
```

| Host | Default profile (2.5 GB, 1.5 vCPU) | Lean profile (1 GB, 0.75 vCPU) |
|---|---|---|
| 8 GB / 2 vCPU (Hostinger KVM 2) | **2** | 2 |
| 6 GB / 4 vCPU (the dev box) | **2** | 4 |
| 16 GB / 8 vCPU | 5 | 10 |
| 64 GB / 16 vCPU | 10 | 20 |
| 128 GB / 32 vCPU | 21 | 42 |

These are planning numbers, so confirm them with a load test (§6). Leave
headroom for the OS and the API process.

**Host limits to raise** before running many scans on one machine:

| Limit | Why | Suggested |
|---|---|---|
| Container memory limit | The OOM killer takes out random daemons, so scans fail or lose data | ≥ `max_scans × per_scan_GB` + 1 GB |
| `pids` limit (cgroup) | ~25 processes + ~80 threads per scan count toward it | ≥ `max_scans × 150` |
| `nofile` (open files) | Sockets and pipes, ~300 per scan | ≥ 65536 |
| conntrack table (`nf_conntrack_max`) | ~170 tracked connections per scan, plus TIME_WAIT | ≥ `max_scans × 2000` |
| Ephemeral ports | Many short connections to the same registries | widen `ip_local_port_range` |

---

## 4. Why the current design is single-host only

The API is intentionally minimal (one process per scan, one API process). Scan
state and findings are in a SQL database (SQLite locally, Postgres/Supabase in
production), which already removes the slowdown as history grows and is the
shared store a multi-host setup needs (details in [DATABASE.md](DATABASE.md)). These parts still stop it from scaling
past one machine or one API process:

| # | Constraint | Where | Effect at scale |
|---|---|---|---|
| 1 | Running scans are tracked in an in-memory dict and by local PID | `src/backend/api/app.py` (`_processes`, `_pid_alive`, `os.killpg`) | You can't run uvicorn with `--workers > 1` or multiple replicas: the concurrency limit becomes per process, cancel only works on the node that started the scan, and other nodes mark scans as "failed". |
| 2 | Events and results files live on the local filesystem | `src/backend/api/store.py` | **Partially fixed:** scan state, the queue and findings are in the database (`src/backend/database/`), so any host can read them. `events.jsonl`, the full results JSON and `failures.jsonl` are still local files, so every node would need the same disk until they move to object storage / Redis. |
| 3 | The live stream re-reads the whole `events.jsonl` every 0.5 s per connected client | `store.read_events` | Cost grows with event count × viewers. Fine for a few scans, wasteful for 100 scans with several viewers each. |
| 4 | ~~The registry cache is one JSON file, rewritten whole~~ **Fixed.** | `utils/registry_cache.py` | It's now a WAL-mode SQLite database, one row per package — safe for several scans to read/write at once, with no whole-file rewrite. Still local to this host, so it doesn't help a multi-host deployment (§5 still moves it to Redis there). |
| 5 | Registry rate limits are per scan process | `RegistryResolver._RATE_LIMITS` (npm 50/s, PyPI 20/s, OSV 20/s …) | 100 scans would allow 5,000 req/s to npm. Registries will throttle or block you, and results turn `UNVERIFIED`. |
| 6 | ~~No queue: extra requests are rejected with `429`~~ **Fixed.** | `create_scan`, `_dispatch_pending`, `_Supervisor` | `POST /scans` now queues up to `MODULE_FINDER_MAX_QUEUED` (`429` only once that's also full). A single in-process supervisor thread dispatches by priority then age. Still bounded by this one host's capacity — it doesn't add machines, just stops rejecting bursts outright. |
| 7 | One connectivity monitor per scan | `utils/net_guard.py` | 100 scans means 50 probes per second to 1.1.1.1. Harmless but wasteful; one per host is enough. |
| 8 | Running scans are lost on restart | `_reconcile`, `_check_running_scans` | A `running` scan whose process the API lost track of is marked `failed` (`error_code: "process_died"`) on the next reconcile and is not resumed. **Partially improved:** a scan still `queued` (not yet started) survives a restart, since the queue lives in the database — only in-flight scans are still lost. |

---

## 5. Path to 100 concurrent scans

### Target architecture

```
Browser ─▶ Your FastAPI app (users, auth, scope checks)
                 │
                 ▼
        Scanner API (stateless, ≥2 replicas behind a load balancer)
           │   ▲                       ▲
   enqueue │   │ status/results        │ live events
           ▼   │                       │
      ┌──────────────┐     ┌───────────────────────┐
      │ Queue        │     │ Postgres: scans,      │
      │ (Redis/SQS)  │     │ status, summaries     │
      └──────┬───────┘     │ Redis: event streams, │
             │             │ registry cache,       │
             ▼             │ global rate limiter   │
   ┌───────────────────┐   └───────────────────────┘
   │ Scan runners      │──────────▲
   │ (autoscaled)      │──▶ Object storage (S3/MinIO): result JSON files
   └───────┬───────────┘
           ▼
   Egress: NAT with several public IPs ─▶ targets, npm/PyPI/…, OSV
```

### Two ways to run the scans

| Option | How | Pros | Cons |
|---|---|---|---|
| **A. Job per scan** (recommended) | The API creates a Kubernetes Job / ECS task / Nomad job per scan from this Docker image. The cluster autoscaler adds nodes. | Closest to today's model (already one process per scan); strong isolation; resource limits per scan; easy cancel (delete the job). | ~10–30 s start-up per scan (large image, daemon start). Needs an orchestrator. |
| **B. Worker pool** | N long-running worker containers, each pulling from the queue and running 1–2 scans at a time. Autoscale on queue depth. | No per-scan start-up; works with plain Docker Compose or VMs. | One noisy scan affects its neighbours. Cancel needs a control channel to the right worker. |

### Code changes required (either option)

| Change | Replaces | Fixes constraint |
|---|---|---|
| ~~Store scan state in Postgres~~ **Done** (`src/backend/database/`: `scans` and `findings` tables; scans are claimed atomically from the queue). Still to add for multi-host: `runner_id` and `heartbeat_at` columns so one host can tell another host's scans are alive. | — | 2 (state), 8 (later) |
| Enqueue on `POST /scans` and return `202` immediately. Report the queue position instead of a `429`. | `_mp.Process(...).start()` | 6 |
| Runners publish events to Redis Streams (`XADD scan:<id>`); SSE reads with `XREAD BLOCK` from the client's `Last-Event-ID` | `events.jsonl` polling | 2, 3 |
| Runners upload `scan_result.json`, `private.json` and `public_packages.json` to object storage; `/results` reads from there | local result files | 2 |
| Cancel through the orchestrator (delete the job) or a Redis cancel key that runners check between phases | `os.killpg` on a local PID | 1 |
| Heartbeats: runners update `heartbeat_at` every ~10 s; a sweeper marks stale scans `failed`, or re-queues them | `_reconcile` | 8 |
| Registry cache in Redis (`SET npm:<name> … EX 604800`) | `.cache/registry_cache.json` | 4 |
| Global per-registry token buckets in Redis (shared by all runners) | per-process `TokenBucket` | 5 |
| One connectivity check per runner host, or disable it in cluster mode | per-scan `net_guard` | 7 |
| Per-scan resource profile (e.g. `"profile": "lean"` in the request) mapped to pool sizes | global `config.json` | footprint |

### Sizing 100 concurrent scans (estimates — load test first)

| Profile | RAM | vCPU | Example fleet |
|---|---|---|---|
| Default | ≈ 250 GB | 100–150 | ~8 × (32 GB / 16 vCPU), or 100 jobs @ 2.5 GB / 1.5 vCPU |
| Lean | ≈ 100 GB | 50–75 | ~7 × (16 GB / 8 vCPU), or 100 jobs @ 1 GB / 0.75 vCPU |

Plus:
- **Postgres:** small (2 vCPU / 4 GB is plenty).
- **Redis:** 2–4 GB, mainly for the registry cache and event streams.
- **Object storage:** grows with results; add a retention policy.

### External limits that don't scale with your hardware

| Limit | At 100 concurrent scans | Mitigation |
|---|---|---|
| npm / PyPI / Packagist / Maven / OSV rate limits | Per-IP throttling → `UNVERIFIED` results | Global rate limiter; shared registry cache (popular packages get cached quickly); spread egress across IPs |
| subfinder passive sources (crt.sh, etc.) | Throttled or banned, so subdomain coverage drops silently | Configure provider API keys (`~/.config/subfinder/provider-config.yaml`); limit concurrent `domain` scans separately |
| Target-side WAFs / abuse reports | Shared egress IPs get blocked or reported | Dedicated egress IPs; per-target concurrency limits; a contact page or reverse DNS for your scanner IPs |
| NAT gateway | ~17,000 concurrent connections | Check your provider's NAT limits (e.g. AWS: 55k per destination IP:port); use several NAT IPs |

---

## 6. How to find your real numbers (load test)

1. Deploy one scanner host exactly as in production: same image, same config
   profile, same limits.
2. Use a target you own (a staging site with realistic bundles and manifests).
3. Start `N` scans at once (begin with `N = 2`). While they run, record:
   - peak memory: `cat /sys/fs/cgroup/memory.peak`, or `docker stats`
   - CPU saturation and load average
   - scan duration and failure rate (`failures.jsonl`, `failed` states)
   - the share of `UNVERIFIED` results (registry throttling)
4. Increase `N` until memory exceeds 80%, scans slow down by more than about
   30%, or failures start. The last good `N` is your per-host `MAX_SCANS`.
5. Scale out by adding hosts or jobs, not by raising `MAX_SCANS` beyond the
   measured value.

---

## 7. Recommended rollout

| Stage | Setup | Concurrent scans | Code changes |
|---|---|---|---|
| **0 — now** | One host, current API | `MAX_SCANS` = measured per-host value (2 on the dev box) | None |
| **1 — bigger box** | One large host, lean profile, raised limits (§3) | 10–40 | None (config only) |
| **2 — queue** | Stage 1 plus a queue: accept every request, run `MAX_SCANS` at a time | 10–40 running, unlimited queued | Queue + Postgres state (§5, first rows) |
| **3 — fleet** | Job-per-scan or worker pool, Redis, object storage | 100+ | All of §5 |

Stage 2 is usually the best value. Users can submit as many scans as they like,
and you pay only for the hardware that actually runs them.
