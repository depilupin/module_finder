# Module Finder v2.5 (Enterprise Edition)

**Module Finder v2.5** is a high-performance, zero-disk I/O recon and client-side dependency extraction framework. Developed exclusively for **ThreadScan™**, it acts as an ultra-fast crawler, multi-language AST parser, and software supply chain intelligence engine. It discovers exposed module dependencies, source maps, framework annotations, root configuration files, dependency confusion opportunities, and known CVEs across distributed infrastructure.

For production deployment and Docker containerization guides, see [DOCKER_SETUP.md](DOCKER_SETUP.md) and [DEPLOY.md](DEPLOY.md). Dedicated VPS Compose setup is in [`vps-deploy/`](../vps-deploy/README.md).

Unlike traditional security scanners that download files to disk and parse them sequentially, Module Finder v2.5 leverages an asynchronous IPC pipeline, multi-language hot daemon pooling, lossless Base64 chunking, a resilient 3-stage network guard, and a 4-tier Dependency Confusion triage engine—operating entirely in memory.

---

## ⚡ Core Architecture Details

### 1. Multi-Language Zero-Disk I/O Pipeline
Disk I/O latency is completely eliminated during scanning:
- **Base64 Payload Chunking**: Discovered files are downloaded into memory, Base64-encoded, and streamed in 1MB chunks directly over `stdin` into daemon interpreters.
- **In-Memory AST Parsing**: Daemons (Node.js, PHP, Java, Python) parse ASTs directly in memory and return structured dependencies over `stdout` without touching physical storage.

### 2. Hot Daemon Pooling & IPC Recovery
Spawning interpreters per file is eliminated through pre-warmed daemon pools:
- Hot pools are initialized at startup (`NodePool` for Meriyah, `IPCPool` for LibCST, PHP-Parser, and JavaParser).
- **Chaos Shield**: If a daemon terminates unexpectedly (SIGKILL, segfault, or syntax panic), the pool automatically discards the dead process and spawns a fresh replacement without leaking resources or halting the scan.

### 3. Evidence and Failure Tracking
- Dependency records retain evidence about how a package was discovered, such as `IMPORT`, `DYNAMIC_IMPORT`, `REQUIRE`, `NODE_MODULES`, `SOURCE_MAP`, or manifest-specific evidence.
- `sourceEndpoint` identifies the endpoint that produced an observation. `sourceEndpoints` retains all observed endpoints when duplicate package records are merged.
- Download and parse failures are recorded separately in `failures.jsonl`, including URL, HTTP status when available, error, retry count, and download/parse status.

### 4. Phase 5: Supply Chain & Registry Enrichment Engine
After AST extraction completes, Module Finder executes an automated deduplication and enrichment phase:
- **Deduplication**: Aggregates tens of thousands of raw import statements down to unique `(ecosystem, package, version)` tuples.
- **Zero-Cost Standard Library Pre-Filtering**: 40 Node.js core modules (`fs`, `path`, `http`, `crypto`, etc.), Python stdlib modules (`sys.stdlib_module_names`), and Java standard libraries (`java.*`, `javax.*`) resolve locally to `STDLIB_OR_LOCAL` with **0 network calls**. Names that come from a dependency manifest (e.g. the npm `events` polyfill or the PyPI `dataclasses` backport) are always looked up.
- **Canonical PyPI Import Mapping**: Automatically normalizes ~90 common Python module mismatches (e.g., `cv2` $\rightarrow$ `opencv-python`, `PIL` $\rightarrow$ `pillow`, `yaml` $\rightarrow$ `pyyaml`, `sklearn` $\rightarrow$ `scikit-learn`).
- **4-Tier Dependency Confusion Triage (1.C)**:
  - `PUBLIC`: Claimed and published on official public registries (npm, PyPI, Maven, Packagist).
  - `UNCLAIMED_PUBLIC` (**CRITICAL**): Unscoped 404 package name. Vulnerable to public namespace pre-emption/takeover!
  - `SCOPED_PRIVATE_UNCLAIMED_ORG` (**HIGH**): Scoped package (e.g. `@corp/billing`), but the npm organization scope is unregistered and can be claimed by an attacker.
  - `SCOPED_PRIVATE_CLAIMED_ORG` (**MEDIUM**): Scoped package whose npm scope is already claimed (org, user, or published packages) — outsiders cannot publish into it; confirm the owner is the target.
  - `NOT_FOUND_WEAK_EVIDENCE` (**LOW**): Not found, but the name was only inferred from weak evidence (license banner, Python import name, PHP namespace, Java class import), so it is probably not a package-manager reference.
  - `UNVERIFIED` (**LOW**): The registry lookup was inconclusive (network error/rate limit). Not cached; re-run to verify.
  - `STDLIB_OR_LOCAL` (**INFO**): Built-in runtime modules, local files/aliases, or npm names that can no longer be registered (e.g. uppercase).
- **OSV.dev Open Vulnerability Correlation (1.D)**:
  - Batch queries `POST https://api.osv.dev/v1/querybatch` for public versioned packages to correlate known CVEs and GHSAs.
  - OSV lookups use concrete package versions only. Dependency constraints and ranges (for example `^1.2.3`, `>=1.2.3`, or `1.2.x`) are not treated as installed versions and are not queried.
  - Entries classified as non-public are omitted from OSV queries. If registry verification remains inconclusive after retries, the current resolver defaults to public, so an unresolved private package may still be submitted; this is not a strict zero-leakage guarantee.
- **Multi-Tier Rate Limiting & 7-Day Persistent Cache**:
  - Per-registry token-bucket rate limits (npm: 50/s, PyPI: 20/s, Packagist: 20/s, Maven: 10/s).
  - Atomic JSON disk cache (`.cache/registry_cache.json`) with thread safety and configurable 7-day TTL. Registry lookup results and OSV vulnerability results are persisted.
  - Registry HTTP 200 confirms that a package exists and 404 confirms it is absent. Other HTTP statuses and network failures are inconclusive and retried; after retries are exhausted, the dependency is marked `UNVERIFIED` (`isPublic: null`) — never declared unclaimed — and the inconclusive result is not cached.

### 5. 6-Point Quality & False-Positive Elimination Shields
Eliminates junk dependencies and noise commonly found in client-side bundles:
1. **HTML Error / SPA Catch-All Rejection**: `is_html_or_xml()` drops HTML 404/SPA pages returned for `/requirements.txt`, `/pom.xml`, or manifests. Enforces strict PEP 508 operators (`==`, `>=`, `<=`, `~=`, `!=`, `<`, `>`) and rejects HTML attributes (`href="https://..."`, `rel="stylesheet"`, `class="..."`, `d="M3.75..."`, `<!-- ... -->`).
2. **Client-Side Template Blacklist**: Filters `.tpl`, `.hbs`, `.handlebars`, `.mustache`, `.ejs`, `.pug`, `.tmpl` files compiled inside frontend bundles (e.g. SuiteCommerce `shopping-templates.js`).
3. **AMD Pseudomodules & Internal Module Filter**: Blocks `exports`, `require`, `module`, `this`, `self`, `global`, `window`. Tracks locally defined modules in `define("module/name", ...)` and filters unscoped multi-slash paths (`vault/adapters/auth-config/_base`, `core/components/alert-inline`).
4. **Dot-Separated Class & Model Filter**: Blocks dot-separated PascalCase identifiers (`LiveOrder.Model`, `Cart.Detailed.View`, `Handlebars.CompilerNameLookup`) and template placeholders (`{Your neeeded plugin}`).
5. **License Comment Sanitizer**: Filters license banner noise (e.g. Font Awesome `Free 6.7.2` $\rightarrow$ `@fortawesome/fontawesome-free`), strips trailing hyphens (`nr-loader-full-`), and validates strict semver.
6. **Executable Script Isolation**: Restricts HTML script extraction strictly to JavaScript MIME types, explicitly skipping `__NEXT_DATA__`, `__NUXT_DATA__`, `application/json`, and tutorial blog posts.

### 6. Resilient 3-Stage NetGuard Cascade
Replaces fragile ICMP ping and single-port probes with a 3-tier cascade:
1. `1.1.1.1:443` (Cloudflare HTTPS)
2. `cloudflare.com:443` (Local OS DNS proxy for corporate VPNs)
3. `8.8.8.8:53` (Google DNS fallback)
Automatically pauses HTTP fetchers when connectivity drops and resumes seamlessly when restored.

---

## 📊 Capabilities & Target Matrix

| Language / Target | Daemon Parser | Manifests & File Types Supported | Supply Chain Intelligence |
| :--- | :--- | :--- | :--- |
| **JavaScript / Node** | Meriyah ES6 parser (Node.js) | `package.json`, `package-lock.json`, `.js` (ESM/CJS), `.js.map`, inline scripts | npm Registry + Org Scope Check + OSV.dev |
| **Python** | LibCST concrete tree parser (Python) | `.py`, `requirements.txt` (including extras), `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `environment.yml` / `environment.yaml` | PyPI API + Canonical Mapping + OSV.dev |
| **PHP** | `nikic/php-parser` daemon (PHP) | `composer.json`, `composer.lock`, `.php` (namespaces, `use`, `require`) | Packagist API + Vendor Search + OSV.dev |
| **Java** | `javaparser` engine daemon (Java) | `pom.xml` (Maven), `build.gradle`, `build.gradle.kts`, `.java` | Maven Central Solr (`fc:`) + OSV.dev |
| **WordPress** | Core & Regex Routing | `wp-includes/version.php` (Core), plugin `readme.txt`, theme `style.css` | SVN Version Sanitizer + WP Plugin Directory |

---

## ⚙️ Prerequisites

- **Python** $\ge$ 3.13
- **uv** (Ultra-fast Python package and project manager)
- **Node.js** $\ge$ 18 (for the Meriyah AST pool)
- **PHP** $\ge$ 8.1 & **Composer** (for the PHP AST pool)
- **Java JDK** $\ge$ 17 (for compiling/running the Java AST daemon)
- Recon tools in `$PATH`: **subfinder**, **httpx-toolkit**, **katana**

*(All tools and runtimes are pre-installed in the official Dockerfile).*

---

## 📦 Installation & Setup

```bash
# 1. Clone the repository
git clone <repo-url> && cd module_finder

# 2. Sync all Python dependencies
uv sync

# 3. Compile the Java AST Daemon and pull JS/PHP dependencies
#    (Automated on first run, or pre-built manually)
docker run -it --rm \
  -v "$(pwd)/output:/app/output" \
  -v "$(pwd)/.cache:/app/.cache" \
  module-finder
```

---

## 🚀 Usage

### Option A — Local Execution (via uv)
```bash
uv run module-finder
```

### Option B — Containerized Execution (Docker)
Pre-packages all 4 language runtimes, compilers, and Go recon tools into a single container:

```bash
# 1. Build the Docker image
docker build -t module-finder .

# 2. Run interactively with persistent output and cache mounts
mkdir -p output .cache
docker run -it --rm -v $(pwd)/output:/app/output -v $(pwd)/.cache:/app/.cache module-finder
```

### Feeding Input Files into Docker
When using Mode 2 (Alive Subdomains), Mode 3 (Target URLs), or Mode 4 (Domain List):
1. Place your text file (e.g. `domains.txt`) into your host's `./output/` directory.
2. The file is mounted at `/app/output/domains.txt`.
3. Enter `/app/output/domains.txt` at the CLI prompt.

The `/app/output` volume keeps scan artifacts on the host, including
`scan_result.json`, `scan_result.jsonl`, `private.jsonl`, `private.json`,
`public_packages.json`, and `failures.jsonl`. `private.jsonl` is incrementally
updated as non-public packages are classified, so confirmed findings remain
available if the scan is interrupted. Mount `/app/.cache` as well to retain
registry cache data between container runs.

### Option C — HTTP API
Copy `.env.example` to `.env` and set `MODULE_FINDER_API_KEY` (the CLI and API load it automatically; Docker: `--env-file .env`).
Full reference (request/response schemas, live event payloads, client examples): **[API.md](API.md)**.
Frontend contract with TypeScript types: **[REQ_RES.md](REQ_RES.md)** · Before deploying: **[DEPLOY.md](DEPLOY.md)** · Capacity & scaling (raising `MAX_SCANS`): **[INFRA.md](INFRA.md)** · Scan database (SQLite / Supabase Postgres): **[DATABASE.md](DATABASE.md)**.

```bash
MODULE_FINDER_API_KEY=change-me uv run module-finder-api        # http://localhost:8001/docs
# or: docker run --rm -p 8001:8001 -e MODULE_FINDER_API_KEY=change-me \
#       -v $(pwd)/output:/app/output -v $(pwd)/.cache:/app/.cache module-finder module-finder-api
```

| Method & path | Purpose |
|---|---|
| `POST /scans` | Queue a scan. Body: `{"mode": "domain", "target": "example.com"}`, or `{"mode": "alive_hosts" \| "urls", "targets": [...]}`; optional `"parsers"`, `"profile"`, `"priority"`, `"max_hours"`, `"client_ref"`. Returns `202` with the scan `id`. Non-public targets are rejected (`422`). |
| `GET /scans` · `GET /scans/{id}` | List scans (filter by `ids=`/`state=`) / get one scan's state, queue position, live progress and summary. |
| `GET /scans/{id}/events` | Live progress as Server-Sent Events (`status`, `phase`, `progress`, `error`, `log`). Replays past events; reconnects resume via `Last-Event-ID`. |
| `GET /scans/{id}/results` | Findings, private packages, and public packages once the scan is `completed` (`409` before that). |
| `GET /scans/{id}/findings` · `GET /scans/{id}/failures` | Paginated, filtered findings (with facet counts) and failed-file list. |
| `DELETE /scans/{id}` | Cancel a scan, including its recon tools and parser daemons. |
| `DELETE /scans/{id}/data` | Delete a finished scan's files immediately. |
| `GET /health` | Liveness, queue/capacity, and which recon/parser tools are installed. |

```bash
ID=$(curl -s -X POST localhost:8001/scans -H "X-API-Key: change-me" -H 'content-type: application/json' \
      -d '{"mode":"domain","target":"example.com"}' | jq -r .id)
curl -N -H "X-API-Key: change-me" localhost:8001/scans/$ID/events     # live progress
curl -s -H "X-API-Key: change-me" localhost:8001/scans/$ID/results | jq .summary
```

Each scan runs in its own process. Scan status, the queue and findings are kept in a
database (SQLite at `output/scanner.db` by default, Postgres via `MODULE_FINDER_DATABASE_URL`
in production — see [DATABASE.md](DATABASE.md)); result files live in `output/api/<id>/`. Settings:
`MODULE_FINDER_API_KEY` (unset = no auth — only for local use), `MODULE_FINDER_MAX_SCANS`
(concurrent scans, default 2; extra requests wait in the queue, and get `429` only when
`MODULE_FINDER_MAX_QUEUED` is reached), `MODULE_FINDER_API_HOST` /
`MODULE_FINDER_API_PORT` (default `8001`), `MODULE_FINDER_SCANS_DIR`, and more — see [API.md](API.md).
Only scan targets you are authorized to test.

---

## 📑 Output Formats

### 1. Interactive Terminal Summary
```text
┌───────────────────────┬─────────────┬────────┬─────────┬────────────────────────┬────────────────┐
│ Category              │ Unique Deps │ Public │ Private │ Hijack Risk (Crit/High)│ Vulnerabilities│
├───────────────────────┼─────────────┼────────┼─────────┼────────────────────────┼────────────────┤
│ package_lock_manifest │ 120         │ 120    │ 0       │ 0                      │ 2 (HIGH)       │
│ js_ast                │ 45          │ 42     │ 3       │ 1 (CRITICAL)           │ 0              │
│ python_package        │ 18          │ 18     │ 0       │ 0                      │ 0              │
│ wp_core               │ 1           │ 1      │ 0       │ 0                      │ 0              │
└───────────────────────┴─────────────┴────────┴─────────┴────────────────────────┴────────────────┘
🚨 CRITICAL ALERT: 1 packages are UNCLAIMED on public registries!
```

### 2. JSON Export (`scan_result.json`)
Every dependency record includes supply chain classification, triage scoring, and correlated vulnerabilities:
```json
{
  "dependency": "billing-internal-sdk",
  "normalizedDependency": "billing-internal-sdk",
  "version": "1.0.0",
  "type": "js",
  "filename": "https://example.com/assets/app.js",
  "sourceEndpoint": "https://example.com/assets/app.js",
  "sourceEndpoints": ["https://example.com/assets/app.js"],
  "evidence": ["IMPORT"],
  "isPublic": false,
  "confusionRisk": "UNCLAIMED_PUBLIC",
  "classification": "UNCLAIMED_PUBLIC",
  "riskTier": "HIGH",
  "riskScore": 75,
  "riskReason": "package exists publicly but ownership does not match expected private scope",
  "riskSummary": "UNCLAIMED_PUBLIC (HIGH): package exists publicly but ownership does not match expected private scope",
  "vulnerabilities": []
}
```
`evidence` records how the dependency was observed (for example `IMPORT`,
`DYNAMIC_IMPORT`, `REQUIRE`, `NODE_MODULES`, or `SOURCE_MAP`). `sourceEndpoint`
identifies the exact URL or file endpoint that produced the observation;
`sourceEndpoints` retains all endpoints when identical package hits are merged.
Parser download or parse failures are written to `failures.jsonl` in the output
directory with the URL, HTTP status when available, retry count, error, and
download/parse statuses.
Private findings are written incrementally to `private.jsonl` as
`endpoint | package-name` lines. The completed `private.json` is a JSON array of
objects with `endpoint` and `package` fields; duplicate package observations
retain each distinct source endpoint.
Malformed Maven `pom.xml` files are reported as parse failures instead of being
silently accepted as successfully parsed.

Python manifest discovery covers Poetry lock files and Conda environment YAML
files in addition to `requirements.txt`, `pyproject.toml`, and Pipfile formats.
Requirement extras such as `requests[security]` are reported under the base
package name (`requests`).
Vulnerability correlation requires a concrete version: exact versions are
queried, while manifest version ranges and wildcards are skipped because they
do not identify a specific installed version.

---

## 🧪 Testing & Verification

The suite covers unit parsers, manifest formats, concurrency, IPC recovery,
failure tracking, NetGuard resilience, registry triage, and OSV correlation:

```bash
# Run offline unit and service tests
uv run pytest tests/core/ tests/services/ -v

# Run pipeline integration tests
uv run pytest tests/integration/test_pipeline_integration.py -v

# Run brutal chaos, daemon fuzzing, and process leak tests
uv run pytest tests/integration/test_brutal.py -v

# Run the full suite (includes environment-dependent integration tests)
uv run pytest tests/ -v

# Also run the database tests against Postgres (a throwaway database, never production)
MODULE_FINDER_TEST_POSTGRES_URL='postgresql+psycopg://user:pass@localhost:5432/scratch' \
  uv run pytest tests/core/test_repository.py -v
```

---

> **Confidentiality Notice:**  
> *This software is a proprietary product developed for ThreadScan™. Licensed for authorized enterprise security assessments. Unauthorized reproduction, distribution, or reverse engineering is strictly prohibited.*
