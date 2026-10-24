# Setup & Execution Guide — Module Finder v2.5

This guide provides step-by-step instructions for installing, configuring, running, and testing Module Finder v2.5 in both **Local** and **Docker Containerized** environments.

---

## Method A: Local Setup & Running (No Docker)

### 1. Prerequisites
Ensure you have the following installed on your host system:
* **Python** $\ge$ 3.13
* **uv** (Fast Python package manager)
* **Node.js** $\ge$ 18
* **PHP** $\ge$ 8.1 & **Composer**
* **Java JDK** $\ge$ 17 (`javac` and `java`)
* Recon tools in system `$PATH`: **subfinder**, **httpx-toolkit**, **katana**

### 2. Setup Dependencies
Run these commands in the root of the project:
```bash
# Install Python dependencies and create virtualenv
uv sync

# Install Node.js AST parser dependencies (Meriyah)
cd src/backend/services/js_parser && npm install && cd -

# Install PHP AST parser dependencies (nikic/php-parser)
cd src/backend/services/php_parser && composer install --no-dev --optimize-autoloader && cd -
```

### 3. Run the CLI
Start the interactive scan console:
```bash
uv run module-finder
```

---

## Method B: Containerized Setup & Running (With Docker)

Recommended for instant deployment without installing PHP, Java JDK, Node.js, and Go recon tools on your host OS.

### 1. Prerequisites
Ensure you have **Docker** installed and running.

### 2. Build the Container
The container pre-installs all runtimes, compiles the Java AST daemon, caches npm/composer packages, and downloads Katana:
```bash
docker build -t module-finder .
```

### 3. Run the CLI
Always mount the `output` directory (to save scan results) and the `.cache` directory (to persist 7-day registry lookups):
```bash
# Ensure directories exist on host before mounting
mkdir -p output .cache

# Run interactively
docker run -it --rm -v $(pwd)/output:/app/output -v $(pwd)/.cache:/app/.cache module-finder
```

### 4. Providing Local Input Files to the Container
Because Docker runs in an isolated filesystem, if you use input files (Mode 2: Alive Subdomains, Mode 3: Target URLs, or Mode 4: Domain List):

1. **Copy your file** (e.g. `targets.txt`) into your host's `./output/` directory (so it is located at `$(pwd)/output/targets.txt`).
2. The file is mapped inside the container at **`/app/output/targets.txt`**.
3. In the CLI prompt, enter:
   ```text
   /app/output/targets.txt
   ```

---

## Run with the ThreadScan app

The HTTP API (`uv run module-finder-api`) is what the ThreadScan backend talks
to. Full endpoint reference: [API.md](API.md) / [REQ_RES.md](REQ_RES.md).
Deployment checklist: [DEPLOY.md](DEPLOY.md). Capacity planning:
[INFRA.md](INFRA.md). Database: [DATABASE.md](DATABASE.md).

**Must run on Linux** — the API uses `os.setpgrp()`/`os.killpg()` to isolate
and cancel each scan's whole process tree, which don't exist on Windows. It
refuses to start (`Module Finder must run on Linux (Docker or WSL)`) on any
other `os.name`. On Windows, run it inside **WSL** (a Kali or Debian
distribution with the prerequisites from Method A, or just run the Docker
image) — never natively.

**Port:** the API listens on **8001** by default, specifically so it doesn't
collide with a ThreadScan backend that listens on 8000 on the same host.
Override with `MODULE_FINDER_API_PORT` if you need something else.

**1. Start the scanner**
```bash
cp .env.example .env
# Edit .env: set MODULE_FINDER_API_KEY to a generated secret (see the comment
# in .env.example for the command). Leave MODULE_FINDER_API_PORT at 8001
# unless ThreadScan's backend is configured for a different SCANNER_URL.
uv run module-finder-api
# or, from WSL, inside the project's venv the same way, or via Docker:
#   docker run --rm -p 8001:8001 --env-file .env \
#     -v "$(pwd)/output:/app/output" -v "$(pwd)/.cache:/app/.cache" \
#     module-finder module-finder-api
```

**Database.** Without `MODULE_FINDER_DATABASE_URL` the scanner uses a local
SQLite file (`output/scanner.db`), which is fine for trying it out. For a real
deployment, use its own Supabase project: run the one-time setup SQL in
[DEPLOY.md](DEPLOY.md) §11 (a `module_finder` role and a `scanner` schema), then
set `MODULE_FINDER_DATABASE_URL` in `.env` to that project's pooler URL. The
tables are created on first start. Everything about the database (tables,
connections, schema changes, troubleshooting) is in [DATABASE.md](DATABASE.md).

**2. Point the ThreadScan backend at it.** In the backend's own `.env`, set:
```
SCANNER_URL=http://127.0.0.1:8001
SCANNER_API_KEY=<the same value as MODULE_FINDER_API_KEY above>
```
These two keys must match exactly, or every backend request gets `401`.

**3. Verify the two sides can talk:**
```bash
curl -H "X-API-Key: $MODULE_FINDER_API_KEY" http://127.0.0.1:8001/health
```
`{"ok": true, ...}` means the scanner is reachable and authenticated. If the
ThreadScan console's **New scan** / **Ongoing scans** flow can't reach the
scanner, check this first — most integration issues are a port or key
mismatch here, not the scan pipeline itself.

---

## Operational Modes

When you launch `module-finder`, select from 4 operational workflows:

1. **Mode 1: Full Target (Domain)**
   - Enter a root domain (e.g. `example.com`).
   - Runs: Subdomain Enumeration (`subfinder`) $\rightarrow$ Alive Host Checking (`httpx-toolkit` with soft-404 SPA probe) $\rightarrow$ Crawling (`katana`) $\rightarrow$ Parallel AST Parsing $\rightarrow$ Phase 5 Registry Enrichment & OSV.dev Correlation.
2. **Mode 2: Live Hosts (Alive Subdomains)**
   - Provide a text file containing alive URLs/subdomains.
   - Skips subdomain discovery and begins crawling and manifest checking immediately.
3. **Mode 3: Direct Parse (Paths)**
   - Provide a text file containing direct URLs (`.js`, `.php`, `.py`, `.java`, manifests, `.har`, etc.).
   - Skips all recon phases and proceeds straight to the parallel AST parsers and registry enrichment.
4. **Mode 4: Domain List**
   - Provide a text file containing multiple domains.
   - The scanner loops through each domain, running isolated scans and generating separate subfolders in `output/<domain>/`.

---

## Output Architecture

Each scan writes artifacts to `output/<target_domain>/`:
- **`scan_result.json`**: Grouped structured JSON report containing dependencies, classification, evidence, source endpoint(s), risk metadata, and vulnerabilities.
- **`scan_result.jsonl`**: Raw JSONL dependency stream generated by parsers and enriched by Phase 5.
- **`failures.jsonl`**: Failed downloads or parse tasks, with URL, HTTP status when available, error, retry count, and download/parse status. Successful tasks are omitted.
- **`private.jsonl`**: Incremental private findings in `endpoint | package-name` format. Confirmed findings are flushed during enrichment so partial results remain available if a scan stops.
- **`private.json`**: Final structured list of private findings, each with `endpoint` and `package` fields.
- **`public_packages.json`**: Normalized public-package report.
- **`subdomains.txt`**, **`alive.txt`**, **`paths.txt`**: Raw recon endpoints and discovered manifest links.

### Evidence and Source Endpoints

Each dependency keeps evidence labels describing how it was found. Examples
include `IMPORT`, `DYNAMIC_IMPORT`, `REQUIRE`, `NODE_MODULES`, and `SOURCE_MAP`,
as well as manifest-specific labels. `sourceEndpoint` identifies the exact
resource that yielded the observation. When duplicate hits are combined,
`sourceEndpoints` retains the distinct contributing resources.

Python discovery supports `.py`, `requirements.txt`, `pyproject.toml`, `Pipfile`,
`Pipfile.lock`, `poetry.lock`, `environment.yml`, and `environment.yaml`.
Requirements extras (for example `requests[security]`) are attributed to the
base package name. HAR files are parsed for package references found in request
URLs and response content.

---

## Running Test Suites

### 1. Run Core & Service Unit Tests (Local)
```bash
uv run pytest tests/core/ tests/services/ -v
```

### 2. Run Pipeline Integration Tests (Local)
```bash
uv run pytest tests/integration/test_pipeline_integration.py -v
```

### 3. Run Brutal Chaos, Fuzzing & Process Leak Tests (Local)
```bash
uv run pytest tests/integration/test_brutal.py -v
```

### 4. Run Live Internet Tests (Optional)
```bash
uv run pytest tests/integration/test_live_internet.py -v
```

### 5. Run the Database Tests Against Postgres (Optional)
The repository tests always run on SQLite. To run the same tests against
Postgres too, point them at a throwaway database (each test uses its own
temporary schema and drops it afterwards):
```bash
MODULE_FINDER_TEST_POSTGRES_URL='postgresql+psycopg://user:pass@localhost:5432/scratch' \
  uv run pytest tests/core/test_repository.py -v
```
Don't point it at your production database. Run this before deploying any
change to `src/backend/database/`; SQLite alone won't catch
Postgres-specific bugs.

### 6. Run the Full Test Suite Locally
```bash
uv run pytest tests/ -v
```
This includes long-running stress tests and optional live-network tests.

### 7. Run Entire Test Suite Inside Docker
```bash
docker run --rm module-finder pytest tests/ \
  --ignore=tests/integration/test_docker.py \
  --ignore=tests/integration/test_live_internet.py -v
```
The Docker image includes the runtime dependencies for the parser services.
