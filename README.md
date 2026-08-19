# Module Finder v2.5 (Enterprise Edition)

**Module Finder v2** is a highly concurrent, zero-disk I/O recon and client-side dependency extraction framework. Developed exclusively for **Thread Security™**, it acts as an ultra-fast crawler and multi-language AST parser to discover exposed module dependencies, source maps, framework annotations, and root configuration files across distributed infrastructure.

Unlike traditional security scanners that download files to disk and parse them sequentially, Module Finder v2 leverages an asynchronous IPC pipeline, multi-language "hot" daemon pooling, and lossless chunking to analyze massive JavaScript bundles, PHP source files, Python scripts, Java files, and WordPress manifests in real-time, operating entirely in memory.

---

## ⚡ Core Architecture Details

### 1. Multi-Language Zero-Disk I/O Pipeline
The single biggest bottleneck in high-speed scanning is disk I/O latency. To eliminate this, Module Finder completely bypasses temporary files:
- **Base64 Payload Chunking**: Files downloaded by the Python backend are immediately encoded in Base64 and chunked into exact 1MB payloads.
- **Asynchronous IPC**: These payloads are piped directly over `stdin` into background daemon processes.
- **Memory-Safe Execution**: The daemons buffer these chunks natively in memory, decode them back to UTF-8 losslessly, parse the AST, and return extracted dependencies via `stdout` without a single byte ever touching the physical disk.

### 2. Hot Daemon Pooling
Spawning a new interpreter process (Node, Python, PHP, Java) for every discovered file incurs massive initialization overhead.
- Module Finder implements a **Hot Daemon Pool** (scalable via configuration).
- These engines are spawned once at startup and run indefinitely in the background.
- A thread-safe Python `Queue` (the `IPCPool` class) manages the checkout, lease, and recovery of these daemons.

### 3. Chaos Shield (Self-Healing Reliability)
AST parsers are susceptible to crashes, segmentation faults (e.g., LibCST segfaults on 10,000+ nested parentheses), or memory leaks under fuzzed inputs.
- The pool manager continuously monitors daemon health during execution using active process polling (`proc.poll()`).
- If a daemon terminates unexpectedly (such as from a SIGKILL, segfault, or syntax panic), the engine intercepts the exit, discards the dead slot, and automatically spawns a fresh replacement daemon without leaking resources or interrupting the pipeline.

### 4. Selective Parser Scaling
Users can run specific extractors depending on their target landscape.
- Configurable directly from the **TUI Prompts** or in `config.json` via the `extractor.enabled_services` option (e.g. `["php", "python"]` to skip JavaScript).
- Skipped URLs are filtered during routing, preventing unneeded daemons from spawning.

---

## 📊 Capabilities & Target Matrix

| Language/Target | Hot Daemon Parser | Supported Manifests & File Types |
| :--- | :--- | :--- |
| **JavaScript / Node** | Meriyah ES6 parser (Node.js) | `package.json`, `package-lock.json`, `.js` (ESM/CJS), `.js.map`, inline HTML script tags |
| **PHP** | `nikic/php-parser` daemon (PHP) | `composer.json`, `composer.lock`, `.php` (namespaces, `use`, `require`, `include`) |
| **Python** | LibCST concrete tree parser (Python) | `requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `.py` (imports, futures) |
| **Java** | `javaparser` engine daemon (Java) | `pom.xml` (Maven), `build.gradle`, `build.gradle.kts`, `.java` (framework annotations, imports) |
| **WordPress** | Regex WP-Specific Routing | `wp-includes/version.php` (Core), plugin `readme.txt`, theme `style.css` |

---

## ⚙️ Prerequisites

The framework requires **Python 3.13+**, **Node.js**, **PHP**, **Java (javac)**, and several Go-based recon tools to be available in your system `$PATH`:

- **uv** (Python package manager — replaces pip/venv)
- **Node.js** ≥ 18 (for the Meriyah AST pool)
- **PHP** ≥ 8.1 (for the PHP parser pool)
- **Java JDK** ≥ 17 (for compiling/running the Java parser daemon)
- **subfinder** (Subdomain enumeration)
- **httpx-toolkit** (Alive host checking)
- **katana** (Web crawling and spidering)

---

## 📦 Installation

```bash
# 1. Clone the repository
git clone <repo-url> && cd module_finder

# 2. Sync all Python dependencies
uv sync

# 3. Compile the Java AST Daemon and pull PHP dependencies
#    (These run automatically on first execution, but can be pre-built)
cd src/backend/services/js_parser && npm install && cd -
cd src/backend/services/php_parser && composer install && cd -
```

---

## 🚀 Usage

### Option A — Local TUI execution (using uv)

```bash
uv run module-finder
```

### Option B — Docker container execution (Zero local dependencies)

For extreme portability and zero system-level installation of PHP, Java JDK, Node.js, subfinder, httpx, and katana, you can build and run using Docker:

```bash
# 1. Build the Docker image (pre-caches dependencies and pre-compiles daemons)
docker build -t module-finder .

# 2. Run the TUI interactively (binds the output directory to persist results)
docker run -it --rm -v $(pwd)/output:/app/output module-finder

# 3. Or run the test suites directly inside the containerized environment
docker run --rm module-finder pytest tests/ --ignore=tests/test_live_internet.py -v
```

### Operational Modes

1. **Full Target (Domain)**
   Provide a root domain. The engine runs the full pipeline: Subdomain enumeration (`subfinder`) ──> Alive check (`httpx`) ──> Crawl (`katana`) ──> AST Parsing.
2. **Live Hosts (Alive Subdomains)**
   Provide a text file containing alive subdomains. Skips subdomain enumeration and jumps straight to crawling.
3. **Direct Parse (Paths)**
   Provide a text file containing direct URLs (JS, PHP, Py, Java, XML). Skips all recon and immediately begins the AST/manifest parsing pipeline.
4. **Domain List**
   Provide a text file containing multiple root domains. The engine loops through each, isolates outputs, and generates individual report directories.

---

## 🧪 Testing

We maintain a rigorous test suite of **178 tests** covering unit logic, concurrent file locks, full integration routing, live HTTP downloads, and chaotic failure modes.

Run the offline unit and integration tests:
```bash
uv run pytest tests/ --ignore=tests/test_live_internet.py -v
```

Run the brutal chaos, fuzzer, and process leak tests:
```bash
uv run pytest tests/test_brutal.py -v
```

Run all tests including live network integration:
```bash
uv run pytest tests/ -v
```

---

> **Confidentiality Notice:** 
> *This software is a proprietary and confidential official product of Thread Security™. Licensed for internal enterprise usage. Reverse engineering or unauthorized distribution is strictly prohibited under the Intellectual Property Agreement (Section 4).*
