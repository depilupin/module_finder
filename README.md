# Module Finder v2.5 (Enterprise Edition)

**Module Finder v2** is a highly concurrent, zero-disk I/O recon and client-side dependency extraction framework. Developed exclusively for **Thread Security™**, it acts as an ultra-fast crawler and JavaScript AST parser to discover exposed module dependencies, source maps, and root configuration files across distributed infrastructure. 

Unlike traditional security scanners that download files to disk and parse them sequentially, Module Finder v2 leverages an asynchronous IPC pipeline, "hot" daemon pooling, and lossless chunking to analyze massive JavaScript bundles in real-time, operating entirely in memory.

---

## ⚡ Core Architecture Details

### 1. Zero-Disk I/O Pipeline
The single biggest bottleneck in high-speed scanning is disk I/O latency. To eliminate this, Module Finder completely bypasses temporary files:
- **Base64 Payload Chunking**: Files downloaded by the Python backend are immediately encoded in Base64 and chunked into exact 1MB payloads.
- **Asynchronous IPC**: These payloads are piped directly over `stdin` into background Node.js processes.
- **Memory-Safe Execution**: The Node.js daemons buffer these chunks natively in memory, decode them back to UTF-8 losslessly, parse the AST, and clear their garbage collectors without a single byte ever touching the physical disk.

### 2. Node.js V8 Daemon Pooling
Spawning a new Node.js process for every discovered JavaScript file incurs a massive initialization overhead (~200ms per file). 
- Module Finder implements a **Hot Daemon Pool** (default: 15 persistent Node.js engines).
- These engines are spawned once at startup and run indefinitely in the background.
- A thread-safe Python `Queue` (the `NodePool` class) manages the checkout and release of these daemons.
- When a Python worker thread receives a JS file, it acquires a free daemon, streams the file via IPC, receives the parsed JSON dependencies via `stdout`, and releases the daemon back into the pool instantly.

### 3. Multi-Threaded Concurrency Model
The framework manages network blocking and asynchronous parsing using advanced Python concurrency:
- **Thread Pool Executor**: Bounded to 50 active worker threads to prevent socket exhaustion while maximizing network throughput.
- **Dynamic Task Queueing**: While the engine iterates over discovered files (`paths.txt`), any *new* dependencies discovered dynamically (e.g., hidden `.js.map` URLs found inside JS comments) are shoved into a `dynamic_tasks_queue`. 
- **Non-Blocking UI**: The main loop dynamically checks both the asynchronous file generator and the dynamic task queue concurrently, updating the `katana`/`rich` UI progress bar flawlessly without race conditions.

### 4. Advanced AST Parsing (Meriyah Engine)
To accurately extract NPM package dependencies from complex frontend bundles (Webpack, Vite, Rollup):
- The Node.js daemons utilize **Meriyah**, an ultra-fast JavaScript parser, to generate an Abstract Syntax Tree (AST).
- The AST is walked to identify `ImportDeclaration`, `CallExpression` (`require()`), and `AssignmentExpression` (`App.version = "1.0.0"`).
- **Graceful Degradation**: If Meriyah encounters malformed or mixed ESM/CommonJS syntax, the daemon gracefully falls back to a custom, high-speed Regex scanner.
- Internal path aliases (e.g. `import { x } from '@/components'`) are natively filtered to minimize the False Positive Rate (FPR).

---

## ⚙️ Prerequisites

The framework requires **Python 3.x**, **Node.js**, and several external Go-based recon tools to be installed and available in your system `$PATH`:

- [subfinder](https://github.com/projectdiscovery/subfinder) (Subdomain enumeration)
- [httpx-toolkit](https://github.com/projectdiscovery/httpx) (Alive host checking)
- [katana](https://github.com/projectdiscovery/katana) (Web crawling and spidering)

## 📦 Installation

1. Clone the repository to your local machine.
2. Install the necessary Node.js modules for the AST parser:
   ```bash
   npm install meriyah
   ```
3. Install the required Python backend dependencies:
   ```bash
   pip install rich requests urllib3
   ```

---

## 🛠️ Configuration

The engine's concurrency scaling, crawler depth, and network timeouts are globally controlled via `config.json`. 

```json
{
  "subfinder": {
    "_comment": "Phase 1: Subdomain enumeration.",
    "threads": 10
  },
  "httpx": {
    "_comment": "Phase 1: Verifying alive subdomains.",
    "threads": 50
  },
  "katana": {
    "_comment": "Phase 2: Spidering/Crawling for paths.",
    "concurrency": 10,
    "parallelism": 5,
    "depth": 3
  },
  "checker": {
    "_comment": "Phase 3: Root file discovery (package.json / package-lock.json).",
    "threads": 50,
    "timeout": 10
  },
  "extractor": {
    "_comment": "Phase 4: AST parsing network fetch limitations.",
    "network_timeout": 30
  }
}
```
*Note: If `config.json` is missing, the engine will automatically generate it with default safe parameters.*

---

## 🚀 Usage

Start the interactive terminal UI by running:
```bash
python3 -m modulefinder
```

You will be prompted to enter a **folder name** for your scan (e.g., `target_scan`). All results will be saved to `output/<folder_name>/scan_result.json`.

You can then select one of the **4 Operational Modes**:

1. **Full Target (Domain)**
   Provide a root domain. The engine will automatically run the full pipeline: `subfinder` → `httpx` → `katana` → `AST Parsing`.
2. **Live Hosts (Alive Subdomains)**
   Provide a text file containing alive subdomains (e.g., `https://sub.domain.com`). Skips DNS enumeration and jumps straight to spidering.
3. **Direct Parse (Paths)**
   Provide a text file containing direct URLs to JavaScript files. Skips all reconnaissance and immediately begins the IPC streaming pipeline.
4. **Domain List**
   Provide a text file containing multiple root domains (e.g. `domains.txt`). The engine will sequentially loop through each domain natively, execute the full pipeline, and isolate each domain's output into its own dedicated sub-folder (e.g. `output/lists/numer.ai/scan_result.json`).

---

## 🧠 Pipeline Execution Flow

1. **Phase 1 (Enumeration)**
   `subfinder` discovers subdomains and pipes them synchronously into `httpx-toolkit` to filter out dead hosts and verify HTTP/HTTPS connectivity.
2. **Phase 2 (Crawling)**
   `katana` explores the DOM of alive hosts, spidering up to a specified depth (default: 3) for internal JS files, dependencies, and linked APIs.
3. **Phase 3 (Root File Discovery)**
   An async python subprocess rapidly checks root directories for exposed `package.json` and `package-lock.json` files. If a target's WAF intercepts a 404 and serves an HTML page, the engine safely drops it.
4. **Phase 4 (Parallel AST Parsing)**
   All discovered paths are fed into the bounded thread pool executor. JavaScript files are chunked and streamed to the Node.js Daemons for deep AST traversal. Any newly discovered `.map` files are dynamically pushed back into the thread queue in real-time. Finally, the raw output is atomically written to a `.jsonl` file and compiled into a beautifully formatted `scan_result.json` matrix.

---

> **Confidentiality Notice:** 
> *This software is a proprietary and confidential official product of Thread Security™. Licensed for internal enterprise usage. Reverse engineering or unauthorized distribution is strictly prohibited under the Intellectual Property Agreement (Section 4).*
