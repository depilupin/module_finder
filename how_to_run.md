# Setup & Execution Steps

Follow these steps to set up and run the Module Finder v2.5 system.

---

## Method A: Local Setup & Running (No Docker)

### 1. Prerequisites
Ensure you have the following installed on your system:
* **Python** (version 3.13+)
* **uv** (Python package manager)
* **Node.js** (version 18+)
* **PHP** (version 8.1+) & **Composer**
* **Java JDK** (version 17+)
* Recon tools in `$PATH`: **subfinder**, **httpx-toolkit**, **katana**

### 2. Setup Dependencies
Run these commands in the root of the project:
```bash
# Install Python dependencies and set up venv
uv sync

# Install Node.js AST parser modules
cd src/backend/services/js_parser && npm install && cd -

# Install PHP AST parser dependencies
cd src/backend/services/php_parser && composer install --no-dev --optimize-autoloader && cd -
```

### 3. Run the CLI
Start the interactive scan console:
```bash
uv run module-finder
```

---

## Method B: Containerized Setup & Running (With Docker)

### 1. Prerequisites
Ensure you have **Docker** and **sudo** access (if socket permissions are required).

### 2. Build the Container
```bash
# Build the Docker image (pre-compiles daemons and caches dependencies)
docker build -t module-finder .
```

### 3. Run the CLI
```bash
# First, ensure the output directory exists on the host so Docker maps it successfully
mkdir -p output

# Mounts output folder on host to capture results
docker run -it --rm -v $(pwd)/output:/app/output module-finder
```

### 4. Feeding Local Files (like domains.txt) to the Container
Because the container runs in an isolated filesystem, it cannot read files directly from the host. If you are using local files as inputs (Mode 4: Domains list, Mode 2: Alive subdomains file, or Mode 3: Target URLs file):

1. **Place the file** (e.g. `domains.txt`) inside your host's **`output/`** directory (so it is at `$(pwd)/output/domains.txt`).
2. The file is instantly mapped inside the container at **`/app/output/domains.txt`**.
3. In the CLI prompt, enter this container-relative path:
   ```text
   /app/output/domains.txt
   ```

---

## Running the Test Suites

### 1. Run Offline & Service Unit Tests (Local)
```bash
uv run pytest tests/ --ignore=tests/integration/test_live_internet.py --ignore=tests/integration/test_docker.py -v
```

### 2. Run Brutal Chaos & Stress Tests (Local)
```bash
uv run pytest tests/integration/test_brutal.py -v
```

### 3. Run Docker Integration Tests (Local)
```bash
# Authenticate sudo first
sudo -v
uv run pytest tests/integration/test_docker.py -v
```

### 4. Run Tests Inside Container
```bash
docker run --rm module-finder pytest tests/ --ignore=tests/integration/test_live_internet.py --ignore=tests/integration/test_docker.py -v
```
