import os
import uuid
import tempfile
import subprocess
from urllib.parse import urlparse
from utils.logger import get_logger

log = get_logger()

# Standard Manifests & WordPress Wordlist (only files a Phase 4 parser understands)
CHECK_PATHS = [
    "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "composer.json", "composer.lock",
    "requirements.txt", "requirements-dev.txt", "Pipfile", "Pipfile.lock", "pyproject.toml", "poetry.lock",
    "environment.yml", "environment.yaml",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "wp-includes/version.php",
    "wp-content/plugins/akismet/readme.txt",
    "wp-content/plugins/contact-form-7/readme.txt",
    "wp-content/plugins/woocommerce/readme.txt",
    "wp-content/plugins/wordpress-seo/readme.txt",
    "wp-content/plugins/elementor/readme.txt",
    "wp-content/themes/twentytwentythree/style.css",
    "wp-content/themes/twentytwentytwo/style.css",
    "main.js", "main.mjs", "main.cjs", "app.js", "app.mjs", "app.cjs",
    "runtime.js", "vendor.js", "bundle.js", "chunk.js"
]

_PROBE_READ_BYTES = 64 * 1024


def _host_of(value):
    value = value.strip()
    return (urlparse(value).netloc if "://" in value else value.split("/", 1)[0]).lower()


def _plausible_content(path, body):
    """Cheap content check so catch-all HTML pages are not mistaken for manifests."""
    head = body.lstrip()[:2048]
    lowered = head.lower()
    is_html = lowered.startswith(("<!doctype", "<html")) or "<head" in lowered or "<body" in lowered
    if path.endswith(".json"):
        return head.startswith(("{", "["))
    if path.endswith("pom.xml"):
        return "<project" in lowered
    if path.endswith("style.css"):
        return "theme name" in lowered
    if path.endswith("version.php"):
        return not is_html
    return not is_html


def _fetch_prefix(url, timeout):
    """GET at most _PROBE_READ_BYTES of a URL. Returns (status, text) or (None, '')."""
    from utils.fetcher import session, _request_verify
    from utils.net_guard import net_guard
    try:
        net_guard.wait_for_connection()
        with session.get(url, timeout=timeout, verify=_request_verify(), stream=True, allow_redirects=False) as resp:
            raw = resp.raw.read(_PROBE_READ_BYTES, decode_content=True) or b""
            return resp.status_code, raw.decode("utf-8", errors="replace")
    except Exception:
        return None, ""


def _probe_catchall_hosts(origins, probe_token, threads, timeout):
    """Probe manifest paths on SPA catch-all hosts, keeping only real files.

    A catch-all host answers 200 for every path, so a hit only counts when the
    body differs from the catch-all response and looks like the expected file.
    """
    import concurrent.futures

    def _probe_origin(origin):
        base = origin.rstrip("/")
        _, baseline = _fetch_prefix(base + probe_token, timeout)
        baseline = baseline.strip()
        hits = []
        for path in CHECK_PATHS:
            url = f"{base}/{path}"
            status, body = _fetch_prefix(url, timeout)
            if status != 200 or not body.strip() or body.strip() == baseline:
                continue
            if _plausible_content(path, body):
                hits.append(url)
        return hits

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 20))) as pool:
        for hits in pool.map(_probe_origin, origins):
            found.extend(hits)
    return found


def find_root_files(alive_file, paths_file, config):
    """
    Reads alive subdomains and checks for common manifest files and
    WP paths at each subdomain root using httpx-toolkit.
    Appends any found URLs (200 OK) directly to the paths_file for parsing in Phase 4.
    """
    total_subdomains = 0
    with open(alive_file, "r") as f:
        for line in f:
            if line.strip(): total_subdomains += 1

    total_tasks = total_subdomains * len(CHECK_PATHS)
    log.info(f"Checking {total_tasks} URLs for exposed root files...")

    paths = ",".join(["/" + p for p in CHECK_PATHS])

    chk_t = config.get("checker", {}).get("threads", 50)
    chk_timeout = config.get("checker", {}).get("timeout", 10)
    probe_spa = config.get("checker", {}).get("probe_spa", True)

    target_alive_file = alive_file
    temp_filtered_file = None
    catchall_origins = []
    probe_token = f"/__mf_spa_probe_{uuid.uuid4().hex[:8]}__.json"

    if probe_spa and total_subdomains > 0:
        # Pre-flight SPA Calibration Probe: send a probe to a guaranteed non-existent path
        try:
            spa_proc = subprocess.Popen(
                ["httpx-toolkit", "-l", alive_file, "-path", probe_token,
                 "-mc", "200", "-silent", "-t", str(chk_t), "-timeout", str(chk_timeout), "-fr"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
            )
            spa_catchalls = set()
            for line in spa_proc.stdout:
                line = line.strip()
                if line:
                    parsed = urlparse(line)
                    if parsed.netloc:
                        spa_catchalls.add(parsed.netloc.lower())
            spa_proc.wait(timeout=10)

            if spa_catchalls:
                log.info(f"{len(spa_catchalls)} SPA catch-all hosts will be probed with content verification")
                temp_filtered_file = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_alive.txt")
                with open(alive_file, "r") as f:
                    for line in f:
                        sub = line.strip()
                        if not sub: continue
                        if _host_of(sub) in spa_catchalls:
                            catchall_origins.append(sub if "://" in sub else f"https://{sub}")
                        else:
                            temp_filtered_file.write(sub + "\n")
                temp_filtered_file.close()
                target_alive_file = temp_filtered_file.name
        except Exception as e:
            log.debug(f"SPA probe failed or skipped: {e}")

    found = 0
    log.info("Checking Root Files...")
    aborted = False
    process = None

    try:
        with open(paths_file, "a") as out_f:
            if os.path.getsize(target_alive_file) > 0:
                # Use list-form Popen (no shell=True) to prevent shell injection via file paths
                process = subprocess.Popen(
                    ["httpx-toolkit", "-l", target_alive_file, "-path", paths,
                     "-mc", "200", "-silent", "-t", str(chk_t), "-timeout", str(chk_timeout), "-fr"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
                )
                for line in process.stdout:
                    url = line.strip()
                    if not url: continue
                    # We found a root file, append it to paths_file for Phase 4
                    out_f.write(url + "\n")
                    found += 1
            if catchall_origins:
                for url in _probe_catchall_hosts(catchall_origins, probe_token, chk_t, chk_timeout):
                    out_f.write(url + "\n")
                    found += 1
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Phase 3...")
        aborted = True
        if process is not None:
            process.terminate()
    finally:
        # Wait with a timeout to prevent deadlock
        if process is not None:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if temp_filtered_file and os.path.exists(temp_filtered_file.name):
            try:
                os.unlink(temp_filtered_file.name)
            except Exception:
                pass

    if not aborted:
        log.info(f"Checking Root Files... (Found: {found}) - Done!")
