import os
import uuid
import tempfile
import subprocess
from urllib.parse import urlparse
from utils.logger import get_logger
from utils import target_guard
from utils.proc_timeout import watchdog

log = get_logger()

# Standard Manifests & WordPress Wordlist (only files a Phase 4 parser understands)
CHECK_PATHS = [
    "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "yarn.lock", "pnpm-lock.yaml", "bun.lock", ".npmrc", "asset-manifest.json",
    "composer.json", "composer.lock",
    "requirements.txt", "requirements-dev.txt", "Pipfile", "Pipfile.lock", "pyproject.toml", "poetry.lock",
    "environment.yml", "environment.yaml",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "go.sum",
    "Cargo.toml", "Cargo.lock",
    "Gemfile", "Gemfile.lock",
    "packages.config", "packages.lock.json",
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


_DEFAULT_TOOL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _header_flags(config):
    flags = []
    seen_lower = set()
    headers = (config or {}).get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and k.strip() and v is not None:
                clean_k = k.strip().replace("\r", "").replace("\n", "")
                clean_v = str(v).replace("\r", "").replace("\n", "")
                seen_lower.add(clean_k.lower())
                flags.extend(["-H", f"{clean_k}: {clean_v}"])
    if "user-agent" not in seen_lower:
        flags.extend(["-H", f"User-Agent: {_DEFAULT_TOOL_UA}"])
    if "accept" not in seen_lower:
        flags.extend(["-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"])
    if "accept-language" not in seen_lower:
        flags.extend(["-H", "Accept-Language: en-US,en;q=0.9"])
    return flags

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
    """GET at most _PROBE_READ_BYTES of a URL using the shared Keep-Alive probe session,
    following up to 3 SSRF-validated redirects with a hard wall-clock deadline against tarpits."""
    import time
    from urllib.parse import urljoin
    from utils.fetcher import probe_session, _request_verify
    from utils.net_guard import net_guard
    if isinstance(timeout, (int, float)):
        req_timeout = (min(6.0, float(timeout)), max(float(timeout), 8.0))
        deadline = time.monotonic() + max(float(timeout) * 2.5, 15.0)
    else:
        req_timeout = timeout
        deadline = time.monotonic() + 18.0
    resp = None
    try:
        if not target_guard.is_allowed(url):
            return None, ""
        net_guard.wait_for_connection()
        current = url
        resp = probe_session.get(current, timeout=req_timeout, verify=_request_verify(), stream=True, allow_redirects=False)
        redirects = 0
        while resp.status_code in (301, 302, 303, 307, 308) and redirects < 3:
            if time.monotonic() > deadline:
                return None, ""
            loc = resp.headers.get("Location")
            if not loc:
                break
            resp.close()
            resp = None
            current = urljoin(current, loc)
            if not target_guard.is_allowed(current):
                return None, ""
            resp = probe_session.get(current, timeout=req_timeout, verify=_request_verify(), stream=True, allow_redirects=False)
            redirects += 1
        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=16384):
            if time.monotonic() > deadline:
                break
            if not chunk:
                continue
            remaining = _PROBE_READ_BYTES - total
            if len(chunk) >= remaining:
                chunks.append(chunk[:remaining])
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        return resp.status_code, raw.decode("utf-8", errors="replace")
    except Exception:
        return None, ""
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass


def _probe_catchall_hosts(origins, probe_token, threads, timeout, stop_event=None):
    """Probe manifest paths on SPA catch-all hosts concurrently across all (origin, path) pairs.

    Never hangs on ThreadPoolExecutor.__exit__ (uses shutdown(wait=False, cancel_futures=True)
    with a bounded overall wall-clock deadline).
    """
    import concurrent.futures

    workers = max(1, min(threads, 30))
    bases = [origin.rstrip("/") for origin in origins if origin and origin.strip()]
    if not bases:
        return []

    baselines = {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        def _get_base(base):
            if stop_event is not None and stop_event.is_set():
                return base, ""
            _, body = _fetch_prefix(base + probe_token, timeout)
            return base, body.strip()

        base_futs = {pool.submit(_get_base, b): b for b in bases}
        done_b, _ = concurrent.futures.wait(base_futs, timeout=max(20.0, len(bases) * 3.0))
        for fut in done_b:
            try:
                base, bl = fut.result()
                baselines[base] = bl
            except Exception:
                pass

        tasks = [(base, path) for base in bases for path in CHECK_PATHS]

        def _probe_pair(pair):
            if stop_event is not None and stop_event.is_set():
                return None
            base, path = pair
            url = f"{base}/{path}"
            status, body = _fetch_prefix(url, timeout)
            if status != 200 or not body.strip() or body.strip() == baselines.get(base, ""):
                return None
            if _plausible_content(path, body):
                return url
            return None

        pair_futs = [pool.submit(_probe_pair, t) for t in tasks]
        overall_cap = max(90.0, len(bases) * 25.0)
        done_p, not_done = concurrent.futures.wait(pair_futs, timeout=overall_cap)
        if not_done:
            log.warning(f"[Phase 3] SPA manifest probe reached {overall_cap:.0f}s cap; {len(not_done)} slow probe(s) skipped")
        hits = []
        for fut in done_p:
            try:
                hit = fut.result()
                if hit:
                    hits.append(hit)
            except Exception:
                pass
        return hits
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _write_guarded_copy(alive_file):
    """Write a copy of alive_file with any non-public host dropped. Returns the
    temp NamedTemporaryFile (caller must unlink its .name) or None if nothing
    was dropped (alive_file can be used as-is)."""
    kept, dropped = [], 0
    with open(alive_file, "r") as f:
        for line in f:
            host = line.strip()
            if not host:
                continue
            if target_guard.is_allowed(host):
                kept.append(host)
            else:
                dropped += 1
    if not dropped:
        return None
    log.info(f"Dropping {dropped} host(s) that don't resolve to a public address before manifest probing")
    tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_guarded_alive.txt")
    tmp.write("\n".join(kept) + ("\n" if kept else ""))
    tmp.close()
    return tmp


def find_root_files(alive_file, paths_file, config, on_count=None, write_lock=None, on_url=None, stop_event=None):
    """
    Reads alive subdomains and checks for common manifest files and
    WP paths at each subdomain root using httpx-toolkit.
    Appends any found URLs (200 OK) directly to the paths_file (and optional
    *on_url* streaming callback) for parsing in Phase 4.
    """
    guarded_file = _write_guarded_copy(alive_file)
    if guarded_file is not None:
        alive_file = guarded_file.name

    try:
        _find_root_files_guarded(alive_file, paths_file, config, on_count=on_count,
                                 write_lock=write_lock, on_url=on_url, stop_event=stop_event)
    finally:
        if guarded_file is not None:
            try:
                os.unlink(guarded_file.name)
            except OSError:
                pass


def _find_root_files_guarded(alive_file, paths_file, config, on_count=None, write_lock=None, on_url=None, stop_event=None):
    on_count = on_count or (lambda **kwargs: None)
    total_subdomains = 0
    with open(alive_file, "r") as f:
        for line in f:
            if line.strip(): total_subdomains += 1

    total_tasks = total_subdomains * len(CHECK_PATHS)
    log.info(f"Checking {total_tasks} URLs for exposed root files...")

    paths = ",".join(["/" + p for p in CHECK_PATHS])

    chk_t = config.get("checker", {}).get("threads", 50)
    chk_timeout = config.get("checker", {}).get("timeout", 6)
    probe_spa = config.get("checker", {}).get("probe_spa", True)
    httpx_timeout_hours = config.get("httpx", {}).get("timeout_hours", 2)

    target_alive_file = alive_file
    temp_filtered_file = None
    catchall_origins = []
    probe_token = f"/__mf_spa_probe_{uuid.uuid4().hex[:8]}__.json"

    header_flags = _header_flags(config)

    if probe_spa and total_subdomains > 0:
        # Pre-flight SPA Calibration Probe: send a probe to a guaranteed non-existent path
        try:
            spa_proc = subprocess.Popen(
                ["httpx-toolkit", "-l", alive_file, "-path", probe_token,
                 "-mc", "200", "-silent", "-t", str(chk_t), "-timeout", str(chk_timeout), "-retries", "1", "-fr",
                 *header_flags],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
            )
            spa_timer = watchdog(spa_proc, httpx_timeout_hours * 3600)
            spa_catchalls = set()
            try:
                for line in spa_proc.stdout:
                    line = line.strip()
                    if line:
                        parsed = urlparse(line)
                        if parsed.netloc:
                            spa_catchalls.add(parsed.netloc.lower())
            finally:
                spa_timer.cancel()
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

    def _emit_found(out_f, url):
        nonlocal found
        if write_lock is not None:
            with write_lock:
                out_f.write(url + "\n")
                out_f.flush()
        else:
            out_f.write(url + "\n")
        found += 1
        log.info(f"[Phase 3] Exposed root manifest/asset found (#{found}): {url}")
        if on_url is not None:
            on_url(url)
        on_count(files_found=found)

    try:
        with open(paths_file, "a", encoding="utf-8") as out_f:
            if os.path.getsize(target_alive_file) > 0:
                # Use list-form Popen (no shell=True) to prevent shell injection via file paths
                process = subprocess.Popen(
                    ["httpx-toolkit", "-l", target_alive_file, "-path", paths,
                     "-mc", "200", "-silent", "-t", str(chk_t), "-timeout", str(chk_timeout), "-retries", "1", "-fr",
                     *header_flags],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
                )
                main_timer = watchdog(process, httpx_timeout_hours * 3600)
                try:
                    for line in process.stdout:
                        if stop_event is not None and stop_event.is_set():
                            process.terminate()
                            break
                        url = line.strip()
                        if not url: continue
                        _emit_found(out_f, url)
                finally:
                    main_timer.cancel()
            if catchall_origins and not (stop_event is not None and stop_event.is_set()):
                log.info(f"[Phase 3] Probing {len(catchall_origins)} SPA catch-all origin(s) with content verification...")
                for url in _probe_catchall_hosts(catchall_origins, probe_token, chk_t, chk_timeout, stop_event=stop_event):
                    _emit_found(out_f, url)
                    log.info(f"[Phase 3] Verified root manifest on SPA host (#{found}): {url}")
                    on_count(files_found=found)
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
