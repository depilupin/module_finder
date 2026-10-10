import os
import uuid
import tempfile
import subprocess
from urllib.parse import urlparse
from utils.logger import get_logger

log = get_logger()

# Standard Manifests & WordPress Wordlist
CHECK_PATHS = [
    "package.json", "package-lock.json",
    "composer.json", "composer.lock",
    "requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml", "poetry.lock",
    "environment.yml", "environment.yaml",
    "Gemfile", "Gemfile.lock",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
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

    if probe_spa and total_subdomains > 0:
        # Pre-flight SPA Calibration Probe: send a probe to a guaranteed non-existent path
        probe_token = f"/__mf_spa_probe_{uuid.uuid4().hex[:8]}__.json"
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
                        spa_catchalls.add(parsed.netloc)
            spa_proc.wait(timeout=10)

            if spa_catchalls:
                log.info(f"Excluding {len(spa_catchalls)} SPA catch-all subdomains from manifest scan")
                temp_filtered_file = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_alive.txt")
                with open(alive_file, "r") as f:
                    for line in f:
                        sub = line.strip()
                        if not sub: continue
                        host = urlparse(sub).netloc if "://" in sub else sub
                        if host not in spa_catchalls:
                            temp_filtered_file.write(sub + "\n")
                temp_filtered_file.close()
                target_alive_file = temp_filtered_file.name
        except Exception as e:
            log.debug(f"SPA probe failed or skipped: {e}")

    # Use list-form Popen (no shell=True) to prevent shell injection via file paths
    process = subprocess.Popen(
        ["httpx-toolkit", "-l", target_alive_file, "-path", paths,
         "-mc", "200", "-silent", "-t", str(chk_t), "-timeout", str(chk_timeout), "-fr"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )

    found = 0
    log.info("Checking Root Files...")
    aborted = False

    try:
        with open(paths_file, "a") as out_f:
            for line in process.stdout:
                url = line.strip()
                if not url: continue
                # We found a root file, append it to paths_file for Phase 4
                out_f.write(url + "\n")
                found += 1
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Phase 3...")
        aborted = True
        process.terminate()

    # Wait with a timeout to prevent deadlock
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    finally:
        if temp_filtered_file and os.path.exists(temp_filtered_file.name):
            try:
                os.unlink(temp_filtered_file.name)
            except Exception:
                pass

    if not aborted:
        log.info(f"Checking Root Files... (Found: {found}) - Done!")
