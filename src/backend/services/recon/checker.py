import subprocess
from utils.logger import get_logger

log = get_logger()

# Standard Manifests & WordPress Wordlist
CHECK_PATHS = [
    "package.json", "package-lock.json",
    "composer.json", "composer.lock",               # PHP
    "requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml", # Python
    "Gemfile", "Gemfile.lock",                      # Ruby
    "pom.xml", "build.gradle", "build.gradle.kts",  # Java
    "wp-includes/version.php",                      # WordPress core
    "wp-content/plugins/akismet/readme.txt",
    "wp-content/plugins/contact-form-7/readme.txt",
    "wp-content/plugins/woocommerce/readme.txt",
    "wp-content/plugins/wordpress-seo/readme.txt",
    "wp-content/plugins/elementor/readme.txt",
    "wp-content/themes/twentytwentythree/style.css",
    "wp-content/themes/twentytwentytwo/style.css"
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

    # Use list-form Popen (no shell=True) to prevent shell injection via file paths
    process = subprocess.Popen(
        ["httpx-toolkit", "-l", alive_file, "-path", paths,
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

    if not aborted:
        log.info(f"Checking Root Files... (Found: {found}) - Done!")
