import subprocess
from utils.logger import get_logger

log = get_logger()


def find_alive_subdomains(domain, output_file, config):
    """Run subfinder piped to httpx to get alive subdomains.

    Uses two separate Popen objects (no shell=True) to eliminate shell injection
    risk from the domain argument.
    """
    log.info(f"Targeting: {domain}")

    sub_t = config.get("subfinder", {}).get("threads", 10)
    http_t = config.get("httpx", {}).get("threads", 50)

    # Two-process pipe without shell=True prevents shell injection via domain
    subfinder_proc = subprocess.Popen(
        ["subfinder", "-d", domain, "-silent", "-t", str(sub_t)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    httpx_proc = subprocess.Popen(
        ["httpx-toolkit", "-silent", "-t", str(http_t), "-timeout", "10"],
        stdin=subfinder_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    # Allow subfinder to receive SIGPIPE if httpx exits early
    subfinder_proc.stdout.close()

    unique_subs = set()
    count = 0
    aborted = False
    log.info("Finding subdomains...")
    try:
        for line in httpx_proc.stdout:
            sub_str = line.strip()
            if sub_str and sub_str not in unique_subs:
                unique_subs.add(sub_str)
                count += 1
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Subdomain Enumeration...")
        aborted = True
        subfinder_proc.terminate()
        httpx_proc.terminate()

    # Wait for both processes with a timeout to prevent pipe-buffer deadlock
    for proc in [httpx_proc, subfinder_proc]:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    if not aborted:
        log.info(f"Finding subdomains... (Found: {count}) - Done!")

    if count == 0:
        return 0

    with open(output_file, "w") as f:
        for s in sorted(unique_subs):
            f.write(s + "\n")
    log.info(f"Alive subdomains saved to {output_file}")
    return count


def enumerate_paths(path, output_file, config):
    """Run katana on alive subdomains to find paths."""
    log.info(f"Targeting list: {path}")

    kat_c = config.get("katana", {}).get("concurrency", 10)
    kat_p = config.get("katana", {}).get("parallelism", 5)
    kat_d = config.get("katana", {}).get("depth", 3)

    # List-form Popen prevents shell injection; path is a generated file path, not user input
    process = subprocess.Popen(
        ["katana", "-list", path, "-silent", "-c", str(kat_c), "-p", str(kat_p), "-d", str(kat_d)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )

    unique_paths = set()
    count = 0
    aborted = False
    log.info("Finding paths...")
    try:
        for line in process.stdout:
            path_str = line.strip()
            if path_str and path_str not in unique_paths:
                unique_paths.add(path_str)
                count += 1
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Path Enumeration...")
        aborted = True
        process.terminate()

    # Wait with a timeout to prevent deadlock if katana filled the pipe buffer before terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()

    if not aborted:
        log.info(f"Finding paths... (Found: {count}) - Done!")

    if count == 0:
        return 0

    with open(output_file, "w") as f:
        for p in sorted(unique_paths):
            f.write(p + "\n")
    log.info(f"Paths saved to {output_file}")
    return count