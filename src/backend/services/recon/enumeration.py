import subprocess
import re
import json
from utils.logger import get_logger
from src.backend.core.config import load_config

log = get_logger()


def find_alive_subdomains(domain, output_file):
    """Run subfinder and pipe to httpx to get alive subdomains."""
    log.info(f"Targeting: {domain}")

    config = load_config()
    sub_t = config.get("subfinder", {}).get("threads", 10)
    http_t = config.get("httpx", {}).get("threads", 50)
    command = f"subfinder -d {domain} -silent -t {sub_t} | httpx-toolkit -silent -t {http_t} -timeout 10"
    
    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    
    unique_subs = set()
    count = 0
    aborted = False
    log.info("Finding subdomains...")
    try:
        for line in process.stdout:
            sub_str = line.strip()
            if sub_str:
                if sub_str not in unique_subs:
                    unique_subs.add(sub_str)
                    count += 1
                    pass
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Subdomain Enumeration...")
        aborted = True
        process.terminate()
                
    process.wait()
    if not aborted:
        log.info(f"Finding subdomains... (Found: {count}) - Done!")
    
    if count == 0:
        return 0

    with open(output_file, "w") as f:
        for s in sorted(unique_subs):
            f.write(s + "\n")
    log.info(f"Alive subdomains saved to {output_file}")
    return count


def enumerate_paths(path, output_file):
    """Run katana on alive subdomains to find paths."""
    log.info(f"Targeting list: {path}")

    config = load_config()
    kat_c = config.get("katana", {}).get("concurrency", 10)
    kat_p = config.get("katana", {}).get("parallelism", 10)
    kat_d = config.get("katana", {}).get("depth", 3)
    command = f"katana -list {path} -silent -c {kat_c} -p {kat_p} -d {kat_d}"
    
    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    
    unique_paths = set()
    count = 0
    aborted = False
    log.info("Finding paths...")
    try:
        for line in process.stdout:
            path_str = line.strip()
            if path_str:
                if path_str not in unique_paths:
                    unique_paths.add(path_str)
                    count += 1
                    pass
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Path Enumeration...")
        aborted = True
        process.terminate()
                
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