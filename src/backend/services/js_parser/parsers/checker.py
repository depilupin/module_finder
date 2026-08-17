import os
import subprocess
import time
import json

from src.backend.services.js_parser.parsers.json_map_parser import (
    extract_dependencies_from_package_json,
    extract_dependencies_from_package_lock_json
)
from utils.logger import get_logger
from src.backend.core.config import load_config

log = get_logger()

# Files to check on each subdomain
CHECK_PATHS = [
    "package.json",
    "package-lock.json",
]

def file_checker(alive_file, result_file, parsers):
    """
    Reads alive subdomains and checks for package.json, package-lock.json
    at each subdomain root using httpx-toolkit.
    Sends 200 OK responses to their respective parsers.
    """
    total_subdomains = 0
    with open(alive_file, "r") as f:
        for line in f:
            if line.strip(): total_subdomains += 1
            
    total_tasks = total_subdomains * len(CHECK_PATHS)
    log.info(f"Checking {total_tasks} URLs for exposed files...")

    paths = ",".join(["/" + p for p in CHECK_PATHS])
    
    config = load_config()
    chk_t = config.get("checker", {}).get("threads", 50)
    chk_timeout = config.get("checker", {}).get("timeout", 10)
    
    # Run httpx-toolkit as a fast, async subprocess to bypass Python DNS deadlocks
    command = f"httpx-toolkit -l {alive_file} -path {paths} -mc 200 -silent -t {chk_t} -timeout {chk_timeout} -fr"
    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    found = []
    log.info("Checking Root Files...")
    aborted = False
    
    try:
        for line in process.stdout:
            url = line.strip()
            if not url: continue
            
            # Figure out which file it matched
            ftype = None
            if url.endswith("/package.json"): ftype = "package.json"
            elif url.endswith("/package-lock.json"): ftype = "package-lock.json"
            else:
                for p in CHECK_PATHS:
                    if p in url:
                        ftype = p
                        break
            
            if ftype:
                found.append((url, ftype))
                pass
                
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Phase 3...")
        aborted = True
        process.terminate()

    process.wait()
    if not aborted:
        log.info(f"Checking Root Files... (Found: {len(found)}) - Done!")

    # Send found URLs to their respective parsers
    for url, ftype in found:
        parser_fn = parsers.get(ftype)
        if parser_fn:
            try:
                parser_fn(url, result_file)
            except Exception as e:
                log.error(f"Parser error for {url}: {e}")
