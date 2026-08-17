import os
import json
import hashlib
from pathlib import Path
import requests
import shutil
import urllib3
import uuid

from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from utils.color import highlight
from src.backend.core.config import load_config
from utils.logger import get_logger

log = get_logger()


UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
session = requests.Session()
retry = Retry(connect=5, read=5, backoff_factor=1, status_forcelist=[ 500, 502, 503, 504 ])
adapter = HTTPAdapter(max_retries=retry, pool_connections=100, pool_maxsize=100)
session.mount('http://', adapter)
session.mount('https://', adapter)
session.headers.update(UA)

config = load_config()
NETWORK_TIMEOUT = config.get("extractor", {}).get("network_timeout", 30)

def in_memory_fetch(url: str, timeout: int = NETWORK_TIMEOUT, silent: bool = False) -> dict:
    if not url.startswith("http"):
        try:
            with open(url, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            if not silent: log.error(f"Failed to read local JSON '{highlight(url)}': {e}")
            return None

    try:
        response = session.get(url, timeout=timeout, verify=False)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.JSONDecodeError:
        if not silent: log.error(f"Invalid JSON in '{highlight(url)}'")
        return None
    except Exception as e:
        if not silent: log.warning(f"Failed to fetch '{highlight(url)}': {e}")
        return None


def extract_dependencies_from_package_json(package_json_url, output_file, tmp_dir, file_lock):
    package_data = in_memory_fetch(package_json_url, silent=True)
    if not package_data:
        return
    
    sections = [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
        "bundledDependencies",
        "bundleDependencies",
    ]
    fname = package_json_url

    seen = set()
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            for section in sections:
                deps = package_data.get(section)
                if not deps:
                    continue

                if isinstance(deps, dict):
                    for package, version in deps.items():
                        if package in seen: continue
                        seen.add(package)
                        f.write(json.dumps({"type": "package_json", "filename": fname, "dependency": package, "version": str(version)}) + "\n")

                elif isinstance(deps, list):  # bundledDependencies can be a list
                    for package in deps:
                        if package in seen: continue
                        seen.add(package)
                        f.write(json.dumps({"type": "package_json", "filename": fname, "dependency": package, "version": ""}) + "\n")
    finally:
        if file_lock: file_lock.release()

def extract_dependencies_from_package_lock_json(package_lock_url, output_file, tmp_dir, file_lock):
    lock_data = in_memory_fetch(package_lock_url, silent=True)
    if not lock_data:
        return

    fname = package_lock_url
    packages = lock_data.get("packages", {})

    seen = set()
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            for pkg_path, info in packages.items():
                if pkg_path == "":
                    continue  # Skip the root project

                name = pkg_path.split("/")[-1]
                if name in seen: continue
                seen.add(name)
                
                version = info.get("version", "")

                f.write(json.dumps({"type": "package_lock", "filename": fname, "dependency": name, "version": version}) + "\n")
    finally:
        if file_lock: file_lock.release()

def extract_dependencies_from_js_map(js_map_url, output_file, tmp_dir, file_lock):
    js_map = in_memory_fetch(js_map_url, silent=True)
    if not js_map:
        return

    sources = js_map.get("sources", [])

    seen = set()
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            for src in sources:
                # extract node_modules dependencies
                if "node_modules/" in src:
                    parts = src.split("node_modules/")[-1].split("/")
                    # handle scoped packages like @scope/package
                    if parts[0].startswith("@") and len(parts) > 1:
                        name = f"{parts[0]}/{parts[1]}"
                    else:
                        name = parts[0]

                    if len(name) <= 3:
                        continue
                    
                    if name in seen: continue
                    seen.add(name)

                    f.write(json.dumps({"type": "map", "filename": js_map_url, "dependency": name, "version": ""}) + "\n")
    finally:
        if file_lock: file_lock.release()