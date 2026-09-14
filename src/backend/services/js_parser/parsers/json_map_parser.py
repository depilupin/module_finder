import json
from pathlib import Path
from utils.color import highlight
from utils.logger import get_logger
from utils.fetcher import in_memory_fetch

log = get_logger()


def extract_dependencies_from_package_json(package_json_url, output_file, tmp_dir, file_lock, timeout=30):
    package_data = in_memory_fetch(package_json_url, timeout=timeout, silent=True, as_json=True)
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

def extract_dependencies_from_package_lock_json(package_lock_url, output_file, tmp_dir, file_lock, timeout=30):
    lock_data = in_memory_fetch(package_lock_url, timeout=timeout, silent=True, as_json=True)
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
                    continue  # Skip the root project entry

                # Correctly handle scoped packages (e.g. "node_modules/@babel/core" → "@babel/core")
                # by splitting on the last "node_modules/" segment and checking for a @scope prefix.
                relative = pkg_path.split("node_modules/")[-1]
                parts = relative.split("/")
                if parts[0].startswith("@") and len(parts) > 1:
                    name = f"{parts[0]}/{parts[1]}"
                else:
                    name = parts[0]

                if not name or name in seen: continue
                seen.add(name)

                version = info.get("version", "")
                f.write(json.dumps({"type": "package_lock", "filename": fname, "dependency": name, "version": version}) + "\n")
    finally:
        if file_lock: file_lock.release()

TOP_SHORT_NPM_PACKAGES = {
    "ws", "qs", "ms", "co", "ip", "is", "me", "du", "rm", "cp", "mv",
    "got", "ora", "ejs", "del", "tar", "nan", "tap", "ava", "box", "pad",
    "rim", "uid", "zip", "xml", "csv", "dns", "url", "net", "tls", "ncp",
    "cpx", "cpy", "nyc", "sem", "env", "bus", "bar", "cli", "log", "arg",
    "run", "cmd", "dom", "css", "svg", "png", "jpg", "bin", "raw", "hex",
    "b64", "md5", "sha", "crc", "rsa", "jwt", "key", "ssh", "ssl", "tcp",
    "udp", "ftp", "sql", "orm", "api", "app", "dev", "doc", "lib", "src",
}


def extract_dependencies_from_js_map(js_map_url, output_file, tmp_dir, file_lock, timeout=30):
    js_map = in_memory_fetch(js_map_url, timeout=timeout, silent=True, as_json=True)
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
                    # Skip bundler shims and internal virtual paths
                    if src.startswith("webpack/") or "webpack-dev-server/" in src:
                        continue

                    parts = src.split("node_modules/")[-1].split("/")
                    # Skip virtual package managers / hidden dirs like .pnpm, .yarn, .cache
                    if parts[0].startswith("."):
                        continue

                    # handle scoped packages like @scope/package
                    if parts[0].startswith("@") and len(parts) > 1:
                        name = f"{parts[0]}/{parts[1]}"
                    else:
                        name = parts[0]

                    if not name:
                        continue

                    if len(name) <= 3 and name.lower() not in TOP_SHORT_NPM_PACKAGES:
                        continue

                    if name in seen: continue
                    seen.add(name)

                    f.write(json.dumps({"type": "map", "filename": js_map_url, "dependency": name, "version": ""}) + "\n")
    finally:
        if file_lock: file_lock.release()