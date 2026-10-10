import json
import re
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
                        f.write(json.dumps({
                    "type": "package_json",
                    "filename": fname,
                    "sourceEndpoint": fname,
                    "dependency": package,
                    "version": str(version),
                    "versionSource": "manifest",
                    "confidence": 1.0,
                    "evidence": ["PACKAGE_JSON"],
                }) + "\n")

                elif isinstance(deps, list):  # bundledDependencies can be a list
                    for package in deps:
                        if package in seen: continue
                        seen.add(package)
                        f.write(json.dumps({
                            "type": "package_json", "filename": fname, "sourceEndpoint": fname,
                            "dependency": package, "version": "", "evidence": ["PACKAGE_JSON"],
                        }) + "\n")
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
                f.write(json.dumps({
                    "type": "package_lock",
                    "filename": fname,
                    "sourceEndpoint": fname,
                    "dependency": name,
                    "version": version,
                    "versionSource": "manifest",
                    "confidence": 1.0,
                    "evidence": ["PACKAGE_LOCK", "NODE_MODULES"],
                }) + "\n")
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


def _package_name_from_map_source(src):
    if not src or not isinstance(src, str):
        return None

    normalized = src.replace('\\', '/').strip()
    if not normalized:
        return None

    # Strip common URL and bundle prefixes while preserving relative paths.
    for prefix in ("webpack://./", "webpack:///", "webpack://", "file://", "https://", "http://"):
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
            break

    normalized = normalized.replace("%20", " ")
    if not normalized:
        return None

    # Many source maps include relative paths and nested package-manager wrappers.
    normalized = normalized.lstrip("./")
    normalized = normalized.replace("/./", "/")

    node_modules_index = normalized.rfind("node_modules/")
    if node_modules_index == -1:
        return None

    rest = normalized[node_modules_index + len("node_modules/"):]
    if rest.startswith(".pnpm/"):
        rest = rest[len(".pnpm/"):]
        if "/node_modules/" in rest:
            rest = rest.rsplit("/node_modules/", 1)[1]
    elif rest.startswith(".vite/"):
        rest = rest[len(".vite/"):]

    while rest.startswith(".") and "/" in rest:
        rest = rest.split("/", 1)[1]

    pieces = rest.strip("/").split("/")
    if not pieces or not pieces[0]:
        return None

    # Skip virtual, hidden, or internal package-manager paths.
    if pieces[0].startswith("."):
        return None

    if pieces[0].startswith("@") and len(pieces) > 1:
        name = f"{pieces[0]}/{pieces[1]}"
    else:
        name = pieces[0]

    if not name:
        return None

    if len(name) <= 3 and name.lower() not in TOP_SHORT_NPM_PACKAGES:
        return None

    return name


def _har_dependency_candidates(raw_value):
    """Yield likely package names found in HAR URLs and JS source text."""
    if not raw_value:
        return []

    candidates = set()
    text = str(raw_value).strip()
    if not text:
        return []

    if re.match(r"^https?://", text):
        sanitized = text.split("#", 1)[0].split("?", 1)[0]
        suffix = sanitized.split("//", 1)[1] if "//" in sanitized else sanitized
        if "/" in suffix:
            candidates.add(suffix.split("/", 1)[1])

    for pattern in [
        r"(?:from|import)\s+['\"]([^'\"]+)['\"]",
        r"require\(\s*['\"]([^'\"]+)['\"]\s*\)",
        r"(?:src|href|url)\s*[:=]\s*['\"]([^'\"]+)['\"]",
    ]:
        for match in re.findall(pattern, text, flags=re.IGNORECASE | re.DOTALL):
            if isinstance(match, tuple):
                match = match[0]
            candidates.add(match)

    for token in list(candidates):
        if token.startswith("http://") or token.startswith("https://"):
            candidates.discard(token)
            candidates.add(token)

    values = []
    for candidate in sorted(candidates):
        normalized = candidate.strip().strip('"\'')
        if not normalized or normalized.startswith("data:"):
            continue
        normalized = normalized.split("#", 1)[0].split("?", 1)[0]
        if not normalized:
            continue

        if normalized.startswith(("http://", "https://")):
            path = normalized.split("//", 1)[1].split("/", 1)[1] if "/" in normalized.split("//", 1)[1] else ""
            normalized = path
        else:
            normalized = normalized.lstrip("/")

        if not normalized:
            continue

        # Keep the most likely package-like segments in CDN/NPM-style URLs.
        for marker in ("/npm/", "npm/", "/node_modules/", "node_modules/", "/@"):
            if marker in normalized:
                normalized = normalized.split(marker, 1)[1]
                break
        if normalized.startswith("@"):
            parts = normalized.split("/")
            if len(parts) >= 2 and parts[0] and parts[1]:
                values.append(f"{parts[0]}/{parts[1]}")
            continue

        parts = normalized.strip("/").split("/")
        if not parts:
            continue
        first = parts[0]
        if first.startswith("@"):
            first = first.split("/", 1)[0]
        else:
            first = first.split("@", 1)[0]
        if first in {"dist", "build", "lib", "src", "esm", "cjs", "umd", "asset", "assets", "index", "main", "module", "browser", "js"}:
            continue
        if first.startswith("."):
            continue
        if first and not re.fullmatch(r"[A-Za-z0-9._-]+", first):
            continue
        values.append(first)

    return values


def extract_dependencies_from_har(har_url, output_file, tmp_dir, file_lock, timeout=30):
    """Parse HAR archives for script URLs/imports and write dependency records."""
    har = in_memory_fetch(har_url, timeout=timeout, silent=True, as_json=True)
    if not har:
        return

    log_entries = har.get("log", {}).get("entries", [])
    if not isinstance(log_entries, list):
        return

    records = {}
    if file_lock: file_lock.acquire()
    try:
        for entry in log_entries:
            request_url = entry.get("request", {}).get("url", "")
            content_text = ""
            response = entry.get("response", {})
            if isinstance(response.get("content"), dict):
                content_text = response["content"].get("text", "") or ""

            candidates = [
                *((item, "HAR_REQUEST_URL") for item in _har_dependency_candidates(request_url)),
                *((item, "HAR_RESPONSE_CONTENT") for item in _har_dependency_candidates(content_text)),
            ]
            for candidate, evidence in candidates:
                if not candidate:
                    continue
                dependency = candidate.strip().strip('"\'')
                if not dependency:
                    continue
                source_endpoint = request_url or har_url
                record = records.setdefault(dependency, {
                    "type": "har",
                    "filename": har_url,
                    "sourceEndpoint": source_endpoint,
                    "sourceEndpoints": [],
                    "dependency": dependency,
                    "version": "",
                    "versionSource": "har",
                    "confidence": 0.72,
                    "evidence": [],
                })
                if source_endpoint not in record["sourceEndpoints"]:
                    record["sourceEndpoints"].append(source_endpoint)
                if evidence not in record["evidence"]:
                    record["evidence"].append(evidence)

        with open(output_file, "a") as f:
            for record in records.values():
                f.write(json.dumps(record) + "\n")
    finally:
        if file_lock: file_lock.release()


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
                if not isinstance(src, str):
                    continue

                # extract node_modules dependencies
                name = _package_name_from_map_source(src)
                if not name:
                    continue

                if src.startswith("webpack/") or "webpack-dev-server/" in src:
                    continue

                if name in seen:
                    continue
                seen.add(name)

                f.write(json.dumps({
                    "type": "map",
                    "filename": js_map_url,
                    "sourceEndpoint": js_map_url,
                    "dependency": name,
                    "version": "",
                    "versionSource": "source_map",
                    "confidence": 0.65,
                    "evidence": ["SOURCE_MAP", "NODE_MODULES"],
                }) + "\n")
    finally:
        if file_lock: file_lock.release()