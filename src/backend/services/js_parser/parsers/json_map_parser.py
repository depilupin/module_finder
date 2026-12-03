import json
import re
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
                        version = str(version) if version is not None else ""
                        # "alias": "npm:real-name@^1.0" installs real-name from the registry
                        if version.startswith("npm:"):
                            target = version[4:]
                            at = target.rfind("@")
                            if at > 0:
                                package, version = target[:at], target[at + 1:]
                            else:
                                package, version = target, ""
                        if not package or package in seen: continue
                        seen.add(package)
                        f.write(json.dumps({
                            "type": "package_json",
                            "filename": fname,
                            "sourceEndpoint": fname,
                            "dependency": package,
                            "version": version,
                            "versionSource": "manifest",
                            "confidence": 1.0,
                            "evidence": ["PACKAGE_JSON"],
                        }) + "\n")

                elif isinstance(deps, list):  # bundledDependencies can be a list
                    for package in deps:
                        if not isinstance(package, str) or package in seen: continue
                        seen.add(package)
                        f.write(json.dumps({
                            "type": "package_json", "filename": fname, "sourceEndpoint": fname,
                            "dependency": package, "version": "", "evidence": ["PACKAGE_JSON"],
                        }) + "\n")
    finally:
        if file_lock: file_lock.release()

def _lock_name_from_path(pkg_path, info):
    """Package name for a lockfile v2/v3 "packages" key, or None for local workspace dirs."""
    if "node_modules/" not in pkg_path:
        # Workspace member ("packages/foo"): only its declared name is meaningful.
        name = info.get("name") if isinstance(info, dict) else None
        return name if isinstance(name, str) and name else None
    relative = pkg_path.rsplit("node_modules/", 1)[-1]
    parts = relative.split("/")
    if parts[0].startswith("@") and len(parts) > 1:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] or None


def _iter_lock_v1(dependencies):
    """Yield (name, info) recursively from a lockfile v1 "dependencies" tree."""
    stack = [dependencies]
    while stack:
        deps = stack.pop()
        if not isinstance(deps, dict):
            continue
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            yield name, info
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                stack.append(nested)


def extract_dependencies_from_package_lock_json(package_lock_url, output_file, tmp_dir, file_lock, timeout=30):
    lock_data = in_memory_fetch(package_lock_url, timeout=timeout, silent=True, as_json=True)
    if not lock_data or not isinstance(lock_data, dict):
        return

    fname = package_lock_url
    entries = []
    packages = lock_data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, info in packages.items():
            if pkg_path == "" or not isinstance(info, dict):
                continue  # Skip the root project entry
            name = _lock_name_from_path(pkg_path, info)
            entries.append((name, info))
    else:
        # lockfileVersion 1 (npm <= 6) only has the nested "dependencies" tree
        entries.extend(_iter_lock_v1(lock_data.get("dependencies")))

    rows = []
    seen = set()
    for name, info in entries:
        if not name:
            continue
        version = info.get("version", "") if isinstance(info, dict) else ""
        version = version if isinstance(version, str) else ""
        evidence = ["PACKAGE_LOCK", "NODE_MODULES"]
        if info.get("link") or version.startswith(("file:", "link:", "workspace:")):
            evidence = ["PACKAGE_LOCK", "LOCAL_LINK"]
            version = ""
        resolved = info.get("resolved")
        if isinstance(resolved, str) and resolved.startswith("http") and "registry.npmjs.org" not in resolved \
                and "registry.yarnpkg.com" not in resolved:
            evidence.append("NON_PUBLIC_REGISTRY")
        # Distinct versions of the same package are kept: nested copies matter for OSV.
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        rows.append(json.dumps({
            "type": "package_lock",
            "filename": fname,
            "sourceEndpoint": fname,
            "dependency": name,
            "version": version,
            "versionSource": "manifest",
            "confidence": 1.0,
            "evidence": evidence,
        }) + "\n")

    if not rows:
        return
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            f.writelines(rows)
    finally:
        if file_lock: file_lock.release()


_NPM_NAME_RE = re.compile(r"(?:@[A-Za-z0-9][\w.~-]*/)?[A-Za-z0-9][\w.~-]*")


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

    if not name or not _NPM_NAME_RE.fullmatch(name):
        return None

    # node_modules paths name real installed packages, so short names
    # ("vue", "d3", "pg") are kept.
    return name


_NPM_CDN_URL_RE = re.compile(
    r"https?://(?:cdn\.jsdelivr\.net/npm|unpkg\.com|cdn\.skypack\.dev|esm\.sh(?:/v\d+)?|esm\.run)/"
    r"((?:@[^@/\s\"']+/)?[^@/\s\"']+)(?:@([0-9][\w.+-]*))?",
    re.IGNORECASE,
)
_DEV_SERVER_SCOPES = {"@vite", "@fs", "@id", "@react-refresh", "@modules"}
_SPECIFIER_RE = re.compile(
    r"""(?:\bimport\s+(?:[\w*{}\s,$]+\s+from\s+)?|\bexport\s+[\w*{}\s,$]+\s+from\s+|\brequire\(\s*|\bimport\(\s*)["']([^"'\s]+)["']"""
)


def _bare_package_name(spec):
    """Return the npm package root for a bare module specifier, or None for paths/aliases."""
    if not spec or not isinstance(spec, str):
        return None
    spec = spec.strip().split("?", 1)[0].split("#", 1)[0]
    if not spec or spec.startswith((".", "/", "~", "#", "$", "@/")) or re.match(r"^[a-z][a-z0-9+.-]*:", spec, re.I):
        return None
    parts = spec.split("/")
    if spec.startswith("@"):
        if len(parts) < 2 or not parts[1]:
            return None
        name = f"{parts[0]}/{parts[1]}"
    else:
        if len(parts) > 2:
            return None
        name = parts[0]
    return name if _NPM_NAME_RE.fullmatch(name) else None


def _har_url_candidates(url):
    """Package names that a request URL proves were loaded: npm CDNs and node_modules paths."""
    out = []
    if not url:
        return out
    m = _NPM_CDN_URL_RE.match(url)
    if m:
        name = _bare_package_name(m.group(1))
        if name:
            out.append((name, m.group(2) or ""))
        return out
    path = url.split("#", 1)[0].split("?", 1)[0]
    if "/node_modules/" in path:
        name = _package_name_from_map_source(path)
        if name:
            out.append((name, ""))
        return out
    # Dev-server style scoped paths: https://host/@babel/runtime/helpers.js
    m = re.search(r"/(@[A-Za-z0-9][\w.~-]*)/([A-Za-z0-9][\w.~-]*)/", path)
    if m and m.group(1).lower() not in _DEV_SERVER_SCOPES:
        out.append((f"{m.group(1)}/{m.group(2)}", ""))
    return out


def _har_content_candidates(text):
    """Bare module specifiers imported by JS response bodies."""
    names = []
    if not text:
        return names
    for match in _SPECIFIER_RE.finditer(text):
        name = _bare_package_name(match.group(1))
        if name:
            names.append(name)
    return names


def extract_dependencies_from_har(har_url, output_file, tmp_dir, file_lock, timeout=30):
    """Parse HAR archives for package-bearing request URLs and JS imports."""
    har = in_memory_fetch(har_url, timeout=timeout, silent=True, as_json=True)
    if not har or not isinstance(har, dict):
        return

    log_entries = har.get("log", {}).get("entries", [])
    if not isinstance(log_entries, list):
        return

    records = {}

    def _record(dependency, version, source_endpoint, evidence):
        record = records.setdefault(dependency, {
            "type": "har",
            "filename": har_url,
            "sourceEndpoint": source_endpoint,
            "sourceEndpoints": [],
            "dependency": dependency,
            "version": version or "",
            "versionSource": "har",
            "confidence": 0.72,
            "evidence": [],
        })
        if version and not record["version"]:
            record["version"] = version
        if source_endpoint not in record["sourceEndpoints"]:
            record["sourceEndpoints"].append(source_endpoint)
        if evidence not in record["evidence"]:
            record["evidence"].append(evidence)

    # Parse outside the result-file lock; only the final write is serialised.
    for entry in log_entries:
        if not isinstance(entry, dict):
            continue
        request_url = (entry.get("request") or {}).get("url", "") or ""
        source_endpoint = request_url or har_url
        for name, version in _har_url_candidates(request_url):
            _record(name, version, source_endpoint, "HAR_REQUEST_URL")

        content = (entry.get("response") or {}).get("content")
        if not isinstance(content, dict):
            continue
        mime = str(content.get("mimeType") or "").lower()
        is_js = "javascript" in mime or "ecmascript" in mime or (
            not mime and re.search(r"\.(?:m|c)?js(?:$|\?)", request_url or "") is not None)
        if not is_js or content.get("encoding") == "base64":
            continue
        for name in _har_content_candidates(content.get("text") or ""):
            _record(name, "", source_endpoint, "HAR_RESPONSE_CONTENT")

    if not records:
        return
    lines = [json.dumps(record) + "\n" for record in records.values()]
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            f.writelines(lines)
    finally:
        if file_lock: file_lock.release()


_SOURCES_KEY_RE = re.compile(r'"sources"\s*:\s*\[')


def _extract_sources_from_map_text(raw: str) -> list:
    """Extract only the `"sources": [...]` array(s) from a source map without parsing
    huge `"mappings"` or `"sourcesContent"` fields into Python objects."""
    if not raw or '"sources"' not in raw:
        return []
    sources = []
    decoder = json.JSONDecoder()
    pos = 0
    while True:
        m = _SOURCES_KEY_RE.search(raw, pos)
        if not m:
            break
        arr_start = m.end() - 1
        try:
            arr, end_pos = decoder.raw_decode(raw, arr_start)
        except ValueError:
            pos = m.end()
            continue
        if isinstance(arr, list):
            sources.extend(arr)
        pos = max(end_pos, m.end())
    return sources


_MAP_ALLOWED_CONTENT_TYPES = (
    "application/json",
    "text/json",
    "text/plain",
    "application/octet-stream",
    "binary/octet-stream",
    "application/sourcemap",
    "application/x-sourcemap",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
)


def extract_dependencies_from_js_map(js_map_url, output_file, tmp_dir, file_lock, timeout=30):
    raw = in_memory_fetch(
        js_map_url,
        timeout=timeout,
        silent=True,
        as_json=False,
        allowed_content_types=_MAP_ALLOWED_CONTENT_TYPES,
    )
    if not raw or not isinstance(raw, str):
        return
    if not raw.lstrip()[:1] == "{":
        return

    sources = _extract_sources_from_map_text(raw)
    del raw
    if not sources:
        return

    seen = set()
    rows = []
    for src in sources:
        if not isinstance(src, str):
            continue
        if src.startswith("webpack/") or "webpack-dev-server/" in src:
            continue

        # extract node_modules dependencies
        name = _package_name_from_map_source(src)
        if not name or name in seen:
            continue
        seen.add(name)

        rows.append(json.dumps({
            "type": "map",
            "filename": js_map_url,
            "sourceEndpoint": js_map_url,
            "dependency": name,
            "version": "",
            "versionSource": "source_map",
            "confidence": 0.9,
            "evidence": ["SOURCE_MAP", "NODE_MODULES"],
        }) + "\n")

    if not rows:
        return
    if file_lock: file_lock.acquire()
    try:
        with open(output_file, "a") as f:
            f.writelines(rows)
    finally:
        if file_lock: file_lock.release()


_YARN_HEADER_RE = re.compile(r'^"?((?:@[^/@\s]+/)?[^/@\s":]+)@')
_YARN_VERSION_RE = re.compile(r'^\s+version[:\s]+["\']?([^"\'\s]+)["\']?')
_PNPM_PKG_RE = re.compile(r"""^\s+['"]?/?((?:@[^/@\s'"]+/)?[^/@\s'"]+)[@/]([0-9][^/\s('":]+)""")
_NPMRC_SCOPE_REG_RE = re.compile(r"^\s*(@[a-z0-9._~-]+):registry\s*=\s*(\S+)", re.IGNORECASE)


def _write_rows(rows, output_file, file_lock):
    if not rows:
        return
    if file_lock:
        file_lock.acquire()
    try:
        with open(output_file, "a", encoding="utf-8") as f:
            f.writelines(rows)
    finally:
        if file_lock:
            file_lock.release()


def extract_dependencies_from_yarn_lock(url, output_file, file_lock, timeout=30):
    data = in_memory_fetch(url, timeout=timeout, silent=True)
    if not data or data.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return
    seen = set()
    rows = []
    current_pkg = None
    for line in data.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line[0].isspace():
            m = _YARN_HEADER_RE.match(line)
            current_pkg = m.group(1) if m else None
            continue
        if current_pkg:
            vm = _YARN_VERSION_RE.match(line)
            if vm:
                ver = vm.group(1)
                key = (current_pkg, ver)
                if key not in seen:
                    seen.add(key)
                    rows.append(json.dumps({
                        "type": "package_lock",
                        "filename": url,
                        "sourceEndpoint": url,
                        "dependency": current_pkg,
                        "version": ver,
                        "versionSource": "manifest",
                        "confidence": 1.0,
                        "evidence": ["YARN_LOCK"],
                    }) + "\n")
                current_pkg = None
    _write_rows(rows, output_file, file_lock)


def extract_dependencies_from_pnpm_lock(url, output_file, file_lock, timeout=30):
    data = in_memory_fetch(url, timeout=timeout, silent=True)
    if not data or data.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return
    seen = set()
    rows = []
    in_packages = False
    for line in data.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = stripped.startswith("packages:")
            continue
        if not in_packages:
            continue
        m = _PNPM_PKG_RE.match(line)
        if m:
            pkg, ver = m.group(1), m.group(2)
            key = (pkg, ver)
            if key not in seen:
                seen.add(key)
                rows.append(json.dumps({
                    "type": "package_lock",
                    "filename": url,
                    "sourceEndpoint": url,
                    "dependency": pkg,
                    "version": ver,
                    "versionSource": "manifest",
                    "confidence": 1.0,
                    "evidence": ["PNPM_LOCK"],
                }) + "\n")
    _write_rows(rows, output_file, file_lock)


def extract_dependencies_from_bun_lock(url, output_file, file_lock, timeout=30):
    """Parse bun.lock (JSONC) packages map."""
    data = in_memory_fetch(url, timeout=timeout, silent=True)
    if not data or data.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return
    # Strip trailing commas for JSONC compatibility
    cleaned = re.sub(r",(\s*[}\]])", r"\1", data)
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        return
    pkgs = parsed.get("packages") if isinstance(parsed, dict) else None
    if not isinstance(pkgs, dict):
        return
    seen = set()
    rows = []
    for name, entry in pkgs.items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        ident = entry[0]
        at = ident.rfind("@")
        if at > 0:
            pkg, ver = ident[:at], ident[at + 1:]
        else:
            pkg, ver = name, ""
        key = (pkg, ver)
        if pkg and key not in seen:
            seen.add(key)
            rows.append(json.dumps({
                "type": "package_lock",
                "filename": url,
                "sourceEndpoint": url,
                "dependency": pkg,
                "version": ver,
                "versionSource": "manifest",
                "confidence": 1.0,
                "evidence": ["BUN_LOCK"],
            }) + "\n")
    _write_rows(rows, output_file, file_lock)


def extract_from_npmrc(url, output_file, file_lock, timeout=30):
    """Extract private scoped registries from exposed .npmrc files."""
    data = in_memory_fetch(url, timeout=timeout, silent=True)
    if not data or data.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return
    rows = []
    seen = set()
    for line in data.splitlines():
        m = _NPMRC_SCOPE_REG_RE.match(line)
        if not m:
            continue
        scope, reg_url = m.group(1).lower(), m.group(2)
        if "registry.npmjs.org" in reg_url or scope in seen:
            continue
        seen.add(scope)
        rows.append(json.dumps({
            "type": "package_json",
            "filename": url,
            "sourceEndpoint": url,
            "dependency": f"{scope}/__npmrc_private_scope__",
            "version": "",
            "versionSource": "manifest",
            "confidence": 0.9,
            "evidence": ["NPMRC", "NON_PUBLIC_REGISTRY"],
        }) + "\n")
    _write_rows(rows, output_file, file_lock)


def extract_from_asset_manifest(url, dynamic_tasks_queue, timeout=30):
    """Queue JS bundles and source maps listed in Webpack/CRA asset-manifest.json."""
    if dynamic_tasks_queue is None:
        return
    from urllib.parse import urljoin
    data = in_memory_fetch(url, timeout=timeout, silent=True, as_json=True)
    if not isinstance(data, dict):
        return
    candidates = []
    files_map = data.get("files") if isinstance(data.get("files"), dict) else data
    for val in files_map.values():
        if isinstance(val, str):
            candidates.append(val)
    for ep in data.get("entrypoints") or []:
        if isinstance(ep, str):
            candidates.append(ep)
    for item in candidates:
        full = urljoin(url, item)
        if re.search(r"\.(?:js|mjs|cjs)\.map(?:$|\?)", full, re.IGNORECASE):
            dynamic_tasks_queue.put({"url": full, "cat": "map", "speculative": False})
        elif re.search(r"\.(?:js|mjs|cjs)(?:$|\?)", full, re.IGNORECASE):
            dynamic_tasks_queue.put({"url": full, "cat": "js", "speculative": False})
