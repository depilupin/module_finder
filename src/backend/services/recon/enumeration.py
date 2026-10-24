import json
import os
import re
import subprocess
from urllib.parse import urljoin, urlparse

from utils.logger import get_logger
from utils import target_guard
from utils.proc_timeout import watchdog

log = get_logger()


def _noop_count(**kwargs):
    pass


def _request_verify() -> bool:
    value = os.environ.get("MODULE_FINDER_TLS_VERIFY", "true").strip().lower()
    return value not in {"0", "false", "no", "off", "disable", "disabled"}


_JS_EXTENSIONS = ("js", "mjs", "cjs", "jsx", "ts", "tsx")
_HOSTNAME_RE = re.compile(r"(?:https?://)?(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_JS_REF_RE = re.compile(
    r"(?:import|export)\s+(?:[^;]*?from\s+)?[\"']([^\"']+\.(?:js|mjs|cjs|jsx|ts|tsx))[\"']|"
    r"require\(\s*[\"']([^\"']+\.(?:js|mjs|cjs|jsx|ts|tsx))[\"']\s*\)|"
    r"import\(\s*[\"']([^\"']+\.(?:js|mjs|cjs|jsx|ts|tsx))[\"']\s*\)|"
    r"(?:src|href|content|data-src|data-href)\s*[:=]\s*[\"']([^\"']+\.(?:js|mjs|cjs|jsx|ts|tsx))[\"']",
    re.IGNORECASE,
)


def _canonical_host(value):
    """Return a host without scheme, port, or trailing dots."""
    if not value:
        return ""
    cleaned = value.strip().strip("/\"'<> ")
    if not cleaned:
        return ""
    if cleaned.startswith("http://") or cleaned.startswith("https://"):
        parsed = urlparse(cleaned)
        host = parsed.netloc.lower()
    else:
        host = cleaned.lower().split("/", 1)[0]
    host = host.split("@", 1)[-1]
    if ":" in host and host.rsplit(":", 1)[1].isdigit():
        host = host.rsplit(":", 1)[0]
    return host.rstrip(".")


def normalize_url(raw_value, base_url=None):
    """Canonicalise a URL while stripping fragments and duplicate entries."""
    if raw_value is None:
        return ""
    value = str(raw_value).strip()
    if not value or value.startswith("data:") or value.startswith("blob:"):
        return ""
    value = value.strip("\"' <> ")
    if not value:
        return ""
    if value.startswith("//"):
        value = f"https:{value}" if (base_url and urlparse(base_url).scheme == "https") else f"http:{value}"
    if not urlparse(value).scheme:
        if base_url:
            value = urljoin(base_url, value)
        elif not value.startswith("/"):
            value = f"https://{value}"
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        return ""
    scheme = parsed.scheme.lower()
    host = parsed.hostname or parsed.netloc.split(":", 1)[0]
    netloc = host.lower()
    if parsed.port and parsed.port in (80, 443):
        port = None
    else:
        port = parsed.port
    if port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    canon = f"{scheme}://{netloc}{path}"
    if parsed.query:
        canon += f"?{parsed.query}"
    return canon.rstrip("/") if canon != "http://" and canon != "https://" and not parsed.query else canon


def _extract_domain_candidates(text):
    """Extract hostname candidates from raw text snippets."""
    candidates = set()
    for match in re.finditer(r"(?:https?://)?(?P<host>(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::\d+)?", text, re.IGNORECASE):
        host = match.group("host")
        if host.lower().endswith((".local", ".internal")):
            continue
        candidates.add(host.lower())
    return candidates


def _extract_refs_from_text(text, base_url=None):
    refs = set()
    if not text:
        return refs
    # raw URLs
    for match in re.finditer(r"https?://[^\s\"'<>]+", text, re.IGNORECASE):
        url = normalize_url(match.group(0), base_url)
        if url:
            refs.add(url)
    # HTML/JS style references
    for pattern in [
        r"(?:href|src|action|content|data-href|data-src)\s*[:=]\s*[\"']([^\"']+)[\"']",
        r"(?:import|export)[^;]*?from\s*[\"']([^\"']+)[\"']",
        r"require\(\s*[\"']([^\"']+)[\"']\s*\)",
        r"import\(\s*[\"']([^\"']+)[\"']\s*\)",
    ]:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.DOTALL):
            for group in match.groups():
                if not group:
                    continue
                url = normalize_url(group, base_url)
                if url:
                    refs.add(url)
    # JS bundle names and chunk URLs
    for match in re.finditer(r"(?:[A-Za-z0-9_\-/]+\.)+(?:js|mjs|cjs)(?:\?[A-Za-z0-9_\-=]+)?", text, re.IGNORECASE):
        asset = match.group(0)
        if base_url:
            asset = normalize_url(asset, base_url)
        if asset:
            refs.add(asset)
    return refs


def _extract_hosts_from_url(url):
    """Return hostnames discovered from a URL or from a file content response."""
    parsed = urlparse(url)
    host = parsed.netloc or parsed.path
    return {host.lower().split(":", 1)[0]} if host else set()


def _extract_hostnames_from_content(content, base_url=None):
    hosts = set()
    for match in _URL_RE.finditer(content or ""):
        ref = normalize_url(match.group(0), base_url)
        if ref:
            hosts.update(_extract_hosts_from_url(ref))
    for host in _extract_domain_candidates(content):
        hosts.add(host.lower())
    if base_url:
        parsed = urlparse(base_url)
        if parsed.netloc:
            hosts.add(parsed.netloc.lower().split(":", 1)[0])
    return hosts


_MAX_DISCOVERY_BYTES = 2 * 1024 * 1024


def _fetch_text(url, timeout=10):
    """GET a page for host discovery (shared session/UA, NetGuard-aware, size-capped,
    SSRF-guarded)."""
    from utils.fetcher import session
    from utils.net_guard import net_guard
    try:
        if not target_guard.is_allowed(url):
            return ""
        net_guard.wait_for_connection()
        with session.get(url, timeout=timeout, allow_redirects=False, verify=_request_verify(), stream=True) as response:
            redirects = 0
            while response.status_code in (301, 302, 303, 307, 308) and redirects < 5:
                location = response.headers.get("Location")
                if not location:
                    break
                url = urljoin(url, location)
                if not target_guard.is_allowed(url):
                    return ""
                response = session.get(url, timeout=timeout, allow_redirects=False, verify=_request_verify(), stream=True)
                redirects += 1
            if response.status_code >= 400:
                return ""
            raw = response.raw.read(_MAX_DISCOVERY_BYTES, decode_content=True) or b""
            return raw.decode(response.encoding or "utf-8", errors="replace")
    except Exception:
        return ""


def _extract_from_robots_and_sitemap(domain, base_url=None):
    discovered = set()
    root = base_url or f"https://{domain}"
    parsed_root = urlparse(root)
    if parsed_root.scheme and parsed_root.netloc:
        # robots.txt / sitemap.xml / security.txt live at the origin root
        root = f"{parsed_root.scheme}://{parsed_root.netloc}"
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt"):
        candidate = normalize_url(root.rstrip("/") + path)
        if not candidate:
            continue
        content = _fetch_text(candidate)
        if not content:
            continue
        if path.endswith("robots.txt"):
            for match in re.finditer(r"^(?:Sitemap|Host):\s*(.+)$", content, re.IGNORECASE | re.MULTILINE):
                discovered.update(_extract_hostnames_from_content(match.group(1), candidate))
        if path.endswith("sitemap.xml"):
            for match in re.finditer(r"<loc>\s*(https?://[^<]+)\s*</loc>", content, re.IGNORECASE):
                ref = normalize_url(match.group(1), candidate)
                if ref:
                    discovered.add(_canonical_host(ref))
        for host in _extract_hostnames_from_content(content, candidate):
            discovered.add(host)
    return discovered


def _in_scope(host, domain_root):
    return bool(host) and (host == domain_root or host.endswith("." + domain_root))


def discover_additional_hosts(domain, seed_urls=None, config=None):
    """Breadth-first discovery of related hosts from robots.txt, sitemaps, security files, and HTML/JS refs.

    Crawls at most ``discovery.max_depth`` link levels and ``discovery.max_requests``
    pages, following only in-scope (target domain) URLs. Every fetch is checked by
    target_guard, so this can never be used to probe an internal address even when
    a subdomain is technically "in scope" but resolves off the public internet.
    """
    if not domain:
        return []
    domain_root = domain.lower().strip().lstrip(".")
    discovery_cfg = (config or {}).get("discovery", {})
    max_depth = int(discovery_cfg.get("max_depth", 2))
    max_requests = int(discovery_cfg.get("max_requests", 60))

    seed = []
    for item in seed_urls or []:
        normalized = normalize_url(item) if item else ""
        if normalized:
            seed.append(normalized)
    seed += [f"https://{domain_root}", f"http://{domain_root}"]

    discovered = set()
    seen = set()
    roots_checked = set()
    frontier = list(dict.fromkeys(seed))
    requests_made = 0
    for _depth in range(max_depth + 1):
        next_frontier = []
        for current in frontier:
            if requests_made >= max_requests:
                break
            if current in seen:
                continue
            seen.add(current)
            host = _canonical_host(current)
            if not _in_scope(host, domain_root):
                continue
            discovered.add(host)

            content = _fetch_text(current)
            requests_made += 1
            if content:
                discovered.update(_extract_hostnames_from_content(content, current))
                for ref in _extract_refs_from_text(content, current):
                    ref_host = _canonical_host(ref)
                    if _in_scope(ref_host, domain_root):
                        discovered.add(ref_host)
                        if ref not in seen:
                            next_frontier.append(ref)

            origin = f"{urlparse(current).scheme}://{urlparse(current).netloc}"
            if origin not in roots_checked:
                roots_checked.add(origin)
                requests_made += 4
                for found in _extract_from_robots_and_sitemap(domain_root, origin):
                    if _in_scope(found, domain_root):
                        discovered.add(found)
                        next_frontier.append(f"https://{found}")
        frontier = list(dict.fromkeys(next_frontier))
        if not frontier or requests_made >= max_requests:
            break

    # Keep only valid hostnames that are in or under the target domain AND
    # resolve to a public address.
    filtered = set()
    for host in discovered:
        host = host.lower().rstrip(".")
        if host and not host.startswith(".") and _in_scope(host, domain_root) and target_guard.is_allowed(host):
            filtered.add(host)
    return sorted(filtered)


def _origin(url):
    """scheme://host[:port] for a normalized URL (default ports dropped)."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""


def _probe_alive(hosts, threads):
    """Return the alive origins among *hosts* using httpx-toolkit. Hosts that
    don't resolve to a public address are dropped before the probe ever runs."""
    hosts = [h for h in hosts if target_guard.is_allowed(h)]
    if not hosts:
        return []
    import tempfile
    tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_hosts.txt")
    try:
        tmp.write("\n".join(hosts) + "\n")
        tmp.close()
        proc = subprocess.run(
            ["httpx-toolkit", "-l", tmp.name, "-silent", "-t", str(threads), "-timeout", "10"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=600,
        )
        return [o for o in (_origin(normalize_url(line.strip())) for line in proc.stdout.splitlines())
                if o and target_guard.is_allowed(o)]
    except Exception as e:
        log.debug(f"Alive probe for discovered hosts failed: {e}")
        return []
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def find_alive_subdomains(domain, output_file, config, on_count=None, budget=None):
    """Run subfinder piped to httpx to get alive subdomains with recursive host discovery.

    The output file lists alive origins (scheme://host[:port]) so non-default ports
    and http-only hosts survive into crawling and root-file checks. Every discovered
    host is checked by target_guard before being written out, so a subdomain that
    resolves off the public internet never reaches later phases.
    """
    on_count = on_count or _noop_count
    log.info(f"Targeting: {domain}")

    sub_t = config.get("subfinder", {}).get("threads", 10)
    sub_max_time = config.get("subfinder", {}).get("max_time_minutes", 60)
    http_t = config.get("httpx", {}).get("threads", 50)
    http_timeout_hours = config.get("httpx", {}).get("timeout_hours", 2)

    subfinder_proc = subprocess.Popen(
        ["subfinder", "-d", domain, "-silent", "-t", str(sub_t), "-max-time", str(sub_max_time)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    httpx_proc = subprocess.Popen(
        ["httpx-toolkit", "-silent", "-t", str(http_t), "-timeout", "10"],
        stdin=subfinder_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    subfinder_proc.stdout.close()
    # httpx-toolkit has no native overall-duration flag; cap the whole pipe by hand.
    pipe_timer = watchdog(httpx_proc, http_timeout_hours * 3600)

    origins_by_host = {}
    subdomains_seen = 0

    def _add_origin(origin):
        host = _canonical_host(origin)
        if not host or not target_guard.is_allowed(host):
            return
        # Prefer https when a host answers on both schemes; upgrading an
        # already-counted host doesn't consume another slot of the budget.
        current = origins_by_host.get(host)
        if current is not None:
            if current.startswith("http://") and origin.startswith("https://"):
                origins_by_host[host] = origin
            return
        if budget is not None and not budget.allow_host():
            return
        origins_by_host[host] = origin

    aborted = False
    log.info("Finding subdomains...")
    try:
        for line in httpx_proc.stdout:
            sub_str = line.strip()
            if not sub_str:
                continue
            subdomains_seen += 1
            origin = _origin(normalize_url(sub_str))
            if origin:
                _add_origin(origin)
            on_count(subdomains=subdomains_seen, live_hosts=len(origins_by_host))
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Subdomain Enumeration...")
        aborted = True
        subfinder_proc.terminate()
        httpx_proc.terminate()
    finally:
        pipe_timer.cancel()

    for proc in [httpx_proc, subfinder_proc]:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    if not aborted:
        extra_hosts = [h for h in discover_additional_hosts(domain, sorted(origins_by_host.values()), config)
                       if h not in origins_by_host]
        if extra_hosts:
            alive_extra = _probe_alive(extra_hosts, http_t)
            for origin in alive_extra:
                _add_origin(origin)
            on_count(subdomains=subdomains_seen, live_hosts=len(origins_by_host))
            log.info(f"Discovered {len(extra_hosts)} additional related hosts ({len(alive_extra)} alive)")

    count = len(origins_by_host)
    if not aborted:
        log.info(f"Finding subdomains... (Found: {count}) - Done!")

    if count == 0:
        return 0

    with open(output_file, "w") as f:
        for origin in sorted(origins_by_host.values()):
            f.write(origin + "\n")
    log.info(f"Alive subdomains saved to {output_file}")
    return count


_KATANA_EXCLUDED_EXTENSIONS = ",".join([
    "png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "svg", "bmp", "tif", "tiff",
    "woff", "woff2", "ttf", "otf", "eot", "css", "mp3", "mp4", "webm", "ogg", "wav", "mov",
    "avi", "pdf", "zip", "gz", "tgz", "rar", "7z", "exe", "dmg", "iso",
])


def enumerate_paths(path, output_file, config, on_count=None):
    """Run katana on alive subdomains to find paths. Discovered URLs that resolve
    off the public internet are dropped before they reach Phase 4."""
    on_count = on_count or _noop_count
    log.info(f"Targeting list: {path}")

    kat_c = config.get("katana", {}).get("concurrency", 10)
    kat_p = config.get("katana", {}).get("parallelism", 5)
    kat_d = config.get("katana", {}).get("depth", 3)
    kat_duration = config.get("katana", {}).get("crawl_duration", "6h")

    cmd = ["katana", "-list", path, "-silent", "-c", str(kat_c), "-p", str(kat_p), "-d", str(kat_d),
           # Drop binary/style assets at the source: they never contain dependencies
           "-ef", _KATANA_EXCLUDED_EXTENSIONS,
           # Hard cap so a stuck crawl can't hold a scan slot forever
           "-crawl-duration", str(kat_duration)]
    if config.get("katana", {}).get("js_crawl", True):
        # Parse endpoints inside JS files so lazily loaded chunks and maps are found
        cmd.append("-jc")
    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    unique_paths = set()
    count = 0
    aborted = False
    log.info("Finding paths...")
    try:
        for line in process.stdout:
            path_str = line.strip()
            if path_str and path_str not in unique_paths and target_guard.is_allowed(path_str):
                unique_paths.add(path_str)
                count += 1
                on_count(files_found=count)
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Path Enumeration...")
        aborted = True
        process.terminate()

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
