import json
import os
import re
import subprocess
from urllib.parse import urljoin, urlparse

import requests

from utils.logger import get_logger

log = get_logger()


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


def _fetch_text(url, timeout=10):
    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            verify=_request_verify(),
        )
        if response.status_code < 400:
            return response.text
    except Exception:
        pass
    return ""


def _extract_from_robots_and_sitemap(domain, base_url=None):
    discovered = set()
    root = base_url or f"https://{domain}"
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


def discover_additional_hosts(domain, seed_urls=None, config=None):
    """Recursively discover related hosts from robots.txt, sitemaps, security files, and HTML/JS refs."""
    discovered = set()
    seed = set()
    if seed_urls:
        for item in seed_urls:
            if item:
                normalized = normalize_url(item)
                if normalized:
                    seed.add(normalized)
    if domain:
        seed.add(f"https://{domain}")
        seed.add(f"http://{domain}")

    queue = list(seed)
    seen = set()
    max_depth = int((config or {}).get("discovery", {}).get("max_depth", 2))
    for _ in range(max_depth):
        if not queue:
            break
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        parsed = urlparse(current)
        if parsed.scheme and parsed.netloc:
            discovered.add(_canonical_host(current))
        content = _fetch_text(current)
        if content:
            hosts = _extract_hostnames_from_content(content, current)
            discovered.update(hosts)
            for ref in _extract_refs_from_text(content, current):
                norm = normalize_url(ref, current)
                if norm:
                    discovered.add(_canonical_host(norm))
                    if norm not in seen and norm not in queue:
                        queue.append(norm)
        for host in _extract_from_robots_and_sitemap(domain, current):
            if host:
                discovered.add(host)
                next_url = f"https://{host}"
                if next_url not in seen and next_url not in queue:
                    queue.append(next_url)

    # Keep only valid external hostnames that are in or near the target domain.
    filtered = set()
    domain_root = domain.lower().lstrip(".")
    for host in discovered:
        host = host.lower().rstrip(".")
        if not host or host.startswith("."):
            continue
        if host == domain_root or host.endswith("." + domain_root):
            filtered.add(host)
    return sorted(filtered)


def find_alive_subdomains(domain, output_file, config):
    """Run subfinder piped to httpx to get alive subdomains with recursive host discovery. """
    log.info(f"Targeting: {domain}")

    sub_t = config.get("subfinder", {}).get("threads", 10)
    http_t = config.get("httpx", {}).get("threads", 50)

    subfinder_proc = subprocess.Popen(
        ["subfinder", "-d", domain, "-silent", "-t", str(sub_t)],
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

    unique_subs = set()
    count = 0
    aborted = False
    log.info("Finding subdomains...")
    try:
        for line in httpx_proc.stdout:
            sub_str = line.strip()
            if not sub_str:
                continue
            if sub_str.startswith("http://") or sub_str.startswith("https://"):
                norm = normalize_url(sub_str)
                host = _canonical_host(norm)
                if host:
                    unique_subs.add(host)
                    count += 1
            else:
                host = _canonical_host(sub_str)
                if host:
                    unique_subs.add(host)
                    count += 1
    except KeyboardInterrupt:
        log.warning("Ctrl+C detected! Skipping Subdomain Enumeration...")
        aborted = True
        subfinder_proc.terminate()
        httpx_proc.terminate()

    for proc in [httpx_proc, subfinder_proc]:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    extra_hosts = discover_additional_hosts(domain, sorted(unique_subs), config)
    for host in extra_hosts:
        if host not in unique_subs:
            unique_subs.add(host)
            count += 1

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

    process = subprocess.Popen(
        ["katana", "-list", path, "-silent", "-c", str(kat_c), "-p", str(kat_p), "-d", str(kat_d)],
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
            if path_str and path_str not in unique_paths:
                unique_paths.add(path_str)
                count += 1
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