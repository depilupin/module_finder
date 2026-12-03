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
    try:
        if cleaned.startswith("http://") or cleaned.startswith("https://"):
            parsed = urlparse(cleaned)
            host = (parsed.hostname or "").lower()
        else:
            host = cleaned.lower().split("/", 1)[0]
    except ValueError:
        return ""
    host = host.split("@", 1)[-1]
    if ":" in host:
        host = host.split(":", 1)[0]
    if not host or any(c in host for c in ("$", "{", "}", "[", "]", "\\", " ")):
        return ""
    return host.rstrip(".")


def normalize_url(raw_value, base_url=None):
    """Canonicalise a URL while stripping fragments and duplicate entries."""
    if raw_value is None:
        return ""
    value = str(raw_value).strip()
    if not value or value.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:")):
        return ""
    value = value.strip("\"' <> ")
    if not value or any(c in value for c in ("${", "{", "}", "\\", "`")):
        return ""
    try:
        if value.startswith("//"):
            value = f"https:{value}" if (base_url and urlparse(base_url).scheme == "https") else f"http:{value}"
        if not urlparse(value).scheme:
            if base_url:
                value = urljoin(base_url, value)
            elif not value.startswith("/"):
                value = f"https://{value}"
        parsed = urlparse(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return ""
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            return ""
        netloc = host.lower()
        port = parsed.port
        if port and port in (80, 443):
            port = None
        if port:
            netloc = f"{netloc}:{port}"
        path = parsed.path or "/"
        canon = f"{scheme}://{netloc}{path}"
        if parsed.query:
            canon += f"?{parsed.query}"
        return canon.rstrip("/") if canon != "http://" and canon != "https://" and not parsed.query else canon
    except ValueError:
        return ""


_ROBOTS_DIRECTIVE_RE = re.compile(r"^(?:Sitemap|Host):\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*(https?://[^<]+)\s*</loc>", re.IGNORECASE)
_DOMAIN_PATTERN_CACHE: dict[str, re.Pattern] = {}


def _domain_sub_re(domain_root: str) -> re.Pattern:
    key = domain_root.lower()
    pat = _DOMAIN_PATTERN_CACHE.get(key)
    if pat is None:
        pat = re.compile(
            rf"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+{re.escape(domain_root)}\b",
            re.IGNORECASE,
        )
        _DOMAIN_PATTERN_CACHE[key] = pat
    return pat


def _extract_domain_candidates(text, domain_root=None):
    """Extract hostname candidates from raw text snippets."""
    candidates = set()
    if not text:
        return candidates
    if domain_root:
        # Fast path: left-anchored match for in-scope subdomains (*.domain_root).
        if domain_root.lower() not in text.lower():
            return candidates
        for m in _domain_sub_re(domain_root).finditer(text):
            candidates.add(m.group(0).lower())
        return candidates
    for match in _HOSTNAME_RE.finditer(text):
        host = match.group(0).split("://")[-1].split(":", 1)[0]
        if host.lower().endswith((".local", ".internal")):
            continue
        candidates.add(host.lower())
    return candidates


_REF_PATTERNS = [
    re.compile(r"(?:href|src|action|content|data-href|data-src)\s*[:=]\s*[\"']([^\"'\r\n]{1,500})[\"']", re.IGNORECASE),
    re.compile(r"\b(?:import|export)\s+[^;\"'\r\n]{1,300}?\bfrom\s*[\"']([^\"'\r\n]{1,500})[\"']", re.IGNORECASE),
    re.compile(r"\brequire\(\s*[\"']([^\"'\r\n]{1,500})[\"']\s*\)", re.IGNORECASE),
    re.compile(r"\bimport\(\s*[\"']([^\"'\r\n]{1,500})[\"']\s*\)", re.IGNORECASE),
]
_JS_ASSET_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-/])[A-Za-z0-9_.\-/]+\.(?:js|mjs|cjs)(?:\?[A-Za-z0-9_\-=&.]+)?",
    re.IGNORECASE,
)


def _extract_refs_from_text(text, base_url=None):
    refs = set()
    if not text:
        return refs
    # raw URLs
    for match in _URL_RE.finditer(text):
        url = normalize_url(match.group(0), base_url)
        if url:
            refs.add(url)
    # HTML/JS style references (bounded linear-time patterns)
    for pattern in _REF_PATTERNS:
        for match in pattern.finditer(text):
            for group in match.groups():
                if not group:
                    continue
                url = normalize_url(group, base_url)
                if url:
                    refs.add(url)
    # JS bundle names and chunk URLs (left-anchored flat character class)
    for match in _JS_ASSET_RE.finditer(text):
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


def _extract_hostnames_from_content(content, base_url=None, domain_root=None):
    hosts = set()
    for match in _URL_RE.finditer(content or ""):
        ref = normalize_url(match.group(0), base_url)
        if ref:
            hosts.update(_extract_hosts_from_url(ref))
    for host in _extract_domain_candidates(content, domain_root=domain_root):
        hosts.add(host.lower())
    if base_url:
        parsed = urlparse(base_url)
        if parsed.netloc:
            hosts.add(parsed.netloc.lower().split(":", 1)[0])
    return hosts


_MAX_DISCOVERY_BYTES = 2 * 1024 * 1024


def _fetch_text(url, timeout=(6, 12)):
    """GET a page for host discovery using the pooled Keep-Alive probe_session
    (NetGuard-aware, size-capped, wall-clock bounded against tarpits, SSRF-guarded, zero retries)."""
    import time
    from utils.fetcher import probe_session
    from utils.net_guard import net_guard
    response = None
    deadline = time.monotonic() + 20.0
    try:
        if not target_guard.is_allowed(url):
            return ""
        net_guard.wait_for_connection()
        response = probe_session.get(
            url, timeout=timeout, allow_redirects=False,
            verify=_request_verify(), stream=True,
        )
        redirects = 0
        while response.status_code in (301, 302, 303, 307, 308) and redirects < 5:
            if time.monotonic() > deadline:
                return ""
            location = response.headers.get("Location")
            if not location:
                break
            response.close()
            response = None
            url = urljoin(url, location)
            if not target_guard.is_allowed(url):
                return ""
            response = probe_session.get(
                url, timeout=timeout, allow_redirects=False,
                verify=_request_verify(), stream=True,
            )
            redirects += 1
        if response.status_code >= 400:
            return ""
        chunks = []
        total = 0
        for chunk in response.iter_content(chunk_size=32768):
            if time.monotonic() > deadline:
                break
            if not chunk:
                continue
            remaining = _MAX_DISCOVERY_BYTES - total
            if len(chunk) >= remaining:
                chunks.append(chunk[:remaining])
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        return raw.decode(response.encoding or "utf-8", errors="replace")
    except Exception:
        return ""
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


_ROBOTS_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt")


def _extract_from_well_known_url(domain, candidate, path):
    discovered = set()
    content = _fetch_text(candidate)
    if not content:
        return discovered
    if path.endswith("robots.txt"):
        for match in _ROBOTS_DIRECTIVE_RE.finditer(content):
            discovered.update(_extract_hostnames_from_content(match.group(1), candidate, domain_root=domain))
    if path.endswith("sitemap.xml"):
        for match in _SITEMAP_LOC_RE.finditer(content):
            ref = normalize_url(match.group(1), candidate)
            if ref:
                discovered.add(_canonical_host(ref))
    for host in _extract_hostnames_from_content(content, candidate, domain_root=domain):
        discovered.add(host)
    return discovered


def _extract_from_robots_and_sitemap(domain, base_url=None):
    discovered = set()
    root = base_url or f"https://{domain}"
    parsed_root = urlparse(root)
    if parsed_root.scheme and parsed_root.netloc:
        # robots.txt / sitemap.xml / security.txt live at the origin root
        root = f"{parsed_root.scheme}://{parsed_root.netloc}"
    for path in _ROBOTS_PATHS:
        candidate = normalize_url(root.rstrip("/") + path)
        if not candidate:
            continue
        discovered.update(_extract_from_well_known_url(domain, candidate, path))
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

    import concurrent.futures

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=24)
    try:
        for _depth in range(max_depth + 1):
            batch_urls = []
            batch_well_known = []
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
                batch_urls.append(current)
                requests_made += 1

                origin = f"{urlparse(current).scheme}://{urlparse(current).netloc}"
                if origin not in roots_checked and requests_made < max_requests:
                    roots_checked.add(origin)
                    for wp in _ROBOTS_PATHS:
                        cand = normalize_url(origin.rstrip("/") + wp)
                        if cand:
                            batch_well_known.append((cand, wp))
                    requests_made += len(_ROBOTS_PATHS)

            if not batch_urls and not batch_well_known:
                break

            log.info(
                f"[Discovery] Depth {_depth}/{max_depth}: fetching {len(batch_urls)} page(s) "
                f"and {len(batch_well_known)} robots/sitemap/security file(s) (requests={requests_made}/{max_requests})"
            )
            url_futures = {pool.submit(_fetch_text, u): u for u in batch_urls}
            wk_futures = {
                pool.submit(_extract_from_well_known_url, domain_root, cand, wp)
                for cand, wp in batch_well_known
            }
            all_futs = set(url_futures) | wk_futures
            depth_timeout = max(30.0, min(90.0, (len(all_futs) / 8.0) * 6.0))
            done, not_done = concurrent.futures.wait(all_futs, timeout=depth_timeout)
            if not_done:
                log.debug(f"[Discovery] Depth {_depth} reached {depth_timeout:.0f}s cap ({len(not_done)} slow request(s) skipped)")

            next_frontier = []
            for fut in done:
                if fut in url_futures:
                    current = url_futures[fut]
                    try:
                        content = fut.result()
                    except Exception:
                        content = ""
                    if content:
                        discovered.update(_extract_hostnames_from_content(content, current, domain_root=domain_root))
                        for ref in _extract_refs_from_text(content, current):
                            ref_host = _canonical_host(ref)
                            if _in_scope(ref_host, domain_root):
                                discovered.add(ref_host)
                                if ref not in seen:
                                    next_frontier.append(ref)
                else:
                    try:
                        found_hosts = fut.result()
                    except Exception:
                        found_hosts = set()
                    for found in found_hosts:
                        if _in_scope(found, domain_root):
                            discovered.add(found)
                            next_frontier.append(f"https://{found}")

            frontier = list(dict.fromkeys(next_frontier))
            if not frontier or requests_made >= max_requests:
                break
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    # Pre-warm DNS concurrently for all candidate hosts before filtering.
    candidate_hosts = [
        h.lower().rstrip(".") for h in discovered
        if h and not h.startswith(".") and _in_scope(h.lower().rstrip("."), domain_root)
    ]
    target_guard.prewarm_dns(candidate_hosts, max_workers=50)
    filtered = {h for h in candidate_hosts if target_guard.is_allowed(h)}
    return sorted(filtered)


def _origin(url):
    """scheme://host[:port] for a normalized URL (default ports dropped)."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""


_DEFAULT_TOOL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _is_broken_tls_port_origin(origin: str) -> bool:
    """Reject plain-HTTP probes against TLS-only ports (e.g. http://host:8443 -> 400 Bad Request)."""
    parsed = urlparse(origin)
    return parsed.scheme == "http" and parsed.port in (443, 8443)


def _split_ports(http_ports) -> tuple[str, str]:
    """Split configured port list into explicit standard web ports (`https:443,http:80`)
    and non-standard dev/staging ports (normalizing bare `8443` -> `https:8443` and
    `8080` -> `http:8080` so httpx-toolkit never sends plaintext HTTP to TLS ports)."""
    if not http_ports:
        return "https:443,http:80", ""
    primary = []
    extra = []
    seen_p = set()
    seen_e = set()
    for raw in str(http_ports).split(","):
        tok = raw.strip().lower()
        if not tok:
            continue
        if ":" in tok:
            scheme, port = tok.split(":", 1)
            scheme, port = scheme.strip(), port.strip()
        else:
            scheme, port = "", tok
        if port == "443":
            spec = f"{scheme or 'https'}:443"
            if spec not in seen_p:
                seen_p.add(spec)
                primary.append(spec)
        elif port == "80":
            spec = f"{scheme or 'http'}:80"
            if spec not in seen_p:
                seen_p.add(spec)
                primary.append(spec)
        elif port == "8443":
            spec = f"{scheme or 'https'}:8443"
            if spec not in seen_e:
                seen_e.add(spec)
                extra.append(spec)
        elif port == "8080":
            spec = f"{scheme or 'http'}:8080"
            if spec not in seen_e:
                seen_e.add(spec)
                extra.append(spec)
        else:
            spec = f"{scheme}:{port}" if scheme else port
            if spec not in seen_e:
                seen_e.add(spec)
                extra.append(spec)
    if not primary:
        primary = ["https:443", "http:80"]
    # Prefer probing HTTPS 443 before HTTP 80
    primary.sort(key=lambda s: 0 if s.endswith(":443") else 1)
    return ",".join(primary), ",".join(extra)


def _probe_alive(hosts, threads, config=None, timeout=8, retries=1, ports=None, filter_codes=None):
    """Return the alive origins among *hosts* using httpx-toolkit. Hosts that
    don't resolve to a public address are dropped before the probe ever runs."""
    target_guard.prewarm_dns(hosts, max_workers=50)
    hosts = [h for h in hosts if target_guard.is_allowed(h)]
    if not hosts:
        return []
    import tempfile
    tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_hosts.txt")
    try:
        tmp.write("\n".join(hosts) + "\n")
        tmp.close()
        cmd = [
            "httpx-toolkit", "-l", tmp.name, "-silent",
            "-t", str(threads),
            "-timeout", str(timeout),
            "-retries", str(retries),
            *_header_flags(config),
        ]
        if ports:
            cmd.extend(["-ports", str(ports)])
        if filter_codes:
            cmd.extend(["-fc", str(filter_codes)])
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=600,
        )
        origins = []
        for line in proc.stdout.splitlines():
            o = _origin(normalize_url(line.strip()))
            if o and not _is_broken_tls_port_origin(o) and target_guard.is_allowed(o):
                origins.append(o)
        return origins
    except Exception as e:
        log.debug(f"Alive probe failed: {e}")
        return []
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def _python_probe_fallback(hosts, timeout=(6, 10)):
    """Last-resort OpenSSL-backed alive probe used ONLY when all httpx-toolkit passes
    return 0 live hosts (e.g. WAF dropping Go crypto/tls JA3 fingerprints)."""
    import concurrent.futures
    from utils.fetcher import probe_session
    from utils.net_guard import net_guard

    candidates = [h for h in hosts if h and target_guard.is_allowed(h)][:20]
    if not candidates:
        return []

    def _try_host(host):
        net_guard.wait_for_connection()
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            resp = None
            try:
                resp = probe_session.get(
                    url, timeout=timeout, verify=_request_verify(),
                    allow_redirects=False, stream=True,
                )
                status = resp.status_code
                if status and status < 500:
                    return url
            except Exception:
                continue
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
        return None

    found = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(candidates)))
    try:
        futs = [pool.submit(_try_host, h) for h in candidates]
        done, _ = concurrent.futures.wait(futs, timeout=45.0)
        for fut in done:
            try:
                res = fut.result()
                if res:
                    found.append(res)
            except Exception:
                pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return found


def find_alive_subdomains(domain, output_file, config, on_count=None, budget=None):
    """Run subfinder piped to httpx to get alive subdomains with recursive host discovery.

    Probes standard web ports (`https:443,http:80`) FIRST so TLS websites are never
    starved or timed out by slow/firewalled dev ports, then probes configured extra
    dev/staging ports with `-fc 400` (eliminating plain-HTTP-to-HTTPS 400 noise).
    If the fast passes find 0 live hosts, runs a gentle high-timeout rescue pass +
    Python OpenSSL fallback before declaring the target unreachable.
    """
    on_count = on_count or _noop_count
    log.info(f"Targeting: {domain}")
    target_guard.set_allowed_scope(roots=[domain])

    sub_t = config.get("subfinder", {}).get("threads", 10)
    sub_max_time = config.get("subfinder", {}).get("max_time_minutes", 180)
    sub_provider_cfg = (
        os.environ.get("SUBFINDER_PROVIDER_CONFIG")
        or config.get("subfinder", {}).get("provider_config")
    )
    httpx_cfg = config.get("httpx", {})
    http_t = httpx_cfg.get("threads", 50)
    http_timeout = int(httpx_cfg.get("timeout", 8))
    http_retries = int(httpx_cfg.get("retries", 1))
    http_ports = httpx_cfg.get("ports")
    http_timeout_hours = httpx_cfg.get("timeout_hours", 6)

    primary_ports, extra_ports = _split_ports(http_ports)

    import threading

    sub_cmd = ["subfinder", "-d", domain, "-silent", "-t", str(sub_t), "-max-time", str(sub_max_time)]
    if sub_provider_cfg and os.path.isfile(sub_provider_cfg):
        sub_cmd.extend(["-pc", sub_provider_cfg])

    httpx_cmd = [
        "httpx-toolkit", "-silent",
        "-t", str(http_t),
        "-timeout", str(http_timeout),
        "-retries", str(http_retries),
        "-ports", primary_ports,
        *_header_flags(config),
    ]

    subfinder_proc = subprocess.Popen(
        sub_cmd,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    httpx_proc = subprocess.Popen(
        httpx_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    public_candidates = []
    public_candidates_cap = 10000

    def _guard_pipe():
        """Filter subfinder hosts through target_guard before httpx-toolkit probes them,
        always ensuring the apex domain itself is probed even if passive sources omit it."""
        seen_sub = set()
        blocked_sub = 0

        def _emit_host(host):
            nonlocal blocked_sub
            if not host or host in seen_sub:
                return True
            seen_sub.add(host)
            if not target_guard.is_allowed(host):
                blocked_sub += 1
                return True
            if len(public_candidates) < public_candidates_cap:
                public_candidates.append(host)
            try:
                httpx_proc.stdin.write(host + "\n")
                httpx_proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                return False
            return True

        try:
            root_host = _canonical_host(domain)
            if root_host:
                _emit_host(root_host)
            for raw_line in subfinder_proc.stdout:
                if budget is not None and budget.stopped():
                    log.warning("[Phase 1] Scan budget deadline reached during subfinder; stopping enumeration.")
                    subfinder_proc.terminate()
                    break
                if not _emit_host(_canonical_host(raw_line)):
                    break
        except Exception as e:
            log.debug(f"[Phase 1] Subfinder pipe reader error: {e}")
        finally:
            log.info(f"[Phase 1] Subfinder finished: {len(seen_sub)} unique subdomain(s) ({blocked_sub} blocked)")
            try:
                httpx_proc.stdin.close()
            except Exception:
                pass

    feeder = threading.Thread(target=_guard_pipe, name="subfinder-guard-pipe", daemon=True)
    feeder.start()
    # httpx-toolkit has no native overall-duration flag; cap both processes by hand.
    pipe_timer = watchdog(httpx_proc, http_timeout_hours * 3600)
    sub_timer = watchdog(subfinder_proc, http_timeout_hours * 3600)

    origins_by_host = {}
    seen_hostnames = set()
    subdomains_seen = 0

    def _add_origin(origin):
        if not origin or _is_broken_tls_port_origin(origin):
            return
        host = _canonical_host(origin)
        if not host or not target_guard.is_allowed(host):
            return
        parsed = urlparse(origin)
        netloc_key = (parsed.netloc or host).lower()
        # Prefer https when the same host[:port] answers on both schemes; upgrading an
        # already-counted origin doesn't consume another slot of the budget.
        current = origins_by_host.get(netloc_key)
        if current is not None:
            if current.startswith("http://") and origin.startswith("https://"):
                origins_by_host[netloc_key] = origin
            return
        if budget is not None and not budget.allow_host():
            return
        origins_by_host[netloc_key] = origin
        seen_hostnames.add(host)

    aborted = False
    log.info("Finding subdomains...")
    try:
        for line in httpx_proc.stdout:
            if budget is not None and budget.stopped():
                log.warning("[Phase 1] Scan budget deadline reached during httpx; stopping enumeration.")
                subfinder_proc.terminate()
                httpx_proc.terminate()
                break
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
        sub_timer.cancel()

    for proc in [httpx_proc, subfinder_proc]:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    feeder.join(timeout=5)

    # Stage 1b: Probe non-standard dev/staging ports separately with `-fc 400` so they
    # never starve standard 80/443 HTTPS probing or inject plain-HTTP-on-TLS 400 noise.
    if not aborted and extra_ports and public_candidates and not (budget is not None and budget.stopped()):
        try:
            log.info(f"[Phase 1] Probing {len(public_candidates)} host(s) on extra ports ({extra_ports})...")
            extra_port_origins = _probe_alive(
                public_candidates,
                threads=http_t,
                config=config,
                timeout=min(http_timeout, 5),
                retries=http_retries,
                ports=extra_ports,
                filter_codes="400",
            )
            before_extra = len(origins_by_host)
            for origin in extra_port_origins:
                subdomains_seen += 1
                _add_origin(origin)
            added_extra = len(origins_by_host) - before_extra
            if added_extra:
                log.info(f"[Phase 1] Extra ports added {added_extra} additional live origin(s)")
            on_count(subdomains=subdomains_seen, live_hosts=len(origins_by_host))
        except Exception as e:
            log.debug(f"[Phase 1] Extra-port probe skipped: {e}")

    if not aborted:
        try:
            extra_hosts = [h for h in discover_additional_hosts(domain, sorted(origins_by_host.values()), config)
                           if h not in seen_hostnames]
            if extra_hosts:
                log.info(f"[Phase 1] Probing {len(extra_hosts)} newly discovered candidate host(s) with httpx-toolkit...")
                alive_extra = _probe_alive(
                    extra_hosts, http_t, config=config,
                    timeout=http_timeout, retries=http_retries, ports=primary_ports,
                )
                for origin in alive_extra:
                    _add_origin(origin)
                on_count(subdomains=subdomains_seen, live_hosts=len(origins_by_host))
                log.info(f"Discovered {len(extra_hosts)} additional related hosts ({len(alive_extra)} alive)")
        except Exception as e:
            log.warning(f"Additional host discovery skipped after error: {e}")

    # Stage 1d: Zero-host rescue pass (only runs when 0 live hosts were found — 0ms cost on normal scans).
    # Rescues slow origins, WAF-throttled domains, and hosts that reject Go's crypto/tls JA3 fingerprint.
    if not aborted and len(origins_by_host) == 0 and not (budget is not None and budget.stopped()):
        root_host = _canonical_host(domain)
        rescue_hosts = list(dict.fromkeys(
            h for h in [root_host, f"www.{root_host}" if root_host and not root_host.startswith("www.") else "", *public_candidates[:500]]
            if h
        ))
        if rescue_hosts:
            log.info(
                f"[Phase 1] Fast probe found 0 live hosts across {len(rescue_hosts)} candidate(s); "
                "running resilient fallback probe on ports 80,443 (timeout=12s, retries=2)..."
            )
            rescued = _probe_alive(
                rescue_hosts,
                threads=min(http_t, 15),
                config=config,
                timeout=12,
                retries=2,
                ports="https:443,http:80",
            )
            if not rescued:
                log.info("[Phase 1] httpx-toolkit fallback found 0 hosts; trying OpenSSL probe fallback...")
                rescued = _python_probe_fallback(rescue_hosts[:20])
            for origin in rescued:
                subdomains_seen += 1
                _add_origin(origin)
            if rescued:
                log.info(f"[Phase 1] Fallback rescue recovered {len(origins_by_host)} live origin(s)")
                on_count(subdomains=subdomains_seen, live_hosts=len(origins_by_host))

    target_guard.add_allowed_scope_hosts(seen_hostnames)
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


def _header_flags(config):
    """Build ['-H', 'Key: Value', ...] flags for httpx-toolkit / katana, injecting realistic
    browser defaults unless explicitly supplied by the operator."""
    flags = []
    seen_lower = set()
    headers = (config or {}).get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and k.strip() and v is not None:
                clean_k = k.strip().replace("\r", "").replace("\n", "")
                clean_v = str(v).replace("\r", "").replace("\n", "")
                seen_lower.add(clean_k.lower())
                flags.extend(["-H", f"{clean_k}: {clean_v}"])
    if "user-agent" not in seen_lower:
        flags.extend(["-H", f"User-Agent: {_DEFAULT_TOOL_UA}"])
    if "accept" not in seen_lower:
        flags.extend(["-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"])
    if "accept-language" not in seen_lower:
        flags.extend(["-H", "Accept-Language: en-US,en;q=0.9"])
    return flags


def _is_crawled_url_allowed(url: str) -> bool:
    """Validate a crawler/archive URL: must be public AND either in-scope for the target
    domain(s), or an explicit JS/source-map asset referenced during JS crawl."""
    from utils.patterns import is_js_file, is_js_map
    if not target_guard.is_allowed(url):
        return False
    if target_guard.is_in_crawl_scope(url):
        return True
    # Allow external JS bundles / source maps discovered by katana -jc on in-scope pages
    return is_js_file(url) or is_js_map(url)


def enumerate_historical_urls(domain, output_file, config, on_count=None, budget=None, write_lock=None, on_url=None, stop_event=None):
    """Optionally query historical URL archives via `gau` (Wayback/CommonCrawl/OTX)
    if installed on PATH, appending in-scope non-static URLs to *output_file*
    using a single buffered file handle (zero per-line open/close syscalls)."""
    import collections
    import shutil
    import threading
    from utils.patterns import is_static_asset, sanitize_discovered_url, route_template_key

    if not domain or not config.get("recon", {}).get("use_gau", True):
        return 0
    if shutil.which("gau") is None:
        return 0
    if budget is not None and budget.stopped():
        return 0
    if stop_event is not None and stop_event.is_set():
        return 0

    from utils.disk_set import DiskSet

    on_count = on_count or _noop_count
    max_per_route = int(config.get("recon", {}).get("gau_max_per_route_template", 8))
    route_counts = collections.Counter()
    log.info(f"Querying historical URL archives (gau) for {domain}...")
    proc = subprocess.Popen(
        ["gau", "--subs", "--fp", "--threads", "10", "--timeout", "45", "--retries", "2",
         "--blacklist", _KATANA_EXCLUDED_EXTENSIONS, domain],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    gau_timeout_min = int(config.get("recon", {}).get("gau_timeout_minutes", 45))
    timer = watchdog(proc, gau_timeout_min * 60)
    done_ev = threading.Event()

    if stop_event is not None:
        def _watch_stop():
            while not done_ev.is_set():
                if stop_event.wait(timeout=0.5):
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    return
        threading.Thread(target=_watch_stop, name="gau-stop-watcher", daemon=True).start()

    added_count = 0
    with DiskSet() as seen:
        try:
            with open(output_file, "a", encoding="utf-8", buffering=65536) as out_f:
                for line in proc.stdout:
                    if (budget is not None and budget.stopped()) or (stop_event is not None and stop_event.is_set()):
                        proc.terminate()
                        break
                    url = sanitize_discovered_url(line)
                    if not url or is_static_asset(url):
                        continue
                    if not target_guard.is_in_crawl_scope(url) or not target_guard.is_allowed(url):
                        continue
                    tmpl = route_template_key(url)
                    if tmpl is not None:
                        if route_counts[tmpl] >= max_per_route:
                            continue
                        route_counts[tmpl] += 1
                    if seen.add(url):
                        if write_lock is not None:
                            with write_lock:
                                out_f.write(url + "\n")
                        else:
                            out_f.write(url + "\n")
                        if on_url is not None:
                            on_url(url)
                        added_count += 1
        except KeyboardInterrupt:
            proc.terminate()
        finally:
            done_ev.set()
            timer.cancel()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        if added_count:
            log.info(f"Added {added_count} historical URLs from gau")
    return added_count


def enumerate_paths(path, output_file, config, on_count=None, budget=None, domain=None,
                    write_lock=None, on_url=None, run_gau=True):
    """Run katana on alive subdomains to find paths (and optionally gau in parallel when
    *domain* is given and *run_gau* is True). Keeps one buffered file handle open instead
    of reopening on every line."""
    import threading
    from utils.patterns import is_static_asset, sanitize_discovered_url

    on_count = on_count or _noop_count
    log.info(f"Targeting list: {path}")

    # Register alive hosts from `path` in target_guard's crawl scope so mode=2 (alive_hosts)
    # also scopes HTML crawling to the target hosts.
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                alive_hosts = [line.strip() for line in f if line.strip()]
            if domain:
                target_guard.set_allowed_scope(roots=[domain], hosts=alive_hosts)
            else:
                target_guard.add_allowed_scope_hosts(alive_hosts)
        except OSError:
            pass

    kat_cfg = config.get("katana", {})
    kat_c = kat_cfg.get("concurrency", 20)
    kat_p = kat_cfg.get("parallelism", 10)
    kat_d = kat_cfg.get("depth", 3)
    kat_timeout = int(kat_cfg.get("timeout", 10))
    kat_retry = int(kat_cfg.get("retry", 1))
    kat_duration = kat_cfg.get("crawl_duration", "6h")

    cmd = ["katana", "-list", path, "-silent", "-c", str(kat_c), "-p", str(kat_p), "-d", str(kat_d),
           "-fs", "rdn", "-timeout", str(kat_timeout), "-retry", str(kat_retry),
           # Drop binary/style assets at the source: they never contain dependencies
           "-ef", _KATANA_EXCLUDED_EXTENSIONS,
           # Hard cap so a stuck crawl can't hold a scan slot forever
           "-crawl-duration", str(kat_duration),
           *_header_flags(config)]
    if config.get("katana", {}).get("js_crawl", True):
        # Parse endpoints inside JS files so lazily loaded chunks and maps are found
        cmd.append("-jc")
    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    from utils.disk_set import DiskSet

    if write_lock is None:
        write_lock = threading.Lock()
    gau_added = [0]
    gau_thread = None

    # Ensure output_file exists (don't truncate if gau already started appending to it at t=0)
    if not os.path.exists(output_file):
        with open(output_file, "w", encoding="utf-8"):
            pass

    if domain and run_gau:
        def _run_gau():
            try:
                gau_added[0] = enumerate_historical_urls(
                    domain, output_file, config, on_count=None, budget=budget,
                    write_lock=write_lock, on_url=on_url,
                )
            except Exception as e:
                log.debug(f"[Phase 2] Parallel gau error: {e}")

        gau_thread = threading.Thread(target=_run_gau, name="gau-parallel", daemon=True)
        gau_thread.start()

    count = 0
    aborted = False
    log.info(
        "[Phase 2] Crawling paths with Katana (and gau in parallel)..."
        if (domain and run_gau)
        else "[Phase 2] Crawling paths with Katana..."
    )
    with DiskSet() as unique_paths:
        try:
            with open(output_file, "a", encoding="utf-8", buffering=65536) as out_f:
                for line in process.stdout:
                    if budget is not None and budget.stopped():
                        log.warning("Scan deadline reached — stopping path crawl with paths collected so far.")
                        process.terminate()
                        break
                    path_str = sanitize_discovered_url(line)
                    if not path_str or is_static_asset(path_str):
                        continue
                    if _is_crawled_url_allowed(path_str) and unique_paths.add(path_str):
                        with write_lock:
                            out_f.write(path_str + "\n")
                        if on_url is not None:
                            on_url(path_str)
                        count += 1
                        if count % 250 == 0:
                            log.info(f"[Phase 2] Katana crawled {count} unique paths so far...")
                        on_count(files_found=count + gau_added[0])
        except KeyboardInterrupt:
            log.warning("Ctrl+C detected! Skipping Path Enumeration...")
            aborted = True
            process.terminate()

    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()

    if gau_thread is not None:
        gau_thread.join()

    total_found = count + gau_added[0]
    on_count(files_found=total_found)

    if not aborted:
        log.info(f"Finding paths... (Found: {total_found} [katana={count}, gau={gau_added[0]}]) - Done!")

    return total_found
