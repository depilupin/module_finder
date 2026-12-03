"""SSRF guard: refuse to let the scanner fetch non-public addresses.

This is defense in depth. The primary protection is the egress firewall
described in DEPLOY.md §2 — this check can be bypassed by DNS rebinding
(the name can resolve differently between this check and the actual
connection) and should never be the only control in front of untrusted targets.

Call `check_url` / `check_host` wherever a target-controlled address is about
to be dereferenced (an HTTP request, a redirect, a discovered link). Set
MODULE_FINDER_ALLOW_PRIVATE_TARGETS=true to disable this for local testing
against targets on a private network.
"""

import fnmatch
import ipaddress
import os
import socket
import threading
import time
from urllib.parse import urlparse

_DNS_CACHE_TTL = 300.0
_dns_cache: dict[str, tuple[float, set[str] | None]] = {}
_dns_cache_lock = threading.Lock()
_dns_inflight: dict[str, threading.Event] = {}
_excluded_patterns: list[str] = []
_excluded_lock = threading.Lock()
_scope_roots: set[str] = set()
_scope_hosts: set[str] = set()
_scope_lock = threading.Lock()

_METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "metadata",
    "169.254.169.254", "fd00:ec2::254",  # AWS IMDS (IPv4 and IPv6)
    "100.100.100.200",  # Alibaba Cloud metadata
}


class BlockedTarget(ValueError):
    """The address is not an allowed public http(s) target."""


def _allow_private() -> bool:
    return os.environ.get("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "false").strip().lower() in \
        {"1", "true", "yes", "on"}


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip(ip.ipv4_mapped):
            return True
    return (
        not ip.is_global
        or ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def clear_dns_cache() -> None:
    """Clear the in-memory DNS resolution cache."""
    with _dns_cache_lock:
        _dns_cache.clear()


def resolve_all(host: str) -> set[str]:
    """Return every IP address *host* resolves to (cached with single-flight dedup).
    Raises BlockedTarget if it fails or times out."""
    key = host.lower().rstrip(".")
    for _attempt in range(3):
        now = time.monotonic()
        with _dns_cache_lock:
            entry = _dns_cache.get(key)
            if entry is not None and entry[0] > now:
                if entry[1] is None:
                    raise BlockedTarget(f"could not resolve host: {host}")
                return set(entry[1])
            inflight = _dns_inflight.get(key)
            if inflight is None:
                inflight = threading.Event()
                _dns_inflight[key] = inflight
                is_owner = True
            else:
                is_owner = False
        if not is_owner:
            # Another thread is already resolving this exact host; wait boundedly
            # instead of firing N duplicate getaddrinfo() syscalls.
            if not inflight.wait(timeout=10.0):
                continue
            continue

        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            # EAI_AGAIN is a transient resolver timeout/overload (common inside Docker
            # under concurrent DNS bursts) — retry once briefly and never poison the
            # 30s negative cache with a transient failure.
            if e.errno == socket.EAI_AGAIN:
                time.sleep(0.25)
                try:
                    infos = socket.getaddrinfo(host, None)
                except (socket.gaierror, UnicodeError) as e2:
                    if getattr(e2, "errno", None) != socket.EAI_AGAIN:
                        with _dns_cache_lock:
                            _dns_cache[key] = (time.monotonic() + min(_DNS_CACHE_TTL, 30.0), None)
                    raise BlockedTarget(f"could not resolve host: {host}") from e2
            else:
                with _dns_cache_lock:
                    _dns_cache[key] = (time.monotonic() + min(_DNS_CACHE_TTL, 30.0), None)
                raise BlockedTarget(f"could not resolve host: {host}") from e
        except UnicodeError as e:
            with _dns_cache_lock:
                _dns_cache[key] = (time.monotonic() + min(_DNS_CACHE_TTL, 30.0), None)
            raise BlockedTarget(f"could not resolve host: {host}") from e
        finally:
            # Always clear inflight and wake waiters even on BaseException / KeyboardInterrupt.
            with _dns_cache_lock:
                if _dns_inflight.get(key) is inflight:
                    _dns_inflight.pop(key, None)
            inflight.set()

        ips = {info[4][0] for info in infos}
        with _dns_cache_lock:
            if len(_dns_cache) > 10000:
                _dns_cache.clear()
            _dns_cache[key] = (time.monotonic() + _DNS_CACHE_TTL, ips)
        return set(ips)

    raise BlockedTarget(f"DNS resolution timed out for host: {host}")


def prewarm_dns(hosts: list[str] | set[str], max_workers: int = 50, timeout: float = 15.0) -> None:
    """Concurrently pre-resolve a batch of hostnames to populate the DNS cache,
    capped at *timeout* seconds and never blocking on shutdown(wait=True)."""
    if _allow_private():
        return
    unique = []
    now = time.monotonic()
    with _dns_cache_lock:
        for h in hosts:
            key = _extract_hostname(str(h))
            if not key:
                continue
            entry = _dns_cache.get(key)
            if entry is None or entry[0] <= now:
                unique.append(key)
    unique = list(dict.fromkeys(unique))
    if len(unique) <= 1:
        return
    import concurrent.futures

    def _probe(h: str):
        try:
            resolve_all(h)
        except BlockedTarget:
            pass

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(unique)))
    try:
        futs = [pool.submit(_probe, h) for h in unique]
        concurrent.futures.wait(futs, timeout=timeout)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def set_excluded_hosts(patterns: list[str] | None) -> None:
    """Configure out-of-scope host patterns (exact host or wildcard like '*.staging.example.com')."""
    cleaned = [p.strip().lower().rstrip(".") for p in (patterns or []) if p and p.strip()]
    with _excluded_lock:
        _excluded_patterns[:] = cleaned


def set_allowed_scope(roots: list[str] | set[str] | None = None, hosts: list[str] | set[str] | None = None) -> None:
    """Configure in-scope root domains and explicit hosts for HTML page crawling."""
    with _scope_lock:
        _scope_roots.clear()
        _scope_hosts.clear()
        for r in (roots or ()):
            h = _extract_hostname(str(r))
            if h:
                _scope_roots.add(h)
        for item in (hosts or ()):
            h = _extract_hostname(str(item))
            if h:
                _scope_hosts.add(h)


def add_allowed_scope_hosts(hosts: list[str] | set[str]) -> None:
    """Register additional discovered in-scope hosts (e.g. from Phase 1 alive origins)."""
    with _scope_lock:
        for item in (hosts or ()):
            h = _extract_hostname(str(item))
            if h:
                _scope_hosts.add(h)


def _extract_hostname(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if "://" in value:
        try:
            return (urlparse(value).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    return value.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")


def is_in_crawl_scope(value: str) -> bool:
    """True when *value* belongs to the configured scan root domain(s) or discovered alive hosts.
    If no crawl scope has been configured, returns True (unrestricted)."""
    host = _extract_hostname(value)
    if not host:
        return False
    with _scope_lock:
        if not _scope_roots and not _scope_hosts:
            return True
        if host in _scope_hosts or host in _scope_roots:
            return True
        for root in _scope_roots:
            if host == root or host.endswith("." + root):
                return True
    return False


def _is_excluded_host(host: str) -> bool:
    with _excluded_lock:
        patterns = list(_excluded_patterns)
    for pat in patterns:
        if host == pat or fnmatch.fnmatch(host, pat):
            return True
    return False


def _check_host_ips(host: str) -> None:
    host = host.lower().rstrip(".")
    if not host:
        raise BlockedTarget("empty host")
    if _is_excluded_host(host):
        raise BlockedTarget(f"out-of-scope excluded host: {host}")
    if host == "localhost" or host in _METADATA_HOSTS or host.endswith((".internal", ".local")):
        raise BlockedTarget(f"blocked metadata/internal host: {host}")
    for ip_str in resolve_all(host):
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise BlockedTarget(f"host {host} resolved to an unparsable address: {ip_str}")
        if _is_blocked_ip(ip):
            raise BlockedTarget(f"host {host} resolves to a non-public address: {ip_str}")


def check_host(host: str) -> None:
    """Raise BlockedTarget unless *host* (bare hostname, or "host:port"/"scheme://host...") is public."""
    value = host
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    cleaned = value.lower().rstrip(".")
    if cleaned and _is_excluded_host(cleaned):
        raise BlockedTarget(f"out-of-scope excluded host: {cleaned}")
    if _allow_private():
        return
    _check_host_ips(value)


def check_url(url: str) -> None:
    """Raise BlockedTarget if *url* is not a public http(s) address."""
    parsed = urlparse(url)
    if parsed.hostname and _is_excluded_host(parsed.hostname.lower().rstrip(".")):
        raise BlockedTarget(f"out-of-scope excluded host: {parsed.hostname}")
    if _allow_private():
        return
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget(f"scheme not allowed: {parsed.scheme!r}")
    if not parsed.hostname:
        raise BlockedTarget("no host in URL")
    _check_host_ips(parsed.hostname)


def is_allowed(value: str) -> bool:
    """Non-raising check. True if *value* (a URL or a bare host) is a public address."""
    try:
        if "://" in value:
            check_url(value)
        else:
            check_host(value)
        return True
    except BlockedTarget:
        return False
