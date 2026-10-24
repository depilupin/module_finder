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

import ipaddress
import os
import socket
from urllib.parse import urlparse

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
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def resolve_all(host: str) -> set[str]:
    """Return every IP address *host* resolves to. Raises BlockedTarget if it fails to resolve."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError) as e:
        raise BlockedTarget(f"could not resolve host: {host}") from e
    return {info[4][0] for info in infos}


def _check_host_ips(host: str) -> None:
    host = host.lower().rstrip(".")
    if not host:
        raise BlockedTarget("empty host")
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
    if _allow_private():
        return
    value = host
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    _check_host_ips(value)


def check_url(url: str) -> None:
    """Raise BlockedTarget if *url* is not a public http(s) address."""
    if _allow_private():
        return
    parsed = urlparse(url)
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
