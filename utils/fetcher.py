import hashlib
import json
import random
import threading
import time
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import os
from urllib.parse import urljoin, urlparse
from utils.fast_io import fast_mkstemp, json_loads
from utils.logger import get_logger
from utils.color import highlight
from utils.net_guard import net_guard
from utils import target_guard
from src.backend.core.failure_tracker import record_active_download
log = get_logger()

try:
    import httpx as _httpx
except ImportError:
    _httpx = None

try:
    import h2 as _h2  # noqa: F401
    _HTTP2_AVAILABLE = True
except ImportError:
    _HTTP2_AVAILABLE = False

# Responses larger than this are not useful for dependency extraction and can
# exhaust memory when workers download concurrently.
MAX_RESPONSE_BYTES = int(os.environ.get("MODULE_FINDER_MAX_RESPONSE_BYTES", 25 * 1024 * 1024))

MAX_REDIRECTS = 5

# Pool of realistic desktop browser User-Agents rotated across requests unless
# the operator explicitly supplies a custom User-Agent header.
_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
)
_custom_user_agent = False


class _HostRateLimiter:
    """Thread-safe per-host pacer with ticket-slot reservation and adaptive 429 cooldowns."""

    def __init__(self, rps: float = 20.0):
        self.min_interval = 1.0 / rps if rps > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}
        self._backoff_level: dict[str, int] = {}

    def acquire(self, host: str) -> None:
        if not host or self.min_interval <= 0:
            return
        host = host.lower()
        with self._lock:
            now = time.monotonic()
            allowed_at = self._next_allowed.get(host, 0.0)
            slot = max(now, allowed_at)
            if len(self._next_allowed) > 10000:
                self._next_allowed.clear()
            self._next_allowed[host] = slot + self.min_interval
            wait_s = slot - now
        if wait_s > 0:
            time.sleep(min(wait_s, 15.0))

    def on_throttled(self, host: str, retry_after: str | None = None) -> None:
        if not host:
            return
        host = host.lower()
        cooldown = None
        if retry_after:
            try:
                cooldown = min(max(float(retry_after), 1.0), 30.0)
            except ValueError:
                pass
        with self._lock:
            level = min(self._backoff_level.get(host, 0) + 1, 4)
            self._backoff_level[host] = level
            if cooldown is None:
                cooldown = min(1.5 ** level, 15.0)
            target_time = time.monotonic() + cooldown
            if target_time > self._next_allowed.get(host, 0.0):
                self._next_allowed[host] = target_time

    def on_success(self, host: str) -> None:
        if not host:
            return
        host = host.lower()
        with self._lock:
            if host in self._backoff_level:
                self._backoff_level.pop(host, None)


_host_limiter = _HostRateLimiter(
    rps=float(os.environ.get("MODULE_FINDER_HOST_RPS", "20.0") or "20.0")
)


def _request_verify() -> bool:
    """Return true unless the operator explicitly opts out via env override."""
    value = os.environ.get("MODULE_FINDER_TLS_VERIFY", "true").strip().lower()
    return value not in {"0", "false", "no", "off", "disable", "disabled"}


# Shared module-level session with fast-fail retry adapter for all backend parsers.
# total=1 caps retries so a dead historical URL or firewalled host fails fast
# instead of pinning a worker thread across 3 full retry cycles.
session = requests.Session()
_retry = Retry(total=1, connect=1, read=1, status=1, backoff_factor=0.3,
               status_forcelist=[502, 504], respect_retry_after_header=False)
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=150, pool_maxsize=200)
session.mount('http://', _adapter)
session.mount('https://', _adapter)
_DEFAULT_BROWSER_HEADERS = {
    "User-Agent": _USER_AGENTS[0],
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

session.headers.update(_DEFAULT_BROWSER_HEADERS)

# Dedicated fast no-retry Keep-Alive session for Phase 1 discovery & Phase 3 SPA probing.
# Avoids creating fresh TCP+TLS connections on every single probe while keeping retries=0.
probe_session = requests.Session()
_probe_adapter = HTTPAdapter(max_retries=0, pool_connections=100, pool_maxsize=150)
probe_session.mount('http://', _probe_adapter)
probe_session.mount('https://', _probe_adapter)
probe_session.headers.update(_DEFAULT_BROWSER_HEADERS)

# Shared HTTP/2 multiplexed sync httpx.Client (lazy-created when httpx+h2 are installed)
# so target downloads automatically multiplex over single TLS connections per host.
_h2_client = None
_h2_client_lock = threading.Lock()
_orig_session_get = session.get
_orig_cls_session_get = requests.Session.get


def _get_h2_client():
    global _h2_client
    if _httpx is None or not _HTTP2_AVAILABLE:
        return None
    if _h2_client is not None:
        return _h2_client
    with _h2_client_lock:
        if _h2_client is None:
            _h2_client = _httpx.Client(
                http2=True,
                verify=_request_verify(),
                follow_redirects=False,
                headers=dict(session.headers),
                limits=_httpx.Limits(max_connections=200, max_keepalive_connections=100),
            )
    return _h2_client


class _HttpxResponseAdapter:
    """Thin requests.Response-compatible wrapper around a streaming httpx.Response."""

    def __init__(self, stream_ctx, resp):
        self._stream_ctx = stream_ctx
        self._resp = resp
        self.status_code = resp.status_code
        self.headers = resp.headers
        self.encoding = resp.encoding
        self.url = str(resp.url)
        self.raw = None

    def raise_for_status(self):
        if self.status_code >= 400:
            err = requests.exceptions.HTTPError(
                f"{self.status_code} Error for url: {self.url}", response=self
            )
            raise err

    def iter_content(self, chunk_size=65536):
        return self._resp.iter_bytes(chunk_size=chunk_size)

    def json(self):
        return json_loads(self._resp.read())

    @property
    def text(self):
        return self._resp.read().decode("utf-8", errors="replace")

    def close(self):
        if self._stream_ctx is not None:
            try:
                self._stream_ctx.__exit__(None, None, None)
            except Exception:
                pass
            self._stream_ctx = None


def configure_request_headers(headers: dict | None) -> None:
    """Apply per-scan custom HTTP headers (e.g. Cookie, Authorization, X-Bug-Bounty)
    to the target-fetching sessions (never sent to public package registries)."""
    global _custom_user_agent, _h2_client
    if not headers or not isinstance(headers, dict):
        return
    for key, value in headers.items():
        if isinstance(key, str) and key.strip() and value is not None:
            k = key.strip().replace("\r", "").replace("\n", "")
            v = str(value).replace("\r", "").replace("\n", "")
            if k.lower() == "user-agent":
                _custom_user_agent = True
            session.headers[k] = v
            probe_session.headers[k] = v
    with _h2_client_lock:
        if _h2_client is not None:
            _h2_client.headers.update(dict(session.headers))


class ResponseTooLarge(Exception):
    pass


class ResponseTimedOut(TimeoutError):
    pass


def _total_deadline(timeout) -> float:
    """Compute a hard wall-clock download deadline (protects against Slowloris/tarpits)."""
    if isinstance(timeout, tuple) and len(timeout) >= 2:
        base = float(timeout[1] or 12)
    elif isinstance(timeout, (int, float)) and timeout > 0:
        base = float(timeout)
    else:
        base = 30.0
    return time.monotonic() + max(base * 3.0, 45.0)


def _content_length(response):
    try:
        value = response.headers.get("Content-Length")
        return int(value) if isinstance(value, (str, bytes, int)) else None
    except (TypeError, ValueError, AttributeError):
        return None


def _read_streamed_bytes(response, deadline: float | None = None):
    """Read a streaming response incrementally, aborting on MAX_RESPONSE_BYTES or wall-clock deadline."""
    limit = MAX_RESPONSE_BYTES
    chunks = []
    total = 0
    for chunk in response.iter_content(chunk_size=65536):
        if deadline is not None and time.monotonic() > deadline:
            raise ResponseTimedOut("response body download exceeded wall-clock deadline")
        if not chunk:
            continue
        total += len(chunk)
        if limit > 0 and total > limit:
            raise ResponseTooLarge(f"response exceeded {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_body(response, deadline: float | None = None):
    """Decode a response without triggering charset auto-detection on large bodies.

    requests falls back to charset_normalizer when the server sends no charset,
    which is extremely slow on multi-megabyte bundles. Source code is UTF-8 in
    practice, so decode it directly when no charset was declared.
    """
    encoding = getattr(response, "encoding", None)
    if isinstance(response, (requests.Response, _HttpxResponseAdapter)):
        content = _read_streamed_bytes(response, deadline=deadline)
    else:
        content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        if MAX_RESPONSE_BYTES > 0 and len(content) > MAX_RESPONSE_BYTES:
            raise ResponseTooLarge(f"response is {len(content)} bytes (limit {MAX_RESPONSE_BYTES})")
        if not isinstance(encoding, str) or encoding.lower() in {"iso-8859-1", "latin-1"}:
            # ISO-8859-1 is requests' default for text/* without a charset, not a real declaration.
            return content.decode("utf-8", errors="replace")
        try:
            return content.decode(encoding, errors="replace")
        except LookupError:
            return content.decode("utf-8", errors="replace")
    return response.text


_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_RETRYABLE_STATUSES = {429, 502, 503, 504}


def _parse_retry_after(value: str | None, cap: float = 5.0) -> float | None:
    if not value:
        return None
    try:
        return min(max(float(value), 0.5), cap)
    except (ValueError, TypeError):
        return None


def _get_validated(url, timeout):
    """GET *url*, following redirects by hand (up to MAX_REDIRECTS), re-validating
    every hop against target_guard, pacing per-host requests, and rotating UAs.

    Uses HTTP/2 multiplexing via httpx when available (and unpatched), with automatic
    HTTP/1.1 fallback (`requests.Session`) on HTTP/2 protocol/transport errors and a
    single bounded retry on 429/502/503/504 so throttled/transient files are not dropped.
    """
    if isinstance(timeout, (int, float)):
        req_timeout = (min(8.0, float(timeout)), max(float(timeout), 5.0))
    else:
        req_timeout = timeout
    target_guard.check_url(url)
    # Honor unit-test monkeypatching of `fetcher.session.get` or `requests.Session.get`.
    unpatched = (session.get == _orig_session_get) and (requests.Session.get is _orig_cls_session_get)
    h2 = _get_h2_client() if unpatched else None
    httpx_timeout = (
        _httpx.Timeout(
            connect=req_timeout[0],
            read=req_timeout[1],
            write=req_timeout[0],
            pool=max(15.0, float(req_timeout[0]) * 2.0),
        )
        if (h2 is not None and isinstance(req_timeout, tuple))
        else req_timeout
    )
    for _ in range(MAX_REDIRECTS + 1):
        host = urlparse(url).hostname or ""
        response = None
        for attempt in range(2):
            _host_limiter.acquire(host)
            req_headers = None if _custom_user_agent else {"User-Agent": random.choice(_USER_AGENTS)}
            response = None
            try:
                if h2 is not None and attempt == 0:
                    try:
                        stream_ctx = h2.stream("GET", url, timeout=httpx_timeout, headers=req_headers)
                        resp = stream_ctx.__enter__()
                        response = _HttpxResponseAdapter(stream_ctx, resp)
                    except Exception:
                        # Cleanly fall back to HTTP/1.1 (`requests.Session`) on H2 protocol
                        # errors, pool contention, or transient connection glitches.
                        response = session.get(
                            url, timeout=req_timeout, verify=_request_verify(),
                            allow_redirects=False, stream=True, headers=req_headers,
                        )
                else:
                    response = session.get(
                        url, timeout=req_timeout, verify=_request_verify(),
                        allow_redirects=False, stream=True, headers=req_headers,
                    )

                status = response.status_code
                retry_hdr = response.headers.get("Retry-After") if hasattr(response, "headers") else None
                if status == 429 or (status == 503 and retry_hdr):
                    _host_limiter.on_throttled(host, retry_hdr)
                elif status < 400:
                    _host_limiter.on_success(host)

                # Retry once on transient 429/502/503/504 so the throttled file itself isn't lost.
                if status in _RETRYABLE_STATUSES and attempt == 0:
                    delay = _parse_retry_after(retry_hdr, cap=5.0) if status in (429, 503) else 0.6
                    if delay is None:
                        delay = 1.5 if status == 429 else 0.6
                    response.close()
                    response = None
                    time.sleep(delay)
                    continue

                location = response.headers.get("Location") if status in _REDIRECT_STATUSES else None
                if not location:
                    return response
                response.close()
                response = None
                break
            except BaseException:
                if response is not None:
                    try:
                        response.close()
                    except Exception:
                        pass
                raise
        url = urljoin(url, location)
        target_guard.check_url(url)
    raise requests.exceptions.TooManyRedirects(f"exceeded {MAX_REDIRECTS} redirects")


def in_memory_fetch(
    url: str,
    timeout: int = 30,
    silent: bool = False,
    as_json: bool = False,
    allowed_content_types: tuple[str, ...] | None = None,
):
    """Fetch an http(s) URL into memory (SSRF-guarded, NetGuard-aware, size-capped).

    When *allowed_content_types* is provided and the server declares a Content-Type
    that does not match any prefix in *allowed_content_types*, the response is closed
    immediately without downloading the body (missing Content-Type is still downloaded).
    """
    if not url.startswith(("http://", "https://")):
        record_active_download(url, error="only http(s) URLs are allowed")
        if not silent: log.warning(f"Refused non-HTTP(S) address: '{highlight(url)}'")
        return None

    response = None
    try:
        # Block here if the internet is currently down; resumes automatically
        # when connectivity is restored — no data is lost or skipped.
        net_guard.wait_for_connection()
        response = _get_validated(url, timeout)
        response.raise_for_status()
        if allowed_content_types:
            ctype = response.headers.get("Content-Type")
            if isinstance(ctype, str) and ctype.strip():
                mime = ctype.split(";", 1)[0].strip().lower()
                if not any(mime.startswith(prefix) for prefix in allowed_content_types):
                    return None
        length = _content_length(response)
        if MAX_RESPONSE_BYTES > 0 and length is not None and length > MAX_RESPONSE_BYTES:
            raise ResponseTooLarge(f"Content-Length {length} exceeds limit {MAX_RESPONSE_BYTES}")
        retries = getattr(getattr(response, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        deadline = _total_deadline(timeout)
        try:
            if as_json:
                text = _decode_body(response, deadline=deadline)
                result = json_loads(text) if isinstance(text, str) else response.json()
            else:
                result = _decode_body(response, deadline=deadline)
        except (requests.exceptions.JSONDecodeError, json.JSONDecodeError, ValueError) as e:
            record_active_download(
                url, status=response.status_code, error=f"Invalid JSON: {e}",
                retry_count=retry_count,
            )
            if not silent: log.error(f"Invalid JSON in '{highlight(url)}'")
            return None
        record_active_download(
            url, status=response.status_code, retry_count=retry_count
        )
        return result
    except target_guard.BlockedTarget as e:
        record_active_download(url, error=str(e))
        if not silent: log.warning(f"Blocked redirect target for '{highlight(url)}': {e}")
        return None
    except Exception as e:
        err_resp = getattr(e, "response", None)
        retries = getattr(getattr(err_resp, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        record_active_download(
            url, status=getattr(err_resp, "status_code", None),
            error=e, retry_count=retry_count,
        )
        if not silent: log.warning(f"Failed to fetch '{highlight(url)}': {e}")
        return None
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


# Never include `application/octet-stream` here: S3/CloudFront/GCS and misconfigured
# web servers frequently serve valid `.js`, `.mjs`, `.py`, `.php`, and `.java` files as
# `application/octet-stream`.
_BINARY_MIME_PREFIXES = (
    "image/", "video/", "audio/", "font/", "application/pdf",
    "application/zip", "application/gzip", "application/x-gzip",
    "text/css",
)


def fetch_to_temp_file(
    url: str,
    timeout: int = 30,
    silent: bool = False,
    suffix: str = ".src",
    reject_binary_mimes: bool = True,
    return_hash: bool = False,
):
    """Stream an http(s) URL directly to a temporary file (prefers `/dev/shm` tmpfs, O(64 KB) RAM).

    Rejects binary/media/CSS responses on response headers before writing a single byte.
    When *return_hash* is True, computes the `blake2b` digest while streaming (zero extra pass)
    and returns `(tmp_path, digest_bytes)` or `(None, None)`.
    """
    if not url.startswith(("http://", "https://")):
        record_active_download(url, error="only http(s) URLs are allowed")
        if not silent: log.warning(f"Refused non-HTTP(S) address: '{highlight(url)}'")
        return (None, None) if return_hash else None

    response = None
    tmp_path = None
    try:
        net_guard.wait_for_connection()
        response = _get_validated(url, timeout)
        response.raise_for_status()
        if reject_binary_mimes:
            ctype = response.headers.get("Content-Type")
            if isinstance(ctype, str) and ctype.strip():
                mime = ctype.split(";", 1)[0].strip().lower()
                if any(mime.startswith(p) for p in _BINARY_MIME_PREFIXES):
                    return (None, None) if return_hash else None
        length = _content_length(response)
        if MAX_RESPONSE_BYTES > 0 and length is not None and length > MAX_RESPONSE_BYTES:
            raise ResponseTooLarge(f"Content-Length {length} exceeds limit {MAX_RESPONSE_BYTES}")

        retries = getattr(getattr(response, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())

        fd, tmp_path = fast_mkstemp(prefix="mf_dl_", suffix=suffix)
        total = 0
        deadline = _total_deadline(timeout)
        hasher = hashlib.blake2b(digest_size=16) if return_hash else None
        with os.fdopen(fd, "wb") as out_f:
            if isinstance(response, (requests.Response, _HttpxResponseAdapter)):
                for chunk in response.iter_content(chunk_size=65536):
                    if time.monotonic() > deadline:
                        raise ResponseTimedOut("response download exceeded wall-clock deadline")
                    if not chunk:
                        continue
                    total += len(chunk)
                    if MAX_RESPONSE_BYTES > 0 and total > MAX_RESPONSE_BYTES:
                        raise ResponseTooLarge(f"response exceeded {MAX_RESPONSE_BYTES} bytes")
                    if hasher is not None:
                        hasher.update(chunk)
                    out_f.write(chunk)
            else:
                text = _decode_body(response, deadline=deadline)
                data = text.encode("utf-8", errors="replace") if isinstance(text, str) else bytes(text or b"")
                if hasher is not None:
                    hasher.update(data)
                out_f.write(data)

        record_active_download(url, status=response.status_code, retry_count=retry_count)
        if return_hash:
            return tmp_path, hasher.digest()
        return tmp_path
    except target_guard.BlockedTarget as e:
        record_active_download(url, error=str(e))
        if not silent: log.warning(f"Blocked redirect target for '{highlight(url)}': {e}")
    except Exception as e:
        err_resp = getattr(e, "response", None)
        retries = getattr(getattr(err_resp, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        record_active_download(
            url, status=getattr(err_resp, "status_code", None),
            error=e, retry_count=retry_count,
        )
        if not silent: log.warning(f"Failed to fetch '{highlight(url)}': {e}")
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
    if tmp_path and os.path.exists(tmp_path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return (None, None) if return_hash else None


# ── Registry existence check ──────────────────────────────────────────────

# Separate lightweight session for registry checks.
# Does NOT use the aggressive retry adapter (we handle retries + backoff ourselves
# in the RegistryResolver so we can react to 429 / 503 properly).
# The pool is sized above the resolver's worker count to avoid connection churn.
# Registry hosts are fixed, trusted endpoints (npm, PyPI, OSV, ...), not
# target-controlled, so these helpers don't go through target_guard.
_registry_session = requests.Session()
_registry_adapter = HTTPAdapter(pool_connections=40, pool_maxsize=100)
_registry_session.mount("http://", _registry_adapter)
_registry_session.mount("https://", _registry_adapter)
_registry_session.headers.update({"User-Agent": "Mozilla/5.0 (ModuleFinder/2.5)"})


def make_async_registry_client():
    """Return an `httpx.AsyncClient(http2=True)` when httpx is installed, else None."""
    if _httpx is None:
        return None
    return _httpx.AsyncClient(
        http2=_HTTP2_AVAILABLE,
        verify=_request_verify(),
        follow_redirects=True,
        headers={"User-Agent": "Mozilla/5.0 (ModuleFinder/2.5)"},
        limits=_httpx.Limits(max_connections=120, max_keepalive_connections=60),
    )


def make_async_target_client():
    """Return an `httpx.AsyncClient(http2=True)` for target HTTP/2 downloads when installed."""
    if _httpx is None:
        return None
    base_headers = dict(session.headers)
    return _httpx.AsyncClient(
        http2=_HTTP2_AVAILABLE,
        verify=_request_verify(),
        follow_redirects=False,
        headers=base_headers,
        limits=_httpx.Limits(max_connections=150, max_keepalive_connections=80),
    )


def registry_session() -> requests.Session:
    """Expose the shared keep-alive registry/feed session (used by OSV, Wordfence, KEV, EPSS)."""
    return _registry_session


def registry_check(url: str, method: str = "HEAD", timeout: int = 10):
    """Check whether a URL returns 200 (exists) or 404 (not found).

    Returns:
        True  — HTTP 200 (package exists on the public registry)
        False — HTTP 404 (package not found)
        None  — Network error, timeout, or 429/503 (caller should retry)
    """
    net_guard.wait_for_connection()
    try:
        resp = _registry_session.request(
            method,
            url,
            timeout=timeout,
            verify=_request_verify(),
            allow_redirects=True,
        )
        if resp.status_code == 200:
            return True
        if resp.status_code == 404:
            return False
        # Only a definitive not-found response establishes that a package is
        # absent. Rate limits, authorization failures, and server errors are
        # inconclusive and must not be classified as private/unclaimed.
        return None
    except Exception:
        return None


def registry_get_json(url: str, timeout: int = 10):
    """GET a registry JSON document. Returns (status_code, json_or_None); status None on network error."""
    net_guard.wait_for_connection()
    try:
        resp = _registry_session.get(url, timeout=timeout, verify=_request_verify())
        try:
            body = resp.json() if resp.status_code == 200 else None
        except ValueError:
            body = None
        return resp.status_code, body
    except Exception:
        return None, None


def registry_post_json(url: str, payload: dict, timeout: int = 30):
    """POST JSON to a trusted registry/advisory API (e.g. OSV.dev) using the shared session and TLS policy."""
    net_guard.wait_for_connection()
    resp = _registry_session.post(url, json=payload, timeout=timeout, verify=_request_verify())
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return resp.json()
