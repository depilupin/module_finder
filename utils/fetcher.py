import json
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import os
from urllib.parse import urljoin
from utils.logger import get_logger
from utils.color import highlight
from utils.net_guard import net_guard
from utils import target_guard
from src.backend.core.failure_tracker import record_active_download
log = get_logger()

# Responses larger than this are not useful for dependency extraction and can
# exhaust memory when 50 workers download concurrently.
MAX_RESPONSE_BYTES = int(os.environ.get("MODULE_FINDER_MAX_RESPONSE_BYTES", 25 * 1024 * 1024))

MAX_REDIRECTS = 5

# Reading an arbitrary local file by "URL" is only safe for the interactive CLI,
# where the operator supplies the path themselves. Every API-driven scan leaves
# this off (the default), so a target can never make the scanner read its own disk.
_allow_local_files = False


def enable_local_files():
    """Allow non-http(s) addresses to be read from the local filesystem. CLI only."""
    global _allow_local_files
    _allow_local_files = True


def _request_verify() -> bool:
    """Return true unless the operator explicitly opts out via env override."""
    value = os.environ.get("MODULE_FINDER_TLS_VERIFY", "true").strip().lower()
    return value not in {"0", "false", "no", "off", "disable", "disabled"}


# Shared module-level session with retry adapter for all backend parsers.
# total caps every retry kind (connect/read/status) so a single failing URL
# cannot pin a worker thread for minutes.
session = requests.Session()
_retry = Retry(total=3, connect=3, read=2, status=2, backoff_factor=0.5,
               status_forcelist=[502, 503, 504], respect_retry_after_header=False)
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=100, pool_maxsize=100)
session.mount('http://', _adapter)
session.mount('https://', _adapter)
session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})


class ResponseTooLarge(Exception):
    pass


def _content_length(response):
    try:
        value = response.headers.get("Content-Length")
        return int(value) if isinstance(value, (str, bytes, int)) else None
    except (TypeError, ValueError, AttributeError):
        return None


def _decode_body(response):
    """Decode a response without triggering charset auto-detection on large bodies.

    requests falls back to charset_normalizer when the server sends no charset,
    which is extremely slow on multi-megabyte bundles. Source code is UTF-8 in
    practice, so decode it directly when no charset was declared.
    """
    encoding = getattr(response, "encoding", None)
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        if len(content) > MAX_RESPONSE_BYTES:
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


def _get_validated(url, timeout):
    """GET *url*, following redirects by hand (up to MAX_REDIRECTS), re-validating
    every hop against target_guard so a redirect can't reach a private address."""
    target_guard.check_url(url)
    for _ in range(MAX_REDIRECTS + 1):
        response = session.get(url, timeout=timeout, verify=_request_verify(), allow_redirects=False)
        location = response.headers.get("Location") if response.status_code in _REDIRECT_STATUSES else None
        if not location:
            return response
        url = urljoin(url, location)
        target_guard.check_url(url)
    raise requests.exceptions.TooManyRedirects(f"exceeded {MAX_REDIRECTS} redirects")


def in_memory_fetch(url: str, timeout: int = 30, silent: bool = False, as_json: bool = False):
    """
    Fetches a URL into memory. Supports local files if they don't start with http
    and local file reads have been enabled (CLI only — see enable_local_files()).
    """
    if not url.startswith(("http://", "https://")):
        if not _allow_local_files:
            record_active_download(url, error="local file reads are disabled for this run")
            if not silent: log.warning(f"Refused to read local path (not a URL): '{highlight(url)}'")
            return None
        try:
            with open(url, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
                result = json.loads(content) if as_json else content
                record_active_download(url, status=None)
                return result
        except Exception as e:
            record_active_download(url, error=e)
            if not silent: log.error(f"Failed to read local file '{highlight(url)}': {e}")
            return None

    try:
        target_guard.check_url(url)
    except target_guard.BlockedTarget as e:
        record_active_download(url, error=str(e))
        if not silent: log.warning(f"Blocked target '{highlight(url)}': {e}")
        return None

    try:
        # Block here if the internet is currently down; resumes automatically
        # when connectivity is restored — no data is lost or skipped.
        net_guard.wait_for_connection()
        response = _get_validated(url, timeout)
        response.raise_for_status()
        length = _content_length(response)
        if length is not None and length > MAX_RESPONSE_BYTES:
            raise ResponseTooLarge(f"Content-Length {length} exceeds limit {MAX_RESPONSE_BYTES}")
        retries = getattr(getattr(response, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        try:
            if as_json:
                text = _decode_body(response)
                result = json.loads(text) if isinstance(text, str) else response.json()
            else:
                result = _decode_body(response)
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
        response = getattr(e, "response", None)
        retries = getattr(getattr(response, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        record_active_download(
            url, status=getattr(response, "status_code", None),
            error=e, retry_count=retry_count,
        )
        if not silent: log.warning(f"Failed to fetch '{highlight(url)}': {e}")
        return None


# ── Registry existence check ──────────────────────────────────────────────

# Separate lightweight session for registry checks.
# Does NOT use the aggressive retry adapter (we handle retries + backoff ourselves
# in the RegistryResolver so we can react to 429 / 503 properly).
# The pool is sized above the resolver's worker count to avoid connection churn.
# Registry hosts are fixed, trusted endpoints (npm, PyPI, OSV, ...), not
# target-controlled, so these two helpers don't go through target_guard.
_registry_session = requests.Session()
_registry_adapter = HTTPAdapter(pool_connections=20, pool_maxsize=50)
_registry_session.mount("http://", _registry_adapter)
_registry_session.mount("https://", _registry_adapter)
_registry_session.headers.update({"User-Agent": "Mozilla/5.0 (ModuleFinder/2.5)"})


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
