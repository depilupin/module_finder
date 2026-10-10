import re
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import os
from utils.logger import get_logger
from utils.color import highlight
from utils.net_guard import net_guard
from src.backend.core.failure_tracker import record_active_download
log = get_logger()

def _request_verify() -> bool:
    """Return true unless the operator explicitly opts out via env override."""
    value = os.environ.get("MODULE_FINDER_TLS_VERIFY", "true").strip().lower()
    return value not in {"0", "false", "no", "off", "disable", "disabled"}


# Shared module-level session with retry adapter for all backend parsers
session = requests.Session()
_retry = Retry(connect=5, read=5, backoff_factor=1, status_forcelist=[500, 502, 503, 504])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=100, pool_maxsize=100)
session.mount('http://', _adapter)
session.mount('https://', _adapter)
session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})

def in_memory_fetch(url: str, timeout: int = 30, silent: bool = False, as_json: bool = False):
    """
    Fetches a URL into memory. Supports local files if they don't start with http.
    """
    if not url.startswith("http"):
        try:
            with open(url, "r", encoding="utf-8") as f:
                content = f.read()
                result = json.loads(content) if as_json else content
                record_active_download(url, status=None)
                return result
        except Exception as e:
            record_active_download(url, error=e)
            if not silent: log.error(f"Failed to read local file '{highlight(url)}': {e}")
            return None

    try:
        # Block here if the internet is currently down; resumes automatically
        # when connectivity is restored — no data is lost or skipped.
        net_guard.wait_for_connection()
        response = session.get(url, timeout=timeout, verify=_request_verify())
        response.raise_for_status()
        retries = getattr(getattr(response, "raw", None), "retries", None)
        retry_count = len(getattr(retries, "history", ()) or ())
        try:
            result = response.json() if as_json else response.text
        except requests.exceptions.JSONDecodeError as e:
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
    except requests.exceptions.JSONDecodeError as e:
        response = getattr(e, "response", None)
        record_active_download(
            url, status=getattr(response, "status_code", None),
            error=f"Invalid JSON: {e}",
        )
        if not silent: log.error(f"Invalid JSON in '{highlight(url)}'")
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
_registry_session = requests.Session()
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
