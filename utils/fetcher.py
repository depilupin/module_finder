import re
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from utils.logger import get_logger
from utils.color import highlight
import json

log = get_logger()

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
                return json.loads(content) if as_json else content
        except Exception as e:
            if not silent: log.error(f"Failed to read local file '{highlight(url)}': {e}")
            return None

    try:
        response = session.get(url, timeout=timeout, verify=False)
        response.raise_for_status()
        return response.json() if as_json else response.text
    except requests.exceptions.JSONDecodeError:
        if not silent: log.error(f"Invalid JSON in '{highlight(url)}'")
        return None
    except Exception as e:
        if not silent: log.warning(f"Failed to fetch '{highlight(url)}': {e}")
        return None
