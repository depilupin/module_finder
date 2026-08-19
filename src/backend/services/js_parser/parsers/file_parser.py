import os
import re
import base64
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from utils.color import highlight
from src.backend.core.config import load_config
from utils.logger import get_logger

log = get_logger()


UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}

# Session with retry adapter, consistent with JSParserService and json_map_parser
session = requests.Session()
_retry = Retry(connect=5, read=5, backoff_factor=1, status_forcelist=[500, 502, 503, 504])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=100, pool_maxsize=100)
session.mount('http://', _adapter)
session.mount('https://', _adapter)
session.headers.update(UA)

config = load_config()
NETWORK_TIMEOUT = config.get("extractor", {}).get("network_timeout", 30)


def script_stripper_b64(file_path: str, silent: bool = False):
    """Fetch an HTML page and return a Base64-encoded string of all inline <script> blocks."""
    # Handle local file paths
    if not file_path.startswith("http"):
        try:
            with open(file_path, "r", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            if not silent:
                log.error(f"Failed to read local file '{highlight(file_path)}': {e}")
            return None
    else:
        try:
            with session.get(file_path, timeout=NETWORK_TIMEOUT, verify=False) as r:
                r.raise_for_status()
                content = r.text
        except Exception as e:
            if not silent:
                log.error(f"Failed to download {highlight(file_path)}: {e}")
            return None

    pattern = r'<script\b[^>]*>([\s\S]*?)<\/script>'
    scripts = re.findall(pattern, content, re.DOTALL)

    if not scripts:
        return None

    combined_scripts = "\n;\n".join(scripts)

    # Compress into a Base64 string
    base64_str = base64.b64encode(combined_scripts.encode("utf-8")).decode("utf-8")
    return base64_str