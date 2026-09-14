"""
js_parser/parsers/file_parser.py

BUG-05 FIX: Was using a private requests.Session, bypassing the net_guard hook.
BUG-07 FIX: Removed the duplicate session (was one of three in the codebase).
BUG-08 FIX: Removed load_config() at module import time; timeout is now a parameter.
"""

import re
import base64

from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()


def script_stripper_b64(file_path: str, silent: bool = False, timeout: int = 30):
    """Fetch an HTML page and return a Base64-encoded string of all inline <script> blocks.

    Uses in_memory_fetch so the net_guard pause/resume hook is respected for
    remote URLs, and local file reading is handled transparently.
    """
    content = in_memory_fetch(file_path, timeout=timeout, silent=silent)
    if content is None:
        return None

    pattern = r'<script\b([^>]*)>([\s\S]*?)<\/script>'
    scripts = []
    for attrs, code in re.findall(pattern, content, re.IGNORECASE):
        attrs_lower = attrs.lower()
        # Skip Next.js / Nuxt hydration payloads and JSON blocks
        if any(marker in attrs_lower for marker in ("__next_data__", "__nuxt_data__", "application/json", "application/ld+json", "text/template", "text/html")):
            continue
        # If type attribute is explicitly set, ensure it is a valid JavaScript MIME type
        type_match = re.search(r'type=["\']([^"\']+)["\']', attrs_lower)
        if type_match:
            m_type = type_match.group(1).strip()
            if m_type not in {"text/javascript", "application/javascript", "module", "text/ecmascript"}:
                continue
        if code.strip():
            scripts.append(code)

    if not scripts:
        return None

    combined_scripts = "\n;\n".join(scripts)
    base64_str = base64.b64encode(combined_scripts.encode("utf-8")).decode("utf-8")
    return base64_str