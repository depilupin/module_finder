"""
js_parser/parsers/file_parser.py

BUG-05 FIX: Was using a private requests.Session, bypassing the net_guard hook.
BUG-07 FIX: Removed the duplicate session (was one of three in the codebase).
BUG-08 FIX: Removed load_config() at module import time; timeout is now a parameter.
"""

import re
import json
import base64

from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

_JS_MIME_TYPES = {
    "text/javascript", "application/javascript", "module", "text/ecmascript",
    "application/ecmascript", "text/x-javascript", "application/x-javascript",
    "text/jscript", "text/livescript",
}


_WP_ASSET_RE = re.compile(
    r"/wp-content/(plugins|themes)/([a-z0-9][a-z0-9_.-]*)/[^\"'\s<>?]+(?:\?[^\"'\s<>]*?\bver=([0-9][0-9A-Za-z._-]*))?",
    re.IGNORECASE,
)
_SCRIPT_TAG_RE = re.compile(r'<script\b([^>]*)>([\s\S]*?)<\/script>', re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(r'(?:^|\s)src\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_SCRIPT_TYPE_RE = re.compile(r'(?:^|\s)type\s*=\s*["\']?([^"\'\s>]+)', re.IGNORECASE)


def extract_wp_from_html(html: str, source_url: str) -> list[str]:
    """Passively detect WordPress plugins and themes referenced in HTML asset URLs."""
    if not html or "/wp-content/" not in html:
        return []
    seen: dict[tuple[str, str], str] = {}
    for kind, slug, ver in _WP_ASSET_RE.findall(html):
        entry_type = "wp_plugin" if kind.lower() == "plugins" else "wp_theme"
        key = (entry_type, slug.lower())
        if key not in seen or (ver and not seen[key]):
            seen[key] = ver or ""
    rows = []
    for (entry_type, slug), ver in seen.items():
        rows.append(json.dumps({
            "type": entry_type,
            "filename": source_url,
            "sourceEndpoint": source_url,
            "dependency": slug,
            "version": ver,
            "versionSource": "html_asset" if ver else "unknown",
            "confidence": 0.9,
            "evidence": ["WORDPRESS_HTML_ASSET"],
        }) + "\n")
    return rows


def script_stripper_text(
    file_path: str,
    silent: bool = False,
    timeout: int = 30,
    wp_out: list | None = None,
    js_urls_out: list | None = None,
):
    """Fetch an HTML page and return combined inline <script> source text (no base64).

    Also extracts external `<script src="...">` bundle URLs into *js_urls_out* when provided.
    """
    from urllib.parse import urljoin

    content = in_memory_fetch(
        file_path,
        timeout=timeout,
        silent=silent,
        allowed_content_types=("text/html", "application/xhtml+xml"),
    )
    if content is None:
        return None
    if wp_out is not None:
        wp_out.extend(extract_wp_from_html(content, file_path))

    scripts = []
    for attrs, code in _SCRIPT_TAG_RE.findall(content):
        attrs_lower = attrs.lower()
        if js_urls_out is not None and "src" in attrs_lower:
            src_match = _SCRIPT_SRC_RE.search(attrs)
            if src_match:
                full_src = urljoin(file_path, src_match.group(1).strip())
                if full_src.startswith(("http://", "https://")):
                    js_urls_out.append(full_src)
        if not code.strip():
            continue
        type_match = _SCRIPT_TYPE_RE.search(attrs_lower)
        m_type = type_match.group(1).strip() if type_match else ""
        if m_type == "importmap":
            scripts.append(f"void {json.dumps(code.strip())};")
            continue
        if any(marker in attrs_lower for marker in ("__next_data__", "__nuxt_data__")):
            continue
        if m_type and m_type not in _JS_MIME_TYPES:
            continue
        scripts.append(code)

    if not scripts:
        return None
    return "\n;\n".join(scripts)


def script_stripper_b64(file_path: str, silent: bool = False, timeout: int = 30, wp_out: list | None = None):
    """Fetch an HTML page and return a Base64-encoded string of all inline <script> blocks."""
    combined = script_stripper_text(file_path, silent=silent, timeout=timeout, wp_out=wp_out)
    if not combined:
        return None
    return base64.b64encode(combined.encode("utf-8")).decode("utf-8")