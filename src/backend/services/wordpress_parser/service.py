import json
import re
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from utils.fetcher import in_memory_fetch
from utils.patterns import url_path
from utils.logger import get_logger

log = get_logger()

NON_NUMERIC_VERSIONS = {"trunk", "latest", "master", "main", "dev", "head", "unknown", "none", "null", "undefined"}

_WP_VERSION_ASSIGN_RE = re.compile(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]")
_WP_GENERATOR_META_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([0-9][\w.-]*)', re.IGNORECASE)
_WP_FEED_GENERATOR_RE = re.compile(r'<generator>\s*https?://wordpress\.org/\?v=([0-9][\w.-]*)\s*</generator>', re.IGNORECASE)
_WP_README_VERSION_RE = re.compile(r'<br\s*/?>\s*Version\s+([0-9][\w.-]*)', re.IGNORECASE)
_SLUG_RE = re.compile(r'[a-z0-9][a-z0-9_.-]*', re.IGNORECASE)


def _looks_like_html(text):
    head = text.lstrip()[:500].lower()
    return head.startswith(("<!doctype", "<html", "<?xml")) or "<head" in head or "<body" in head


class WordpressParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)
        # Kept for API compatibility: the WordPress parser no longer needs PHP daemons.
        self.pool = None

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")

        path = url_path(url)
        try:
            if path.endswith("wp-includes/version.php"):
                self._parse_core_version(url, result_file, file_lock)
            elif path.lower().endswith("readme.txt"):
                self._parse_plugin_readme(url, result_file, file_lock)
            elif path.endswith("style.css"):
                self._parse_theme_style(url, result_file, file_lock)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    def _fetch(self, url):
        return in_memory_fetch(url, as_json=False, silent=True, timeout=self.network_timeout)

    @staticmethod
    def _write(line, result_file, file_lock):
        if file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.write(line)
        else:
            with open(result_file, "a") as f:
                f.write(line)

    def _sanitize_version(self, v: str) -> str:
        if not v:
            return ""
        v = v.strip().lstrip("vV")
        if v.lower() in NON_NUMERIC_VERSIONS:
            return ""
        if not re.search(r'\d', v):
            return ""
        return v

    def _parse_core_version(self, url, result_file, file_lock):
        """Detect the WordPress core version.

        version.php is normally executed by the web server (empty response), so the
        source is only readable on misconfigured hosts. Fall back to the public
        version disclosures WordPress emits by default.
        """
        version, evidence = "", None
        data = self._fetch(url)
        if data:
            m = _WP_VERSION_ASSIGN_RE.search(data)
            if m:
                version, evidence = m.group(1), "WORDPRESS_CORE_VERSION"

        if not version:
            site_root = url.split("?", 1)[0].rsplit("wp-includes/version.php", 1)[0]
            probes = (
                (site_root, _WP_GENERATOR_META_RE, "WORDPRESS_GENERATOR_META"),
                (site_root + "feed/", _WP_FEED_GENERATOR_RE, "WORDPRESS_FEED_GENERATOR"),
                (site_root + "readme.html", _WP_README_VERSION_RE, "WORDPRESS_README"),
            )
            for probe_url, pattern, probe_evidence in probes:
                body = self._fetch(probe_url)
                m = pattern.search(body) if body else None
                if m:
                    version, evidence = m.group(1), probe_evidence
                    break

        version = self._sanitize_version(version)
        if not version:
            return
        self._write(json.dumps({
            "type": "wp_core", "filename": url, "sourceEndpoint": url,
            "dependency": "wordpress", "version": version, "evidence": [evidence],
        }) + "\n", result_file, file_lock)

    def _parse_plugin_readme(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data: return
        # Soft-404 pages return 200 + HTML; only a real readme proves the plugin exists.
        if _looks_like_html(data) or not re.search(
                r'(?im)^\s*(?:===.+===|stable tag:|contributors:|requires at least:|tested up to:)', data):
            return

        match = re.search(r'/plugins/([^/]+)/', url_path(url))
        if not match or not _SLUG_RE.fullmatch(match.group(1)):
            return
        slug = match.group(1).lower()
        ver_match = re.search(r'Stable tag:\s*([^\s]+)', data, re.IGNORECASE)
        ver = self._sanitize_version(ver_match.group(1) if ver_match else "")
        if not ver:
            # "Stable tag: trunk" — the newest changelog entry is the shipped version
            changelog = re.search(r'(?is)==\s*changelog\s*==\s*.*?^\s*=+\s*v?([0-9][\w.-]*)', data, re.MULTILINE)
            ver = self._sanitize_version(changelog.group(1) if changelog else "")

        self._write(json.dumps({
            "type": "wp_plugin", "filename": url, "sourceEndpoint": url,
            "dependency": slug, "version": ver, "evidence": ["WORDPRESS_PLUGIN_README"],
        }) + "\n", result_file, file_lock)

    def _parse_theme_style(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data: return
        header = data[:8192]
        if _looks_like_html(header) or not re.search(r'Theme Name\s*:', header, re.IGNORECASE):
            return

        match = re.search(r'/themes/([^/]+)/', url_path(url))
        if not match or not _SLUG_RE.fullmatch(match.group(1)):
            return
        slug = match.group(1).lower()
        ver_match = re.search(r'^[\s*#@]*Version\s*:\s*([^\s*]+)', header, re.IGNORECASE | re.MULTILINE)
        ver = self._sanitize_version(ver_match.group(1) if ver_match else "")

        self._write(json.dumps({
            "type": "wp_theme", "filename": url, "sourceEndpoint": url,
            "dependency": slug, "version": ver, "evidence": ["WORDPRESS_THEME_STYLESHEET"],
        }) + "\n", result_file, file_lock)

    def cleanup(self):
        pass

ServiceRegistry.register("wordpress_parser", WordpressParserService)
