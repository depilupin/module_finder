import os
import re
import json
import base64
import subprocess
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.patterns import url_basename
from utils.logger import get_logger

log = get_logger()

_COMPOSER_NAME_RE = re.compile(r"[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*", re.IGNORECASE)


def _is_composer_package(name):
    """True for vendor/package names; False for platform packages (php, ext-*, lib-*, composer-*)."""
    return isinstance(name, str) and bool(_COMPOSER_NAME_RE.fullmatch(name))


def _has_private_repository(repositories):
    if isinstance(repositories, dict):
        repositories = list(repositories.values())
    if not isinstance(repositories, list):
        return False
    for repo in repositories:
        if isinstance(repo, dict) and repo.get("type") in ("composer", "vcs", "git", "path", "artifact", "package"):
            if "packagist.org" not in str(repo.get("url", "")):
                return True
    return False

class PHPParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        self.pool = None
        pool_size = config.get("extractor", {}).get("php_pool_size", 5)
        self.ast_timeout = config.get("extractor", {}).get("ast_timeout", 30)
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)
        daemon_script = os.path.join(os.path.dirname(__file__), "daemon.php")
        
        # Verify php is installed
        try:
            subprocess.run(["php", "-v"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        except Exception:
            log.warning("PHP is not installed on this system. PHP AST parser will be disabled.")
            self.pool = None
            return

        # Make sure dependencies are installed
        vendor_dir = os.path.join(os.path.dirname(__file__), "vendor")
        if not os.path.exists(vendor_dir):
            try:
                log.info("Installing nikic/php-parser via Composer...")
                subprocess.run(
                    # Install exactly what composer.lock pins; dist archives need no git.
                    ["php", "composer.phar", "install", "--no-interaction", "--prefer-dist", "--no-dev"],
                    cwd=os.path.dirname(__file__),
                    check=True,
                    stdout=subprocess.DEVNULL
                )
            except Exception as e:
                log.error(f"Failed to install PHP dependencies: {e}")

            # BUG-09 FIX: Re-check vendor dir; if install failed the daemon will
            # crash on every request, so disable the pool entirely.
            if not os.path.exists(vendor_dir):
                log.error("PHP vendor directory unavailable. PHP parser disabled.")
                self.pool = None
                return

        self.pool = IPCPool(["php", daemon_script], cwd=os.path.dirname(__file__), pool_size=pool_size)

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")
        name = url_basename(url)

        try:
            if name.lower().endswith(".php"):
                self._parse_php_ast(url, result_file, file_lock)
            elif name == "composer.json":
                self._parse_composer_json(url, result_file, file_lock)
            elif name == "composer.lock":
                self._parse_composer_lock(url, result_file, file_lock)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    @staticmethod
    def _write(buffer, result_file, file_lock):
        if not buffer:
            return
        if file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)
        else:
            with open(result_file, "a") as f:
                f.writelines(buffer)

    def _parse_php_ast(self, url, result_file, file_lock):
        if not self.pool: return
        data = in_memory_fetch(url, as_json=False, silent=True, timeout=self.network_timeout)
        # A web server executes .php files, so a fetched page without a PHP open
        # tag is rendered output, not source — nothing to parse.
        if not data or "<?" not in data: return
        b64 = base64.b64encode(data.encode('utf-8', errors='replace')).decode('ascii')
        lines = self.pool.request(url, b64, timeout=self.ast_timeout, chunk_size=1024 * 1024,
                                  line_filter=lambda ln: ln.startswith("{"))
        self._write([ln + "\n" for ln in lines], result_file, file_lock)

    def _parse_composer_json(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=True, silent=True, timeout=self.network_timeout)
        if not data or not isinstance(data, dict): return

        evidence = ["COMPOSER_JSON"]
        if _has_private_repository(data.get("repositories")):
            evidence.append("NON_PUBLIC_REPOSITORY")

        seen = set()
        buffer = []
        for section in ["require", "require-dev"]:
            deps = data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                if not _is_composer_package(pkg) or pkg.lower() in seen:
                    continue
                seen.add(pkg.lower())
                buffer.append(json.dumps({
                    "type": "php_package", "filename": url, "sourceEndpoint": url,
                    "dependency": pkg, "version": ver if isinstance(ver, str) else "",
                    "evidence": list(evidence),
                }) + "\n")

        self._write(buffer, result_file, file_lock)

    def _parse_composer_lock(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=True, silent=True, timeout=self.network_timeout)
        if not data or not isinstance(data, dict): return

        seen = set()
        buffer = []
        for section in ["packages", "packages-dev"]:
            pkgs = data.get(section, [])
            if not isinstance(pkgs, list):
                continue
            for pkg in pkgs:
                if not isinstance(pkg, dict):
                    continue
                name = pkg.get("name")
                ver = pkg.get("version", "")
                dist = pkg.get("dist") or {}
                if not _is_composer_package(name) or (isinstance(dist, dict) and dist.get("type") == "path"):
                    continue
                key = (name.lower(), ver)
                if key in seen:
                    continue
                seen.add(key)
                buffer.append(json.dumps({
                    "type": "php_package", "filename": url, "sourceEndpoint": url,
                    "dependency": name, "version": ver if isinstance(ver, str) else "",
                    "evidence": ["COMPOSER_LOCK"],
                }) + "\n")

        self._write(buffer, result_file, file_lock)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("php_parser", PHPParserService)
