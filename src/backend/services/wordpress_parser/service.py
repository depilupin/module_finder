import os
import json
import re
import base64
import select
import time
import subprocess
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

class WordpressParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        pool_size = config.get("extractor", {}).get("php_pool_size", 5)
        daemon_script = os.path.join(os.path.dirname(__file__), "..", "php_parser", "daemon.php")
        
        try:
            subprocess.run(["php", "-v"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            self.pool = IPCPool(["php", daemon_script], cwd=os.path.dirname(daemon_script), pool_size=pool_size)
        except Exception:
            self.pool = None

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")

        url_no_query = url.split("?")[0]
        if url_no_query.endswith(".php"):
            self._parse_php_ast(url, result_file, file_lock)
        elif url_no_query.endswith("readme.txt"):
            self._parse_plugin_readme(url, result_file, file_lock)
        elif url_no_query.endswith("style.css"):
            self._parse_theme_style(url, result_file, file_lock)
            
        return {"success": True}

    def _parse_php_ast(self, url, result_file, file_lock):
        if not self.pool: return
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        proc = self.pool.acquire()
        try:
            chunk_size = 1024 * 32
            b64 = base64.b64encode(data.encode('utf-8')).decode('utf-8')
            for i in range(0, len(b64), chunk_size):
                chunk = b64[i:i+chunk_size]
                proc.stdin.write(f"CHUNK|{url}|{chunk}\n")
            proc.stdin.write(f"EXECUTE|{url}\n")
            proc.stdin.flush()

            timeout = time.time() + 10
            buffer = []
            
            while time.time() < timeout:
                line = proc.stdout.readline()
                if not line: break
                line = line.strip()
                if line == "IPC_DONE":
                    break
                if line.startswith("{"):
                    buffer.append(line + "\n")
            else:
                proc = self.pool.recreate(proc)
                return

            if buffer and file_lock:
                with file_lock:
                    with open(result_file, "a") as f:
                        f.writelines(buffer)
                        
            self.pool.release(proc)
        except Exception as e:
            log.error(f"WP AST error on {url}: {e}")
            proc = self.pool.recreate(proc)

    def _parse_plugin_readme(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        match = re.search(r'/plugins/([^/]+)/', url)
        slug = match.group(1) if match else "unknown-plugin"
        ver_match = re.search(r'Stable tag:\s*([^\s]+)', data, re.IGNORECASE)
        ver = ver_match.group(1) if ver_match else ""
        
        line = json.dumps({"type": "wp_plugin", "filename": url, "dependency": slug, "version": ver}) + "\n"
        if file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.write(line)

    def _parse_theme_style(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        match = re.search(r'/themes/([^/]+)/', url)
        slug = match.group(1) if match else "unknown-theme"
        ver_match = re.search(r'Version:\s*([^\s]+)', data, re.IGNORECASE)
        ver = ver_match.group(1) if ver_match else ""
        
        line = json.dumps({"type": "wp_theme", "filename": url, "dependency": slug, "version": ver}) + "\n"
        if file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.write(line)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("wordpress_parser", WordpressParserService)
