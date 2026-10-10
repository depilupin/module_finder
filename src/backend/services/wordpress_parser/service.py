import os
import json
import re
import base64
import time
import queue
import threading
import subprocess
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

NON_NUMERIC_VERSIONS = {"trunk", "latest", "master", "main", "dev", "head", "unknown", "none", "null", "undefined"}

class WordpressParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        # BUG-20 FIX: Use a dedicated 'wp_pool_size' key so WordPress and PHP
        # daemon pools can be sized independently in config.
        pool_size = config.get("extractor", {}).get("wp_pool_size",
                    config.get("extractor", {}).get("php_pool_size", 5))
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
        # BUG-01/03 FIX: released flag ensures exactly one pool return on all paths.
        # Previously the function always called self.pool.release(proc) unconditionally,
        # which would put a dead process back in the pool if the daemon crashed.
        released = False
        try:
            chunk_size = 1024 * 32
            b64 = base64.b64encode(data.encode('utf-8')).decode('utf-8')
            for i in range(0, len(b64), chunk_size):
                chunk = b64[i:i+chunk_size]
                proc.stdin.write(f"CHUNK|{url}|{chunk}\n")
            proc.stdin.write(f"EXECUTE|{url}\n")
            proc.stdin.flush()

            q = queue.Queue()
            def _reader():
                try:
                    while True:
                        line = proc.stdout.readline()
                        if not line:
                            q.put(None)
                            break
                        q.put(line)
                        if line.strip() == "IPC_DONE":
                            break
                except Exception:
                    pass

            t = threading.Thread(target=_reader, daemon=True)
            t.start()

            buffer = []
            timed_out = False
            deadline = time.time() + 10
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    timed_out = True
                    break
                
                try:
                    line = q.get(timeout=remaining)
                except queue.Empty:
                    timed_out = True
                    break
                    
                if line is None:
                    break
                line = line.strip()
                if line == "IPC_DONE":
                    break
                if line.startswith("{"):
                    buffer.append(line + "\n")

            if timed_out:
                released = True
                self.pool.recreate(proc)
                return

            if buffer and file_lock:
                with file_lock:
                    with open(result_file, "a") as f:
                        f.writelines(buffer)
                        
            if proc.poll() is not None:
                released = True
                self.pool.recreate(proc)
            else:
                released = True
                self.pool.release(proc)
        except Exception as e:
            log.error(f"WP AST error on {url}: {e}")
        finally:
            if not released:
                self.pool.recreate(proc)

    def _sanitize_version(self, v: str) -> str:
        if not v:
            return ""
        v = v.strip().lstrip("vV")
        if v.lower() in NON_NUMERIC_VERSIONS:
            return ""
        if not re.search(r'\d', v):
            return ""
        return v

    def _parse_plugin_readme(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        match = re.search(r'/plugins/([^/]+)/', url)
        slug = match.group(1) if match else "unknown-plugin"
        ver_match = re.search(r'Stable tag:\s*([^\s]+)', data, re.IGNORECASE)
        raw_ver = ver_match.group(1) if ver_match else ""
        ver = self._sanitize_version(raw_ver)
        
        line = json.dumps({
            "type": "wp_plugin", "filename": url, "sourceEndpoint": url,
            "dependency": slug, "version": ver, "evidence": ["WORDPRESS_PLUGIN_README"],
        }) + "\n"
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
        raw_ver = ver_match.group(1) if ver_match else ""
        ver = self._sanitize_version(raw_ver)
        
        line = json.dumps({
            "type": "wp_theme", "filename": url, "sourceEndpoint": url,
            "dependency": slug, "version": ver, "evidence": ["WORDPRESS_THEME_STYLESHEET"],
        }) + "\n"
        if file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.write(line)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("wordpress_parser", WordpressParserService)
