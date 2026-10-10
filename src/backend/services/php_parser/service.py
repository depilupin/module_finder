import os
import json
import base64
import time
import subprocess
import queue
import threading
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

class PHPParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        pool_size = config.get("extractor", {}).get("php_pool_size", 5)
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
                    ["php", "composer.phar", "require", "nikic/php-parser", "--prefer-source"],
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

        if url.endswith(".php"):
            self._parse_php_ast(url, result_file, file_lock)
        elif url.endswith("composer.json"):
            self._parse_composer_json(url, result_file, file_lock)
        elif url.endswith("composer.lock"):
            self._parse_composer_lock(url, result_file, file_lock)
            
        return {"success": True}

    def _parse_php_ast(self, url, result_file, file_lock):
        if not self.pool: return
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        proc = self.pool.acquire()
        # BUG-01/03 FIX: Use a `released` flag so the finally block always
        # returns the process to the pool exactly once regardless of the
        # code path (normal, timeout, or unexpected exception).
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
            log.error(f"PHP AST error on {url}: {e}")
        finally:
            if not released:
                self.pool.recreate(proc)

    def _parse_composer_json(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=True, silent=True)
        if not data or not isinstance(data, dict): return
        
        seen = set()
        buffer = []
        for section in ["require", "require-dev"]:
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for pkg, ver in deps.items():
                    if pkg not in seen:
                        seen.add(pkg)
                        buffer.append(json.dumps({
                            "type": "php_package", "filename": url, "sourceEndpoint": url,
                            "dependency": pkg, "version": ver, "evidence": ["COMPOSER_JSON"],
                        }) + "\n")
                        
        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_composer_lock(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=True, silent=True)
        if not data or not isinstance(data, dict): return
        
        seen = set()
        buffer = []
        for section in ["packages", "packages-dev"]:
            pkgs = data.get(section, [])
            if isinstance(pkgs, list):
                for pkg in pkgs:
                    name = pkg.get("name")
                    ver = pkg.get("version", "")
                    if name and name not in seen:
                        seen.add(name)
                        buffer.append(json.dumps({
                            "type": "php_package", "filename": url, "sourceEndpoint": url,
                            "dependency": name, "version": ver, "evidence": ["COMPOSER_LOCK"],
                        }) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("php_parser", PHPParserService)
