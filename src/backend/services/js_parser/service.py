import os
import time
import base64
import json
import queue
import threading
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.services.js_parser.pool import NodePool
from src.backend.services.js_parser.parsers.file_parser import script_stripper_b64
from src.backend.services.js_parser.parsers.json_map_parser import (
    extract_dependencies_from_package_json,
    extract_dependencies_from_package_lock_json,
    extract_dependencies_from_js_map,
    extract_dependencies_from_har,
)
from utils.fetcher import in_memory_fetch   # BUG-06/07 FIX: use shared session & net_guard hook
from utils.color import error
from utils.logger import get_logger

log = get_logger()

# Wall-clock deadline (seconds) for a single Node.js IPC round-trip
_NODE_TIMEOUT = 300.0

class JSParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config

        # BUG-07 FIX: removed the duplicate requests.Session that was created here.
        # All HTTP work now goes through utils.fetcher.in_memory_fetch which uses
        # the single shared session and the net_guard pause/resume hook.

        js_parser_dir = os.path.dirname(os.path.abspath(__file__))
        node_modules_dir = os.path.join(js_parser_dir, "node_modules")

        if not os.path.exists(node_modules_dir):
            log.info("Node.js dependencies not found. Installing 'meriyah' via npm...")
            import subprocess
            try:
                subprocess.run(["npm", "install"], cwd=js_parser_dir, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                log.info("Dependencies installed successfully!")
            except Exception as e:
                log.error(f"Failed to install Node.js dependencies. Ensure 'npm' is installed: {e}")

        max_workers = config.get("extractor", {}).get("max_workers", 50)
        pool_size = config.get("extractor", {}).get("node_pool_size", max_workers)
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)
        self.node_pool = NodePool(pool_size=pool_size)

    def execute(self, payload: dict) -> dict:
        file_type = payload.get("type")
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")
        dynamic_tasks_queue = payload.get("dynamic_tasks_queue")

        try:
            if file_type == "lock":
                extract_dependencies_from_package_lock_json(url, result_file, None, file_lock, self.network_timeout)
            elif file_type == "pkg":
                extract_dependencies_from_package_json(url, result_file, None, file_lock, self.network_timeout)
            elif file_type == "map":
                extract_dependencies_from_js_map(url, result_file, None, file_lock, self.network_timeout)
            elif file_type == "har":
                extract_dependencies_from_har(url, result_file, None, file_lock, self.network_timeout)
            elif file_type == "js":
                self.js_parse_pipeline(result_file, url, file_lock, dynamic_tasks_queue)
            elif file_type == "src":
                self.source_parse_pipeline(result_file, url, file_lock, dynamic_tasks_queue)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    def js_parse_pipeline(self, result_file, line, file_lock, dynamic_tasks_queue):
        # BUG-06 FIX: Use in_memory_fetch (shared session + net_guard hook) instead
        # of self.session.get() which bypassed both the shared pool and the guard.
        content = in_memory_fetch(line, timeout=self.network_timeout, silent=True)
        if content is None:
            return
        b64_bytes = base64.b64encode(content.encode("utf-8"))
        self._run_node_pipeline(result_file, line, "js", b64_bytes, file_lock, dynamic_tasks_queue)

    def source_parse_pipeline(self, result_file, line, file_lock, dynamic_tasks_queue):
        b64_str = script_stripper_b64(line, silent=True, timeout=self.network_timeout)
        if not b64_str:
            return

        self._run_node_pipeline(result_file, line, "source", b64_str.encode("utf-8"), file_lock, dynamic_tasks_queue)

    def _run_node_pipeline(self, result_file, url, dep_type, b64_bytes, file_lock, dynamic_tasks_queue):
        """Acquire a Node daemon, send data, read result. On timeout recreate daemon without double-release."""
        node_proc = self.node_pool.acquire()
        timed_out = False
        try:
            mv = memoryview(b64_bytes)
            chunk_size = 1048576
            for i in range(0, len(mv), chunk_size):
                chunk = mv[i:i + chunk_size].tobytes().decode("utf-8")
                node_proc.stdin.write(f"CHUNK|{url}|{dep_type}|{chunk}\n")

            node_proc.stdin.write(f"EXECUTE|{url}|{dep_type}\n")
            node_proc.stdin.flush()

            self._read_node_proc(node_proc, result_file, file_lock, dynamic_tasks_queue)
        except TimeoutError as e:
            log.error(f"Timeout parsing {url}: {e}")
            timed_out = True
            # recreate() kills the old proc, spawns a fresh one, and puts it back in the pool
            self.node_pool.recreate(node_proc)
        finally:
            # If a timeout occurred, recreate() already returned the new proc to the pool;
            # releasing the old (dead) proc here would corrupt the pool.
            if not timed_out:
                if node_proc.poll() is not None:
                    self.node_pool.recreate(node_proc)
                else:
                    self.node_pool.release(node_proc)

    def _read_node_proc(self, node_proc, result_file, file_lock, dynamic_tasks_queue):
        """Read IPC output from a Node daemon until IPC_DONE or EOF."""
        buffer = []
        deadline = time.monotonic() + _NODE_TIMEOUT

        q = queue.Queue()
        def _reader():
            try:
                while True:
                    line = node_proc.stdout.readline()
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

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Node daemon hung for >{_NODE_TIMEOUT:.0f}s (wall-clock).")
            
            try:
                resp_line = q.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"Node daemon hung for >{_NODE_TIMEOUT:.0f}s (wall-clock).")
                
            if resp_line is None:
                break
            if resp_line.strip() == "IPC_DONE":
                break

            try:
                if '"_map_discovery"' in resp_line:
                    rj = json.loads(resp_line)
                    if dynamic_tasks_queue:
                        dynamic_tasks_queue.put(rj.get("url"))
                    continue

                buffer.append(resp_line)
            except Exception as e:
                log.warning(f"Failed to process IPC payload: {e}")

        if buffer:
            if file_lock: file_lock.acquire()
            try:
                with open(result_file, "a") as f:
                    f.writelines(buffer)
            finally:
                if file_lock: file_lock.release()

    def cleanup(self):
        self.node_pool.shutdown()

ServiceRegistry.register("js_parser", JSParserService)
