import os
import base64
import json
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
from utils.logger import get_logger

log = get_logger()

# Wall-clock deadline (seconds) for a single Node.js IPC round-trip
_NODE_TIMEOUT = 120.0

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
        pool_size = config.get("extractor", {}).get("node_pool_size", min(max_workers, 15))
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
        content = in_memory_fetch(line, timeout=self.network_timeout, silent=True)
        if content is None:
            return
        b64 = base64.b64encode(content.encode("utf-8", errors="replace")).decode("ascii")
        self._run_node_pipeline(result_file, line, "js", b64, file_lock, dynamic_tasks_queue)

    def source_parse_pipeline(self, result_file, line, file_lock, dynamic_tasks_queue):
        b64_str = script_stripper_b64(line, silent=True, timeout=self.network_timeout)
        if not b64_str:
            return
        self._run_node_pipeline(result_file, line, "source", b64_str, file_lock, dynamic_tasks_queue)

    def _run_node_pipeline(self, result_file, url, dep_type, b64_str, file_lock, dynamic_tasks_queue):
        """Send source to a Node daemon and persist its JSONL output.

        Raises IPCError on timeout/crash so the failure is reported instead of
        being counted as a successful parse.
        """
        lines = self.node_pool.request(
            f"{url}|{dep_type}", b64_str, timeout=_NODE_TIMEOUT,
            line_filter=lambda ln: ln.startswith("{"),
        )
        buffer = []
        for resp_line in lines:
            if '"_map_discovery"' in resp_line or '"_js_discovery"' in resp_line:
                try:
                    msg = json.loads(resp_line)
                except ValueError:
                    continue
                if dynamic_tasks_queue is not None and msg.get("url"):
                    dynamic_tasks_queue.put({
                        "url": msg["url"],
                        "cat": "map" if msg.get("type") == "_map_discovery" else "js",
                        "speculative": bool(msg.get("speculative")),
                    })
                continue
            try:
                json.loads(resp_line)
            except ValueError:
                continue
            buffer.append(resp_line + "\n")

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
