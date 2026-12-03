import hashlib
import os
import json
import tempfile
import threading
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.services.js_parser.pool import NodePool
from src.backend.services.js_parser.parsers.file_parser import script_stripper_text
from src.backend.services.js_parser.parsers.json_map_parser import (
    extract_dependencies_from_package_json,
    extract_dependencies_from_package_lock_json,
    extract_dependencies_from_js_map,
    extract_dependencies_from_har,
    extract_dependencies_from_yarn_lock,
    extract_dependencies_from_pnpm_lock,
    extract_dependencies_from_bun_lock,
    extract_from_npmrc,
    extract_from_asset_manifest,
)
from utils.fast_io import fast_mkstemp, json_dumps, json_loads
from utils.fetcher import fetch_to_temp_file
from utils.patterns import url_basename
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

        default_pool = min(os.cpu_count() or 2, 4)
        pool_size = config.get("extractor", {}).get("node_pool_size", default_pool)
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)
        self.node_pool = NodePool(pool_size=pool_size)
        self._inline_ast_lock = threading.Lock()
        self._seen_inline_hashes: set[tuple[str, bytes]] = set()
        # Content-hash AST cache for identical `.js` bundles served across multiple URLs/subdomains.
        # Stores digest -> (rows, discoveries) (max 2000 files) so repeat identical bytes skip
        # Node IPC while still re-stamping `sourceEndpoint` AND re-emitting relative `.map` /
        # chunk probes against the new URL (so staging/dev mirrors exposing `.map` are never missed).
        self._js_hash_lock = threading.Lock()
        self._js_hash_cache: dict[bytes, tuple[list[dict], list[dict]]] = {}
        self._js_hash_limit = 2000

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
            elif file_type == "js_manifest":
                bname = url_basename(url)
                if bname == "yarn.lock":
                    extract_dependencies_from_yarn_lock(url, result_file, file_lock, self.network_timeout)
                elif bname == "pnpm-lock.yaml":
                    extract_dependencies_from_pnpm_lock(url, result_file, file_lock, self.network_timeout)
                elif bname == "bun.lock":
                    extract_dependencies_from_bun_lock(url, result_file, file_lock, self.network_timeout)
                elif bname == ".npmrc":
                    extract_from_npmrc(url, result_file, file_lock, self.network_timeout)
                elif bname == "asset-manifest.json":
                    extract_from_asset_manifest(url, dynamic_tasks_queue, self.network_timeout)
            elif file_type == "js":
                self.js_parse_pipeline(result_file, url, file_lock, dynamic_tasks_queue)
            elif file_type == "src":
                self.source_parse_pipeline(result_file, url, file_lock, dynamic_tasks_queue)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    @staticmethod
    def _reemit_discoveries(discoveries, target_url, dynamic_tasks_queue):
        """Re-resolve cached relative `.map` / chunk discoveries against *target_url*."""
        if dynamic_tasks_queue is None or not discoveries:
            return
        from urllib.parse import urljoin, urlsplit, urlunsplit
        for d in discoveries:
            kind = d.get("kind")
            if kind == "speculative_map":
                try:
                    sp = urlsplit(target_url)
                    if sp.path.lower().endswith((".js", ".mjs", ".cjs")):
                        map_url = urlunsplit((sp.scheme, sp.netloc, sp.path + ".map", "", ""))
                        dynamic_tasks_queue.put({"url": map_url, "cat": "map", "speculative": True})
                except ValueError:
                    pass
            elif kind == "relative":
                resolved = urljoin(target_url, d["rel"])
                if resolved != target_url:
                    dynamic_tasks_queue.put({
                        "url": resolved,
                        "cat": d["cat"],
                        "speculative": bool(d.get("speculative")),
                    })
            elif kind == "absolute":
                if d["url"] != target_url:
                    dynamic_tasks_queue.put({
                        "url": d["url"],
                        "cat": d["cat"],
                        "speculative": bool(d.get("speculative")),
                    })

    def js_parse_pipeline(self, result_file, line, file_lock, dynamic_tasks_queue):
        tmp_path, digest = fetch_to_temp_file(
            line, timeout=self.network_timeout, silent=True, suffix=".js", return_hash=True,
        )
        if not tmp_path:
            return
        try:
            if digest is not None:
                with self._js_hash_lock:
                    cached_entry = self._js_hash_cache.get(digest)
                if cached_entry is not None:
                    cached_rows, cached_discoveries = cached_entry
                    if cached_rows:
                        restamped = [
                            json_dumps({**row, "filename": line, "sourceEndpoint": line}) + "\n"
                            for row in cached_rows
                        ]
                        self._write_lines(result_file, restamped, file_lock)
                    self._reemit_discoveries(cached_discoveries, line, dynamic_tasks_queue)
                    return
            self._run_node_file_pipeline(
                result_file, line, "js", tmp_path, file_lock, dynamic_tasks_queue, cache_digest=digest,
            )
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def source_parse_pipeline(self, result_file, line, file_lock, dynamic_tasks_queue):
        from urllib.parse import urlsplit
        wp_rows = []
        ext_js_urls = []
        combined = script_stripper_text(
            line, silent=True, timeout=self.network_timeout,
            wp_out=wp_rows, js_urls_out=ext_js_urls,
        )
        if dynamic_tasks_queue is not None and ext_js_urls:
            for js_url in ext_js_urls:
                dynamic_tasks_queue.put({"url": js_url, "cat": "js", "speculative": False})
        if wp_rows:
            self._write_lines(result_file, wp_rows, file_lock)
        if not combined:
            return
        # Deduplicate identical inline <script> bodies across sibling HTML pages on the SAME
        # host (external <script src> and WordPress HTML assets above were already extracted).
        # Keying by host preserves attribution and relative chunk discovery across subdomains.
        inline_digest = hashlib.blake2b(combined.encode("utf-8", errors="replace"), digest_size=16).digest()
        try:
            host_key = (urlsplit(line).netloc or "").lower()
        except ValueError:
            host_key = ""
        dedupe_key = (host_key, inline_digest)
        with self._inline_ast_lock:
            if dedupe_key in self._seen_inline_hashes:
                return
            if len(self._seen_inline_hashes) < 65536:
                self._seen_inline_hashes.add(dedupe_key)
        fd, tmp_path = fast_mkstemp(prefix="mf_src_", suffix=".js")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(combined)
            del combined
            self._run_node_file_pipeline(result_file, line, "source", tmp_path, file_lock, dynamic_tasks_queue)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    @staticmethod
    def _write_lines(result_file, lines, file_lock):
        if not lines:
            return
        if file_lock:
            file_lock.acquire()
        try:
            with open(result_file, "a", encoding="utf-8") as f:
                f.writelines(lines)
        finally:
            if file_lock:
                file_lock.release()

    def _run_node_file_pipeline(self, result_file, url, dep_type, file_path, file_lock, dynamic_tasks_queue, cache_digest=None):
        """Hand a temp file path to a Node daemon (zero base64) and persist JSONL output."""
        lines = self.node_pool.request_file(
            f"{url}|{dep_type}", file_path, timeout=_NODE_TIMEOUT,
            line_filter=lambda ln: ln.startswith("{"),
        )
        from urllib.parse import urlsplit
        buffer = []
        cached_parsed = [] if cache_digest is not None else None
        cached_discoveries = [] if cache_digest is not None else None
        try:
            base_sp = urlsplit(url)
            base_origin = f"{base_sp.scheme}://{base_sp.netloc}".lower()
            base_dir = (base_sp.path or "/").rsplit("/", 1)[0] + "/"
        except ValueError:
            base_origin, base_dir = "", "/"
        for resp_line in lines:
            if '"_map_discovery"' in resp_line or '"_js_discovery"' in resp_line:
                try:
                    msg = json_loads(resp_line)
                except ValueError:
                    continue
                disc_url = msg.get("url")
                if disc_url:
                    cat = "map" if msg.get("type") == "_map_discovery" else "js"
                    spec = bool(msg.get("speculative"))
                    if dynamic_tasks_queue is not None:
                        dynamic_tasks_queue.put({"url": disc_url, "cat": cat, "speculative": spec})
                    if cached_discoveries is not None and len(cached_discoveries) < 250:
                        if cat == "map" and spec:
                            cached_discoveries.append({"kind": "speculative_map"})
                        else:
                            try:
                                dsp = urlsplit(disc_url)
                                d_origin = f"{dsp.scheme}://{dsp.netloc}".lower()
                                if d_origin == base_origin:
                                    d_path = dsp.path or "/"
                                    rel = d_path[len(base_dir):] if d_path.startswith(base_dir) else d_path
                                    if dsp.query:
                                        rel += f"?{dsp.query}"
                                    cached_discoveries.append({"kind": "relative", "rel": rel, "cat": cat, "speculative": spec})
                                else:
                                    cached_discoveries.append({"kind": "absolute", "url": disc_url, "cat": cat, "speculative": spec})
                            except ValueError:
                                pass
                continue
            buffer.append(resp_line + "\n")
            if cached_parsed is not None:
                try:
                    obj = json_loads(resp_line)
                    if isinstance(obj, dict):
                        cached_parsed.append(obj)
                except ValueError:
                    pass

        if cache_digest is not None and cached_parsed is not None:
            with self._js_hash_lock:
                if len(self._js_hash_cache) < self._js_hash_limit:
                    self._js_hash_cache[cache_digest] = (cached_parsed, cached_discoveries or [])

        self._write_lines(result_file, buffer, file_lock)

    def cleanup(self):
        self.node_pool.shutdown()

ServiceRegistry.register("js_parser", JSParserService)
