import os
import json
import re
import base64
import time
import queue
import threading
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

try:
    import tomllib
except ImportError:
    tomllib = None

import sys
import re

def is_html_or_xml(content: str) -> bool:
    if not content:
        return False
    stripped = content.strip()
    if stripped.startswith("<!DOCTYPE") or stripped.startswith("<html") or stripped.startswith("<?xml"):
        return True
    sample = stripped[:1000].lower()
    return bool(re.search(r'<(?:!doctype|html|head|body|script|link|div|meta|title|p|span)\b', sample))


DISALLOWED_PYTHON_PKG_NAMES = {
    "class", "href", "rel", "id", "type", "style", "src", "d", "xmlns",
    "fill", "stroke", "stroke-width", "viewbox", "height", "width", "itemprop",
    "popover-data", "lifecycle-class", "lifecycle-name", "show-version", "is-inline",
    "onclick", "preload", "troubleshoot", "reference", "badge-key", "hx-history",
    "hx-ext", "hx-boost", "hx-push-url", "hx-target", "hx-select", "hx-swap",
    "hx-disable", "--", "w-full", "mx-auto", "show-popover", "show-lifecycle-name",
    "has-multiple-lifecycles", "aria-hidden", "data-docs-builder-version"
}

class PythonParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        pool_size = config.get("extractor", {}).get("python_pool_size", 5)
        daemon_script = os.path.join(os.path.dirname(__file__), "daemon.py")
        self.pool = IPCPool([sys.executable, daemon_script], cwd=os.getcwd(), pool_size=pool_size)

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")

        if url.endswith(".py"):
            self._parse_python_ast(url, result_file, file_lock)
        elif url.endswith("requirements.txt"):
            self._parse_requirements(url, result_file, file_lock)
        elif url.endswith("pyproject.toml"):
            self._parse_pyproject(url, result_file, file_lock)
        elif url.endswith("Pipfile"):
            self._parse_pipfile(url, result_file, file_lock)
        elif url.endswith("Pipfile.lock"):
            self._parse_pipfile_lock(url, result_file, file_lock)
            
        return {"success": True}

    def _parse_python_ast(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        proc = self.pool.acquire()
        # BUG-01/03 FIX: released flag ensures exactly one pool return on all paths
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
            log.error(f"Python AST error on {url}: {e}")
        finally:
            if not released:
                self.pool.recreate(proc)

    def _parse_requirements(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data or is_html_or_xml(data): return
        
        seen = set()
        buffer = []
        for line in data.splitlines():
            line = line.split('#')[0].strip()
            if not line: continue
            # Skip HTML tags, comments, closing tags
            if line.startswith("<") or "</" in line or line.endswith("/>") or line.endswith(">"):
                continue
            # Strip extras if present: package[extra1,extra2] -> package
            line_no_extras = re.sub(r'\[[^\]]*\]', '', line)
            
            # Pip package lines: package followed optionally by valid pip version operator (==, >=, <=, ~=, !=, <, >, ===)
            # Crucial: reject bare '=' (HTML attribute syntax: attr="value")
            match = re.match(r'^([a-zA-Z0-9](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9])?)\s*((?:==|>=|<=|~=|!=|<|>|===)\s*[^;\s]+)?(?:\s*;.*)?$', line_no_extras)
            if match:
                pkg, ver = match.groups()
                if pkg.lower() in DISALLOWED_PYTHON_PKG_NAMES:
                    continue
                # Also check that version doesn't start with quotes (HTML attribute value)
                if ver and (ver.startswith('="') or ver.startswith("='")):
                    continue
                if pkg not in seen:
                    seen.add(pkg)
                    buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver.strip() if ver else ""}) + "\n")
            elif re.match(r'^[a-zA-Z0-9](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9])?$', line_no_extras):
                pkg = line_no_extras.strip()
                if pkg.lower() not in DISALLOWED_PYTHON_PKG_NAMES and pkg not in seen:
                    seen.add(pkg)
                    buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ""}) + "\n")
                        
        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_pyproject(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data or is_html_or_xml(data): return
        
        buffer = []
        seen = set()

        if tomllib:
            try:
                parsed = tomllib.loads(data)
                deps = parsed.get("project", {}).get("dependencies", [])
                for dep in deps:
                    match = re.match(r'^([a-zA-Z0-9_\-]+)([=<>~!].*)?$', dep)
                    if match:
                        pkg, ver = match.groups()
                        if pkg not in seen:
                            seen.add(pkg)
                            buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver if ver else ""}) + "\n")
            except Exception:
                pass
        else:
            # BUG-12 FIX: Rewrote the fallback line-by-line parser.
            # Old code reset `in_deps` on ANY [tool.*] header (including
            # [tool.poetry.dependencies]) and required an exact space before `[`.
            # New code: any TOML section header ends dep-collection mode, and
            # the `dependencies = [` trigger uses a regex to handle no-space variants.
            in_deps = False
            for line in data.splitlines():
                stripped = line.strip()
                if stripped.startswith("["):
                    # New section: exit dep-collection mode
                    in_deps = False
                    continue
                # Match "dependencies = [" or "dependencies=[" (PEP 621 format)
                if re.match(r'^dependencies\s*=\s*\[', stripped):
                    in_deps = True
                    continue
                # End of the list
                if stripped == "]":
                    in_deps = False
                if in_deps:
                    match = re.search(r'[\'"]([a-zA-Z0-9_\-]+)([=<>~!\s][^\'"]*)?[\'"]', stripped)
                    if match:
                        pkg, ver = match.groups()
                        if pkg not in seen:
                            seen.add(pkg)
                            buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver.strip() if ver else ""}) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_pipfile(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data or is_html_or_xml(data): return
        
        buffer = []
        seen = set()
        in_deps = False
        for line in data.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_deps = stripped in ("[packages]", "[dev-packages]")
                continue
            # BUG-13 FIX: Use maxsplit=1 so versions containing "=" are not split.
            # Also skip TOML inline tables like {version = "==2.28", extras = [...]}.
            if in_deps and "=" in stripped:
                parts = stripped.split("=", 1)
                pkg = parts[0].strip().strip('"\'')
                ver_raw = parts[1].strip().strip('"\'') if len(parts) > 1 else ""
                # Skip inline table values (TOML dicts)
                if ver_raw.startswith("{"):
                    ver_raw = ""
                if pkg and pkg not in seen:
                    seen.add(pkg)
                    buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver_raw}) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_pipfile_lock(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=True, silent=True)
        if not data or not isinstance(data, dict): return
        
        buffer = []
        seen = set()
        for section in ["default", "develop"]:
            deps = data.get(section, {})
            if isinstance(deps, dict):
                for pkg, info in deps.items():
                    ver = info.get("version", "") if isinstance(info, dict) else ""
                    if pkg not in seen:
                        seen.add(pkg)
                        buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver}) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def cleanup(self):
        if hasattr(self, 'pool'):
            self.pool.shutdown()

ServiceRegistry.register("python_parser", PythonParserService)
