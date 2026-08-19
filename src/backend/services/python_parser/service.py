import os
import json
import re
import base64
import select
import time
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
                        
            if proc.poll() is not None:
                self.pool.recreate(proc)
            else:
                self.pool.release(proc)
        except Exception as e:
            log.error(f"Python AST error on {url}: {e}")
            proc = self.pool.recreate(proc)

    def _parse_requirements(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        seen = set()
        buffer = []
        for line in data.splitlines():
            line = line.split('#')[0].strip()
            if not line: continue
            match = re.match(r'^([a-zA-Z0-9_\-]+)([=<>~!].*)?$', line)
            if match:
                pkg, ver = match.groups()
                if pkg not in seen:
                    seen.add(pkg)
                    buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver if ver else ""}) + "\n")
                        
        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_pyproject(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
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
            in_deps = False
            for line in data.splitlines():
                line = line.strip()
                if line.startswith("[project]") or line.startswith("[tool."):
                    in_deps = False
                if line == "dependencies = [":
                    in_deps = True
                    continue
                if in_deps:
                    match = re.search(r'[\'"]([a-zA-Z0-9_\-]+)([=<>~!][^\'"]*)?[\'"]', line)
                    if match:
                        pkg, ver = match.groups()
                        if pkg not in seen:
                            seen.add(pkg)
                            buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver if ver else ""}) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_pipfile(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        buffer = []
        seen = set()
        in_deps = False
        for line in data.splitlines():
            line = line.strip()
            if line.startswith("["):
                in_deps = line in ("[packages]", "[dev-packages]")
                continue
            if in_deps and "=" in line:
                pkg = line.split("=")[0].strip(' "')
                ver = line.split("=")[1].strip(' "')
                if pkg and pkg not in seen:
                    seen.add(pkg)
                    buffer.append(json.dumps({"type": "python_package", "filename": url, "dependency": pkg, "version": ver}) + "\n")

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
