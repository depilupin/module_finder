import os
import json
import re
import base64
import time
import queue
import threading
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.logger import get_logger

log = get_logger()

class JavaParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        pool_size = config.get("extractor", {}).get("java_pool_size", 5)
        
        dir_path = os.path.dirname(__file__)
        libs_dir = os.path.join(dir_path, "libs")
        jar_url = "https://repo1.maven.org/maven2/com/github/javaparser/javaparser-core/3.25.4/javaparser-core-3.25.4.jar"
        jar_path = os.path.join(libs_dir, "javaparser-core-3.25.4.jar")

        try:
            subprocess.run(["java", "-version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            subprocess.run(["javac", "-version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        except Exception:
            log.warning("Java/Javac is not installed. Java AST parser will be disabled.")
            self.pool = None
            return

        if not os.path.exists(libs_dir):
            os.makedirs(libs_dir)
        
        if not os.path.exists(jar_path):
            log.info("Downloading javaparser-core...")
            try:
                urllib.request.urlretrieve(jar_url, jar_path)
            except Exception as e:
                log.error(f"Failed to download javaparser: {e}")
                self.pool = None
                return

        daemon_src = os.path.join(dir_path, "Daemon.java")
        daemon_class = os.path.join(dir_path, "Daemon.class")
        
        if not os.path.exists(daemon_class):
            log.info("Compiling Java AST Daemon...")
            try:
                subprocess.run(
                    ["javac", "-cp", jar_path, daemon_src],
                    cwd=dir_path,
                    check=True,
                    stdout=subprocess.DEVNULL
                )
            except Exception as e:
                log.error(f"Failed to compile Java AST daemon: {e}")
                self.pool = None
                return

        cp = f".:libs/*"
        self.pool = IPCPool(["java", "-cp", cp, "Daemon"], cwd=dir_path, pool_size=pool_size)

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")

        if url.endswith(".java"):
            self._parse_java_ast(url, result_file, file_lock)
        elif url.endswith("pom.xml"):
            self._parse_pom_xml(url, result_file, file_lock)
        elif "build.gradle" in url:
            self._parse_build_gradle(url, result_file, file_lock)
            
        return {"success": True}

    def _parse_java_ast(self, url, result_file, file_lock):
        if not self.pool: return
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
            log.error(f"Java AST error on {url}: {e}")
        finally:
            if not released:
                self.pool.recreate(proc)

    def _parse_pom_xml(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        seen = set()
        buffer = []
        try:
            data = re.sub(r' xmlns="[^"]+"', '', data)
            root = ET.fromstring(data)
            
            for dep in root.findall('.//dependency'):
                group = dep.find('groupId')
                artifact = dep.find('artifactId')
                version = dep.find('version')
                
                if group is not None and artifact is not None:
                    pkg = f"{group.text}:{artifact.text}"
                    ver = version.text if version is not None else ""
                    if pkg not in seen:
                        seen.add(pkg)
                        buffer.append(json.dumps({
                            "type": "java_package", "filename": url, "sourceEndpoint": url,
                            "dependency": pkg, "version": ver, "evidence": ["POM_XML"],
                        }) + "\n")
        except ET.ParseError as e:
            raise ValueError(f"Invalid Maven POM XML from {url}: {e}") from e
                        
        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def _parse_build_gradle(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True)
        if not data: return
        
        seen = set()
        buffer = []
        pattern = r'(?:implementation|api|compileOnly|testImplementation|testCompile)\s+[\'"]([^:\'"]+):([^:\'"]+)(?::([^:\'"]+))?[\'"]'
        for match in re.finditer(pattern, data):
            group, artifact, ver = match.groups()
            pkg = f"{group}:{artifact}"
            ver = ver if ver else ""
            if pkg not in seen:
                seen.add(pkg)
                buffer.append(json.dumps({
                    "type": "java_package", "filename": url, "sourceEndpoint": url,
                    "dependency": pkg, "version": ver, "evidence": ["GRADLE_BUILD"],
                }) + "\n")

        if buffer and file_lock:
            with file_lock:
                with open(result_file, "a") as f:
                    f.writelines(buffer)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("java_parser", JavaParserService)
