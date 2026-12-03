import os
import hashlib
import json
import re
import base64
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch, fetch_to_temp_file
from utils.patterns import url_basename
from utils.logger import get_logger

log = get_logger()

_JAVAPARSER_SHA1 = "bb8741a88669c9748552ef4a7d51bcc0301b5546"

class JavaParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        self.pool = None
        pool_size = config.get("extractor", {}).get("java_pool_size", 5)
        self.ast_timeout = config.get("extractor", {}).get("ast_timeout", 30)
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)
        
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
            tmp_jar = None
            try:
                with tempfile.NamedTemporaryFile(dir=libs_dir, prefix=".javaparser-", suffix=".tmp", delete=False) as tf:
                    tmp_jar = tf.name
                urllib.request.urlretrieve(jar_url, tmp_jar)
                sha1 = hashlib.sha1()
                with open(tmp_jar, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        sha1.update(chunk)
                if sha1.hexdigest() != _JAVAPARSER_SHA1:
                    raise ValueError(
                        f"javaparser-core SHA-1 mismatch: got {sha1.hexdigest()}, expected {_JAVAPARSER_SHA1}"
                    )
                os.replace(tmp_jar, jar_path)
                tmp_jar = None
            except Exception as e:
                log.error(f"Failed to download/verify javaparser: {e}")
                self.pool = None
                return
            finally:
                if tmp_jar and os.path.exists(tmp_jar):
                    try:
                        os.unlink(tmp_jar)
                    except OSError:
                        pass

        daemon_src = os.path.join(dir_path, "Daemon.java")
        daemon_class = os.path.join(dir_path, "Daemon.class")
        
        if not os.path.exists(daemon_class) or os.path.getmtime(daemon_class) < os.path.getmtime(daemon_src):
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

        cp = os.pathsep.join([".", os.path.join("libs", "*")])
        # Cap JVM heap to 192 MB so Java daemons don't hoard 25% of host RAM.
        self.pool = IPCPool(["java", "-Xmx192m", "-cp", cp, "Daemon"], cwd=dir_path, pool_size=pool_size)

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")
        name = url_basename(url)

        try:
            if name.endswith(".java"):
                self._parse_java_ast(url, result_file, file_lock)
            elif name == "pom.xml":
                self._parse_pom_xml(url, result_file, file_lock)
            elif name in ("build.gradle", "build.gradle.kts"):
                self._parse_build_gradle(url, result_file, file_lock)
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

    def _parse_java_ast(self, url, result_file, file_lock):
        if not self.pool:
            raise RuntimeError("Java AST parser daemon is unavailable")
        tmp_path = fetch_to_temp_file(url, timeout=self.network_timeout, silent=True, suffix=".java")
        if not tmp_path:
            return
        try:
            with open(tmp_path, "r", encoding="utf-8", errors="replace") as f:
                head = f.read(20000)
            if not re.search(r'\b(?:import|package|class|interface|enum|record)\b', head):
                return
            lines = self.pool.request_file(
                url, tmp_path, timeout=self.ast_timeout,
                line_filter=lambda ln: ln.startswith("{"),
            )
            self._write([ln + "\n" for ln in lines], result_file, file_lock)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def _parse_pom_xml(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True, timeout=self.network_timeout)
        if not data or not data.strip(): return

        # Drop the default namespace so ElementTree paths stay simple
        data = re.sub(r'\sxmlns(:\w+)?=("[^"]*"|\'[^\']*\')', '', data)
        try:
            root = ET.fromstring(data)
        except ET.ParseError as e:
            raise ValueError(f"Invalid Maven POM XML from {url}: {e}") from e

        def text(node):
            return (node.text or "").strip() if node is not None else ""

        # ${property} substitution from <properties> and project coordinates
        props = {}
        props_node = root.find("properties")
        if props_node is not None:
            for child in props_node:
                props[child.tag] = text(child)
        project_version = text(root.find("version")) or text(root.find("parent/version"))
        project_group = text(root.find("groupId")) or text(root.find("parent/groupId"))
        props.update({"project.version": project_version, "pom.version": project_version,
                      "version": project_version, "project.groupId": project_group})

        def resolve(value):
            for _ in range(5):
                new = re.sub(r'\$\{([^}]+)\}', lambda m: props.get(m.group(1), m.group(0)), value)
                if new == value:
                    break
                value = new
            return value

        evidence = ["POM_XML"]
        repos = [text(r.find("url")) for r in root.findall("repositories/repository")]
        if any(r and "repo.maven.apache.org" not in r and "repo1.maven.org" not in r for r in repos):
            evidence.append("NON_PUBLIC_REPOSITORY")

        seen = set()
        buffer = []
        # Project and dependencyManagement dependencies only; <build><plugins> deps are build tooling
        dep_nodes = root.findall("dependencies/dependency") + root.findall("dependencyManagement/dependencies/dependency")
        for profile in root.findall("profiles/profile"):
            dep_nodes += profile.findall("dependencies/dependency")
        for dep in dep_nodes:
            group = resolve(text(dep.find("groupId")))
            artifact = resolve(text(dep.find("artifactId")))
            if not group or not artifact or "${" in group or "${" in artifact:
                continue
            if text(dep.find("scope")) == "system":
                continue  # loaded from a local path, never from a repository
            ver = resolve(text(dep.find("version")))
            if "${" in ver:
                ver = ""
            pkg = f"{group}:{artifact}"
            if pkg in seen:
                continue
            seen.add(pkg)
            buffer.append(json.dumps({
                "type": "java_package", "filename": url, "sourceEndpoint": url,
                "dependency": pkg, "version": ver, "evidence": list(evidence),
            }) + "\n")

        self._write(buffer, result_file, file_lock)

    # Groovy: implementation 'g:a:v' / implementation("g:a:v")  — Kotlin: implementation("g:a:v")
    _GRADLE_STRING_RE = re.compile(
        r'\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|'
        r'annotationProcessor|kapt|ksp|compile|runtime|testCompile|classpath|developmentOnly|'
        r'androidTestImplementation|debugImplementation|releaseImplementation|implementation\s*\(\s*platform)'
        r'\s*\(?\s*(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?[\'"]([^:\'"\s$]+):([^:\'"\s$]+)(?::([^:\'"\s@]+))?(?:[:@][^\'"]*)?[\'"]'
    )
    # Map notation: implementation group: 'g', name: 'a', version: 'v'
    _GRADLE_MAP_RE = re.compile(
        r'\bgroup\s*[:=]\s*[\'"]([^\'"]+)[\'"]\s*,\s*name\s*[:=]\s*[\'"]([^\'"]+)[\'"]'
        r'(?:\s*,\s*version\s*[:=]\s*[\'"]([^\'"]+)[\'"])?'
    )

    def _parse_build_gradle(self, url, result_file, file_lock):
        data = in_memory_fetch(url, as_json=False, silent=True, timeout=self.network_timeout)
        if not data: return

        # Strip comments so commented-out dependencies are not reported
        data = re.sub(r'/\*.*?\*/', '', data, flags=re.S)
        data = re.sub(r'(?m)(^|[^:])//.*$', r'\1', data)

        evidence = ["GRADLE_BUILD"]
        if re.search(r'maven\s*\{[^}]*url', data) and not re.search(r'maven\s*\{[^}]*url[^}]*(?:repo\.maven\.apache\.org|repo1\.maven\.org)', data):
            evidence.append("NON_PUBLIC_REPOSITORY")

        seen = set()
        buffer = []
        matches = [m.groups() for m in self._GRADLE_STRING_RE.finditer(data)]
        matches += [m.groups() for m in self._GRADLE_MAP_RE.finditer(data)]
        for group, artifact, ver in matches:
            pkg = f"{group}:{artifact}"
            ver = ver if ver and "$" not in ver else ""
            if pkg in seen:
                continue
            seen.add(pkg)
            buffer.append(json.dumps({
                "type": "java_package", "filename": url, "sourceEndpoint": url,
                "dependency": pkg, "version": ver, "evidence": list(evidence),
            }) + "\n")

        self._write(buffer, result_file, file_lock)

    def cleanup(self):
        if hasattr(self, 'pool') and self.pool:
            self.pool.shutdown()

ServiceRegistry.register("java_parser", JavaParserService)
