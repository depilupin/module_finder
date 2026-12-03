"""Pure-Python manifest & lockfile parser for Go, Rust, Ruby, and .NET/NuGet.

No external daemons or language toolchains required — parses:
  - Go:       go.mod, go.sum
  - Rust:     Cargo.toml, Cargo.lock (stdlib tomllib)
  - Ruby:     Gemfile, Gemfile.lock
  - NuGet:    *.csproj, packages.config (stdlib ElementTree), packages.lock.json (json)
"""

import json
import re
import tomllib
import xml.etree.ElementTree as ET

from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from utils.fetcher import in_memory_fetch
from utils.patterns import url_basename
from utils.logger import get_logger

log = get_logger()

_GO_REQ_LINE_RE = re.compile(r"^\s*([^\s/]+(?:/[^\s]+)+)\s+(v[0-9][^\s]*)", re.IGNORECASE)
_GO_SUM_LINE_RE = re.compile(r"^([^\s/]+(?:/[^\s]+)+)\s+(v[0-9][^\s/]+?)(?:/go\.mod)?\s+h1:")
_GEMFILE_RE = re.compile(r"""^\s*gem\s+['"]([A-Za-z0-9._-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""")
_GEMLOCK_SPEC_RE = re.compile(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([^)]+)\)")


def _looks_like_html(text: str) -> bool:
    head = (text or "").lstrip()[:500].lower()
    return head.startswith(("<!doctype", "<html")) or "<head" in head or "<body" in head


class EcosystemParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        self.network_timeout = config.get("extractor", {}).get("network_timeout", 30)

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")
        name = url_basename(url)
        lower = name.lower()

        try:
            if lower == "go.mod":
                self._parse_go_mod(url, result_file, file_lock)
            elif lower == "go.sum":
                self._parse_go_sum(url, result_file, file_lock)
            elif lower == "cargo.toml":
                self._parse_cargo_toml(url, result_file, file_lock)
            elif lower == "cargo.lock":
                self._parse_cargo_lock(url, result_file, file_lock)
            elif lower == "gemfile":
                self._parse_gemfile(url, result_file, file_lock)
            elif lower == "gemfile.lock":
                self._parse_gemfile_lock(url, result_file, file_lock)
            elif lower.endswith(".csproj"):
                self._parse_csproj(url, result_file, file_lock)
            elif lower == "packages.config":
                self._parse_packages_config(url, result_file, file_lock)
            elif lower == "packages.lock.json":
                self._parse_packages_lock_json(url, result_file, file_lock)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    @staticmethod
    def _write(buffer: list[str], result_file: str, file_lock) -> None:
        if not buffer:
            return
        if file_lock:
            with file_lock:
                with open(result_file, "a", encoding="utf-8") as f:
                    f.writelines(buffer)
        else:
            with open(result_file, "a", encoding="utf-8") as f:
                f.writelines(buffer)

    @staticmethod
    def _row(entry_type: str, url: str, dep: str, version: str, evidence: list[str]) -> str:
        return json.dumps({
            "type": entry_type,
            "filename": url,
            "sourceEndpoint": url,
            "dependency": dep,
            "version": version or "",
            "versionSource": "manifest",
            "confidence": 1.0,
            "evidence": evidence,
        }) + "\n"

    # ── Go ────────────────────────────────────────────────────────────────

    def _parse_go_mod(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        in_require = False
        seen = set()
        buf = []
        for raw in data.splitlines():
            line = raw.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            target = line[len("require"):].strip() if line.startswith("require ") else (line if in_require else "")
            if not target:
                continue
            m = _GO_REQ_LINE_RE.match(target)
            if not m:
                continue
            mod, ver = m.group(1), m.group(2)
            key = (mod, ver)
            if key not in seen:
                seen.add(key)
                buf.append(self._row("go_package", url, mod, ver, ["GO_MOD"]))
        self._write(buf, result_file, file_lock)

    def _parse_go_sum(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        seen = set()
        buf = []
        for line in data.splitlines():
            m = _GO_SUM_LINE_RE.match(line.strip())
            if not m:
                continue
            mod, ver = m.group(1), m.group(2)
            key = (mod, ver)
            if key not in seen:
                seen.add(key)
                buf.append(self._row("go_package", url, mod, ver, ["GO_SUM"]))
        self._write(buf, result_file, file_lock)

    # ── Rust ──────────────────────────────────────────────────────────────

    def _parse_cargo_toml(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        try:
            parsed = tomllib.loads(data)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"Invalid Cargo.toml in {url}: {e}") from e
        seen = set()
        buf = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = parsed.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                ver = ""
                if isinstance(spec, str):
                    ver = spec.strip()
                elif isinstance(spec, dict):
                    if any(k in spec for k in ("path", "git")):
                        continue  # local or git dependency
                    pkg_name = spec.get("package")
                    if isinstance(pkg_name, str) and pkg_name.strip():
                        name = pkg_name.strip()
                    ver = str(spec.get("version") or "").strip()
                if name and name not in seen:
                    seen.add(name)
                    buf.append(self._row("rust_package", url, name, ver, ["CARGO_TOML"]))
        self._write(buf, result_file, file_lock)

    def _parse_cargo_lock(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        try:
            parsed = tomllib.loads(data)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"Invalid Cargo.lock in {url}: {e}") from e
        seen = set()
        buf = []
        for pkg in parsed.get("package") or []:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            ver = str(pkg.get("version") or "").strip()
            source = str(pkg.get("source") or "")
            if not name:
                continue
            # Entries without a source are local workspace crates.
            if not source:
                continue
            evidence = ["CARGO_LOCK"]
            if "crates.io" not in source:
                evidence.append("NON_PUBLIC_REGISTRY")
            key = (name, ver)
            if key not in seen:
                seen.add(key)
                buf.append(self._row("rust_package", url, name, ver, evidence))
        self._write(buf, result_file, file_lock)

    # ── Ruby ──────────────────────────────────────────────────────────────

    def _parse_gemfile(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        evidence = ["GEMFILE"]
        if re.search(r"""source\s+['"]https?://(?!rubygems\.org)""", data, re.IGNORECASE):
            evidence.append("NON_PUBLIC_REGISTRY")
        seen = set()
        buf = []
        for raw in data.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if re.search(r"\b(?:path|git|github)\s*[:=]", line):
                continue
            m = _GEMFILE_RE.match(line)
            if not m:
                continue
            name, ver = m.group(1), (m.group(2) or "").strip()
            if name not in seen:
                seen.add(name)
                buf.append(self._row("ruby_package", url, name, ver, list(evidence)))
        self._write(buf, result_file, file_lock)

    def _parse_gemfile_lock(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        in_gem = False
        in_specs = False
        seen = set()
        buf = []
        for line in data.splitlines():
            if line.strip() == "GEM":
                in_gem = True
                in_specs = False
                continue
            if in_gem and line and not line.startswith(" "):
                in_gem = False
                in_specs = False
                continue
            if in_gem and line.strip() == "specs:":
                in_specs = True
                continue
            if in_specs:
                m = _GEMLOCK_SPEC_RE.match(line)
                if m:
                    name, ver = m.group(1), m.group(2).strip()
                    key = (name, ver)
                    if key not in seen:
                        seen.add(key)
                        buf.append(self._row("ruby_package", url, name, ver, ["GEMFILE_LOCK"]))
        self._write(buf, result_file, file_lock)

    # ── .NET / NuGet ──────────────────────────────────────────────────────

    def _parse_csproj(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        cleaned = re.sub(r'\sxmlns(:\w+)?=("[^"]*"|\'[^\']*\')', "", data)
        try:
            root = ET.fromstring(cleaned)
        except ET.ParseError as e:
            raise ValueError(f"Invalid .csproj XML in {url}: {e}") from e
        seen = set()
        buf = []
        for node in root.findall(".//PackageReference"):
            name = (node.attrib.get("Include") or node.attrib.get("Update") or "").strip()
            ver = (node.attrib.get("Version") or "").strip()
            if not ver:
                ver_el = node.find("Version")
                if ver_el is not None and ver_el.text:
                    ver = ver_el.text.strip()
            if name and "$(" not in name and name.lower() not in seen:
                seen.add(name.lower())
                buf.append(self._row("nuget_package", url, name, "" if "$(" in ver else ver, ["CSPROJ"]))
        self._write(buf, result_file, file_lock)

    def _parse_packages_config(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True)
        if not data or _looks_like_html(data):
            return
        try:
            root = ET.fromstring(data)
        except ET.ParseError as e:
            raise ValueError(f"Invalid packages.config XML in {url}: {e}") from e
        seen = set()
        buf = []
        for node in root.findall(".//package"):
            name = (node.attrib.get("id") or "").strip()
            ver = (node.attrib.get("version") or "").strip()
            if name and name.lower() not in seen:
                seen.add(name.lower())
                buf.append(self._row("nuget_package", url, name, ver, ["PACKAGES_CONFIG"]))
        self._write(buf, result_file, file_lock)

    def _parse_packages_lock_json(self, url, result_file, file_lock):
        data = in_memory_fetch(url, timeout=self.network_timeout, silent=True, as_json=True)
        if not data or not isinstance(data, dict):
            return
        deps_root = data.get("dependencies")
        if not isinstance(deps_root, dict):
            return
        seen = set()
        buf = []
        for _tfm, pkgs in deps_root.items():
            if not isinstance(pkgs, dict):
                continue
            for name, info in pkgs.items():
                if not isinstance(info, dict):
                    continue
                if info.get("type") == "Project":
                    continue
                ver = str(info.get("resolved") or info.get("requested") or "").strip()
                key = (name.lower(), ver)
                if name and key not in seen:
                    seen.add(key)
                    buf.append(self._row("nuget_package", url, name, ver, ["PACKAGES_LOCK_JSON"]))
        self._write(buf, result_file, file_lock)

    def cleanup(self):
        pass


ServiceRegistry.register("ecosystem_parser", EcosystemParserService)
