import os
import sys
import json
import re
import base64
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.core.ipc_pool import IPCPool
from utils.fetcher import in_memory_fetch
from utils.patterns import url_basename
from utils.logger import get_logger

log = get_logger()

try:
    import tomllib
except ImportError:
    tomllib = None


DISALLOWED_PYTHON_PKG_NAMES = {
    "class", "href", "rel", "id", "type", "style", "src", "d", "xmlns",
    "fill", "stroke", "stroke-width", "viewbox", "height", "width", "itemprop",
    "popover-data", "lifecycle-class", "lifecycle-name", "show-version", "is-inline",
    "onclick", "preload", "troubleshoot", "reference", "badge-key", "hx-history",
    "hx-ext", "hx-boost", "hx-push-url", "hx-target", "hx-select", "hx-swap",
    "hx-disable", "--", "w-full", "mx-auto", "show-popover", "show-lifecycle-name",
    "has-multiple-lifecycles", "aria-hidden", "data-docs-builder-version"
}

_RUNTIME_ONLY_NAMES = {'python', 'pip', 'setuptools', 'wheel'}

# PEP 508 distribution name: letters/digits with ., _, - inside
_DIST_NAME_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?')

_INDEX_OPTION_RE = re.compile(r'^(?:--extra-index-url|--index-url|-i)(?:\s+|=)(\S+)', re.IGNORECASE)
_INLINE_COMMENT_RE = re.compile(r'\s+#')
_DIRECT_REF_PREFIX_RE = re.compile(r'^(?:git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)')
_DIRECT_REF_AT_RE = re.compile(r'\s@\s|^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*@')
_REQ_SPLIT_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\s*\[[^\]]*\])?\s*(.*)$')
_TRAILING_OPT_RE = re.compile(r'\s+--')
_VERSION_SPEC_RE = re.compile(r'^(===|==|>=|<=|~=|!=|<|>|=)\s*([^\s;]+)')
_ALPHA_START_RE = re.compile(r'^[A-Za-z]')
_NORM_KEY_RE = re.compile(r'[-_.]+')
_HTML_TAG_RE = re.compile(r'<(?:!doctype|html|head|body|script|link|div|meta|title|p|span)\b')


def _package_name_and_version(raw_requirement: str):
    """Parse one PEP 508 / pip / conda requirement into (name, version_spec).

    Returns None for comments, pip options (-r, -e, --hash ...), direct URL / VCS
    references (never resolved from an index, so not confusable), and junk.
    """
    if not raw_requirement:
        return None

    text = raw_requirement.strip().strip('"\'')
    if not text or text.startswith('#'):
        return None

    # Remove inline comments ("requests==2.0 # comment")
    text = _INLINE_COMMENT_RE.split(text, maxsplit=1)[0].strip()
    if not text:
        return None

    # pip options and editable/VCS installs are not index package names
    if text.startswith('-'):
        return None

    # Conda channel prefixes like conda-forge::requests>=2.0.
    if '::' in text and not text.startswith(('git+', 'http://', 'https://')):
        text = text.split('::', 1)[1].strip()
    if not text:
        return None

    lowered = text.lower()
    if lowered.startswith(('pip:', 'pip ', 'python=')) or lowered in _RUNTIME_ONLY_NAMES:
        return None

    # Direct references ("pkg @ https://...", git+..., local paths) bypass the index
    if _DIRECT_REF_PREFIX_RE.match(text) or _DIRECT_REF_AT_RE.search(text):
        return None

    # Remove environment markers, which are not relevant to package identity.
    text = text.split(';', 1)[0].strip().rstrip(',')
    if not text or text.startswith('{'):
        return None

    match = _REQ_SPLIT_RE.match(text)
    if not match:
        return None

    pkg = match.group(1)
    suffix = match.group(2).strip()
    if not _DIST_NAME_RE.fullmatch(pkg):
        return None
    if pkg.lower() in DISALLOWED_PYTHON_PKG_NAMES or pkg.lower() in _RUNTIME_ONLY_NAMES:
        return None

    version = ''
    if suffix:
        # Drop trailing pip per-requirement options such as --hash=...
        suffix = _TRAILING_OPT_RE.split(suffix, maxsplit=1)[0].strip()
        version_match = _VERSION_SPEC_RE.match(suffix)
        if version_match:
            version = version_match.group(0).strip()
            if '"' in version or "'" in version:
                return None  # attribute-like junk such as key="value"
        elif suffix and not _ALPHA_START_RE.match(suffix):
            version = suffix
        else:
            # Trailing words that are not a version spec mean this is not a requirement line
            return None

    return pkg, version


def _record(url, pkg, version, evidence):
    return json.dumps({
        "type": "python_package",
        "filename": url,
        "sourceEndpoint": url,
        "dependency": pkg,
        "version": version or "",
        "evidence": evidence if isinstance(evidence, list) else [evidence],
    }) + "\n"


def _append_dependency_record(buffer, seen, url, pkg, version, evidence):
    if not pkg or pkg.lower() in DISALLOWED_PYTHON_PKG_NAMES or pkg.lower() in _RUNTIME_ONLY_NAMES:
        return
    key = _NORM_KEY_RE.sub('-', pkg).lower()
    if key in seen:
        return
    seen.add(key)
    buffer.append(_record(url, pkg, version, evidence))


def is_html_or_xml(content: str) -> bool:
    if not content:
        return False
    stripped = content.strip()
    if stripped.startswith("<!DOCTYPE") or stripped.startswith("<html") or stripped.startswith("<?xml"):
        return True
    sample = stripped[:1000].lower()
    return bool(_HTML_TAG_RE.search(sample))


def _is_index_source(spec):
    """True when a Poetry/Pipfile dependency table resolves from a package index."""
    if isinstance(spec, str):
        return True
    if isinstance(spec, dict):
        return not any(k in spec for k in ("path", "git", "url", "file", "hg", "svn", "bzr", "editable"))
    if isinstance(spec, list):  # Poetry multiple-constraint dependencies
        return any(_is_index_source(item) for item in spec)
    return False


def _table_version(spec):
    if isinstance(spec, str):
        return "" if spec.strip() == "*" else spec.strip()
    if isinstance(spec, dict):
        value = spec.get("version", "")
        return "" if not isinstance(value, str) or value.strip() == "*" else value.strip()
    return ""


class PythonParserService(BaseService):
    def initialize(self, config: dict):
        self.config = config
        extractor = config.get("extractor", {})
        self.ast_timeout = extractor.get("ast_timeout", 30)
        self.network_timeout = extractor.get("network_timeout", 30)
        # Python AST parsing runs directly in-process via libcst (no child daemons).
        self.pool = None

    def execute(self, payload: dict) -> dict:
        url = payload.get("url")
        result_file = payload.get("result_file")
        file_lock = payload.get("file_lock")
        name = url_basename(url)

        try:
            if name.endswith(".py"):
                self._parse_python_ast(url, result_file, file_lock)
            elif re.fullmatch(r'requirements[\w.-]*\.txt', name, re.IGNORECASE):
                self._parse_requirements(url, result_file, file_lock)
            elif name == "pyproject.toml":
                self._parse_pyproject(url, result_file, file_lock)
            elif name == "Pipfile":
                self._parse_pipfile(url, result_file, file_lock)
            elif name == "Pipfile.lock":
                self._parse_pipfile_lock(url, result_file, file_lock)
            elif name == "poetry.lock":
                self._parse_poetry_lock(url, result_file, file_lock)
            elif name in ("environment.yml", "environment.yaml"):
                self._parse_conda_environment(url, result_file, file_lock)
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {"success": True}

    def _fetch(self, url, as_json=False):
        return in_memory_fetch(url, as_json=as_json, silent=True, timeout=self.network_timeout)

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

    def _parse_python_ast(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data or is_html_or_xml(data):
            return
        from src.backend.services.python_parser.daemon import extract_python_dependencies
        try:
            deps = extract_python_dependencies(data)
        except Exception as e:
            log.debug(f"Python AST parse failed for {url}: {e}")
            return
        buffer = [
            json.dumps({
                "type": "python_package",
                "filename": url,
                "sourceEndpoint": url,
                "dependency": dep,
                "version": "",
                "evidence": ["IMPORT"],
            }) + "\n"
            for dep in deps
        ]
        self._write(buffer, result_file, file_lock)

    def _parse_requirements(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data or is_html_or_xml(data): return

        seen = set()
        buffer = []
        extra_index = False
        # Join backslash line continuations
        text = re.sub(r'\\\r?\n', ' ', data)
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            index_match = _INDEX_OPTION_RE.match(line)
            if index_match:
                if line.lower().startswith('--extra-index-url') or 'pypi.org' not in index_match.group(1):
                    extra_index = True
                continue
            # Skip HTML tags, comments, closing tags
            if line.startswith("<") or "</" in line or line.endswith("/>") or line.endswith(">"):
                continue

            parsed = _package_name_and_version(line)
            if not parsed:
                continue
            pkg, version = parsed
            _append_dependency_record(buffer, seen, url, pkg, version, "REQUIREMENTS_TXT")

        if extra_index:
            # pip merges the extra/private index with PyPI and picks the highest
            # version — the classic dependency-confusion setup. Mark every package.
            buffer = [self._add_evidence(line, "PIP_EXTRA_INDEX_URL") for line in buffer]
        self._write(buffer, result_file, file_lock)

    @staticmethod
    def _add_evidence(line, evidence):
        row = json.loads(line)
        row["evidence"].append(evidence)
        return json.dumps(row) + "\n"

    def _parse_pyproject(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data or is_html_or_xml(data): return

        buffer = []
        seen = set()

        def add_requirement(req, evidence="PYPROJECT_TOML"):
            if not isinstance(req, str):
                return
            parsed = _package_name_and_version(req)
            if parsed:
                _append_dependency_record(buffer, seen, url, parsed[0], parsed[1], evidence)

        def add_table(table, evidence="PYPROJECT_TOML"):
            if not isinstance(table, dict):
                return
            for name, spec in table.items():
                if name.lower() in _RUNTIME_ONLY_NAMES or not _is_index_source(spec):
                    continue
                if _DIST_NAME_RE.fullmatch(name):
                    _append_dependency_record(buffer, seen, url, name, _table_version(spec), evidence)

        if tomllib:
            try:
                parsed = tomllib.loads(data)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"Invalid pyproject.toml TOML in {url}: {e}") from e
            project = parsed.get("project", {}) or {}
            for req in project.get("dependencies", []) or []:
                add_requirement(req)
            for reqs in (project.get("optional-dependencies", {}) or {}).values():
                for req in reqs or []:
                    add_requirement(req)
            for reqs in (parsed.get("dependency-groups", {}) or {}).values():
                for req in reqs or []:
                    add_requirement(req)
            for req in (parsed.get("build-system", {}) or {}).get("requires", []) or []:
                add_requirement(req)
            poetry = (parsed.get("tool", {}) or {}).get("poetry", {}) or {}
            add_table(poetry.get("dependencies"), "POETRY_PYPROJECT")
            add_table(poetry.get("dev-dependencies"), "POETRY_PYPROJECT")
            for group in (poetry.get("group", {}) or {}).values():
                if isinstance(group, dict):
                    add_table(group.get("dependencies"), "POETRY_PYPROJECT")
        else:
            # Fallback line parser for interpreters without tomllib (< 3.11):
            # PEP 621 dependency arrays and Poetry dependency tables.
            in_array = False
            in_table = False
            for line in data.splitlines():
                stripped = line.split('#', 1)[0].strip() if not line.strip().startswith(('"', "'")) else line.strip()
                if stripped.startswith("["):
                    in_array = False
                    in_table = bool(re.match(r'^\[tool\.poetry\.(?:group\.[\w-]+\.)?(?:dev-)?dependencies\]$', stripped))
                    continue
                if re.match(r'^(?:dependencies|requires|[\w-]+)\s*=\s*\[', stripped) and not in_table:
                    in_array = not stripped.rstrip(',').endswith(']')
                    for req in re.findall(r'["\']([^"\']+)["\']', stripped):
                        add_requirement(req)
                    continue
                if in_array:
                    if stripped.startswith("]"):
                        in_array = False
                        continue
                    for req in re.findall(r'["\']([^"\']+)["\']', stripped):
                        add_requirement(req)
                elif in_table and "=" in stripped:
                    name, spec = stripped.split("=", 1)
                    name = name.strip().strip('"\'')
                    spec = spec.strip()
                    if spec.startswith("{") and re.search(r'\b(?:path|git|url|file)\s*=', spec):
                        continue
                    ver = re.search(r'version\s*=\s*["\']([^"\']+)', spec) if spec.startswith("{") else None
                    version = ver.group(1) if ver else spec.strip('"\'') if not spec.startswith("{") else ""
                    if name.lower() not in _RUNTIME_ONLY_NAMES and _DIST_NAME_RE.fullmatch(name):
                        _append_dependency_record(buffer, seen, url, name, "" if version == "*" else version, "POETRY_PYPROJECT")

        self._write(buffer, result_file, file_lock)

    def _parse_pipfile(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data or is_html_or_xml(data): return

        buffer = []
        seen = set()
        if tomllib:
            try:
                parsed = tomllib.loads(data)
            except tomllib.TOMLDecodeError as e:
                raise ValueError(f"Invalid Pipfile TOML in {url}: {e}") from e
            private_source = any(
                isinstance(src, dict) and "pypi.org" not in str(src.get("url", ""))
                for src in parsed.get("source", []) or []
            )
            evidence = ["PIPFILE", "NON_PUBLIC_INDEX"] if private_source else ["PIPFILE"]
            for section in ("packages", "dev-packages"):
                for name, spec in (parsed.get(section, {}) or {}).items():
                    if not _is_index_source(spec) or not _DIST_NAME_RE.fullmatch(name):
                        continue
                    _append_dependency_record(buffer, seen, url, name, _table_version(spec), list(evidence))
        else:
            in_deps = False
            for line in data.splitlines():
                stripped = line.strip()
                if stripped.startswith("["):
                    in_deps = stripped in ("[packages]", "[dev-packages]")
                    continue
                if in_deps and "=" in stripped:
                    pkg, ver_raw = (part.strip() for part in stripped.split("=", 1))
                    pkg = pkg.strip('"\'')
                    if ver_raw.startswith("{"):
                        if re.search(r'\b(?:path|git|file|editable)\s*=', ver_raw):
                            continue
                        ver = re.search(r'version\s*=\s*["\']([^"\']+)', ver_raw)
                        ver_raw = ver.group(1) if ver else ""
                    ver_raw = ver_raw.strip('"\'')
                    if pkg and _DIST_NAME_RE.fullmatch(pkg):
                        _append_dependency_record(buffer, seen, url, pkg, "" if ver_raw == "*" else ver_raw, "PIPFILE")

        self._write(buffer, result_file, file_lock)

    def _parse_pipfile_lock(self, url, result_file, file_lock):
        data = self._fetch(url, as_json=True)
        if not data or not isinstance(data, dict): return

        sources = ((data.get("_meta") or {}).get("sources") or [])
        private_source = any(isinstance(s, dict) and "pypi.org" not in str(s.get("url", "")) for s in sources)
        evidence = ["PIPFILE_LOCK", "NON_PUBLIC_INDEX"] if private_source else ["PIPFILE_LOCK"]

        buffer = []
        seen = set()
        for section in ["default", "develop"]:
            deps = data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg, info in deps.items():
                if not _is_index_source(info):
                    continue
                ver = info.get("version", "") if isinstance(info, dict) else ""
                _append_dependency_record(buffer, seen, url, pkg, ver, list(evidence))

        self._write(buffer, result_file, file_lock)

    def _parse_poetry_lock(self, url, result_file, file_lock):
        data = self._fetch(url)
        if not data or is_html_or_xml(data):
            return
        if not tomllib:
            raise RuntimeError("Parsing poetry.lock requires Python tomllib support")

        try:
            parsed = tomllib.loads(data)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"Invalid Poetry lock TOML in {url}: {e}") from e

        buffer = []
        seen = set()
        for entry in parsed.get("package", []) or []:
            if not isinstance(entry, dict):
                continue
            pkg = entry.get("name")
            version = entry.get("version", "")
            source = entry.get("source") or {}
            source_type = source.get("type") if isinstance(source, dict) else None
            if source_type in ("directory", "file", "git", "url"):
                continue  # not resolved from an index
            evidence = ["POETRY_LOCK", "NON_PUBLIC_INDEX"] if source_type == "legacy" else ["POETRY_LOCK"]
            if pkg:
                _append_dependency_record(buffer, seen, url, str(pkg), str(version), evidence)

        self._write(buffer, result_file, file_lock)

    def _parse_conda_environment(self, url, result_file, file_lock):
        """Extract only the `pip:` sub-list: conda-native packages are not PyPI names."""
        data = self._fetch(url)
        if not data or is_html_or_xml(data):
            return

        buffer = []
        seen = set()
        in_dependencies = False
        pip_indent = None
        for line in data.splitlines():
            if not line.strip() or line.strip().startswith('#'):
                continue
            indent = len(line) - len(line.lstrip())
            stripped = line.strip()
            if indent == 0:
                in_dependencies = stripped.startswith('dependencies:')
                pip_indent = None
                continue
            if not in_dependencies:
                continue
            if pip_indent is not None and indent <= pip_indent:
                pip_indent = None
            if stripped.startswith('-') and stripped[1:].strip().rstrip(':') == 'pip' and stripped.endswith(':'):
                pip_indent = indent
                continue
            if pip_indent is not None and stripped.startswith('-'):
                dep = stripped[1:].strip()
                index_match = _INDEX_OPTION_RE.match(dep)
                if index_match:
                    continue
                parsed = _package_name_and_version(dep)
                if parsed:
                    _append_dependency_record(buffer, seen, url, parsed[0], parsed[1], "ENVIRONMENT_YML")

        self._write(buffer, result_file, file_lock)

    def cleanup(self):
        if getattr(self, 'pool', None) is not None:
            self.pool.shutdown()

ServiceRegistry.register("python_parser", PythonParserService)
