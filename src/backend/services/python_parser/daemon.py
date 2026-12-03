import ast
import sys
import json
import base64
try:
    import libcst as cst
    import libcst.helpers as helpers
except ImportError:
    cst = None
    helpers = None

KNOWN_PYTHON_NAMESPACES = {
    "google",         # google.cloud, google.auth, google.protobuf
    "azure",          # azure.identity, azure.storage, azure.mgmt
    "amazon", "aws",  # aws.cdk, amazon.ion
    "oslo",           # OpenStack libraries (oslo.config, oslo.log)
    "zope",           # zope.interface, zope.component
    "sphinxcontrib",  # sphinxcontrib.htmlhelp
    "plone",          # plone.app, plone.rest
    "ckanext",        # ckanext.spatial
    "repoze",         # repoze.who, repoze.what
    "paste",          # paste.deploy
}

# Namespace sub-packages whose distribution names include a third segment
# (google.cloud.storage -> google-cloud-storage, azure.mgmt.compute -> azure-mgmt-compute).
_THREE_LEVEL_NAMESPACES = {
    ("google", "cloud"), ("azure", "mgmt"), ("azure", "storage"), ("azure", "keyvault"),
    ("azure", "ai"), ("azure", "monitor"), ("azure", "eventhub"), ("azure", "servicebus"),
}

# google.* modules shipped by distributions with different names
_GOOGLE_DISTRIBUTIONS = {
    "protobuf": "protobuf",
    "auth": "google-auth",
    "oauth2": "google-auth",
    "api_core": "google-api-core",
    "rpc": "googleapis-common-protos",
    "type": "googleapis-common-protos",
}


def resolve_python_package(full_name: str) -> str:
    if not full_name:
        return ""
    parts = full_name.split(".")
    root = parts[0]
    if root == "__future__":
        return ""
    if len(parts) >= 2 and root in KNOWN_PYTHON_NAMESPACES:
        if root == "google" and parts[1] in _GOOGLE_DISTRIBUTIONS:
            return _GOOGLE_DISTRIBUTIONS[parts[1]]
        if len(parts) >= 3 and (root, parts[1]) in _THREE_LEVEL_NAMESPACES:
            return "-".join(p.replace("_", "-") for p in parts[:3])
        return f"{root}-{parts[1].replace('_', '-')}"
    return root


_CST_BASE = cst.CSTVisitor if cst is not None else object


class DependencyExtractor(_CST_BASE):

    def __init__(self):
        if cst is not None:
            super().__init__()
        self.dependencies = set()

    def _add(self, name):
        pkg = resolve_python_package(name)
        if pkg:
            self.dependencies.add(pkg)

    def visit_Import(self, node: "cst.Import"):
        for alias in node.names:
            name = helpers.get_full_name_for_node(alias.name)
            if name:
                self._add(name)
        return False

    def visit_ImportFrom(self, node: "cst.ImportFrom"):
        # Relative imports (from . import x, from .utils import y) are local modules
        if node.relative:
            return False
        if node.module:
            name = helpers.get_full_name_for_node(node.module)
            if not name:
                return False
            parts = name.split(".")
            # "from google.cloud import storage" imports the google-cloud-storage distribution
            if (len(parts) == 2 and tuple(parts) in _THREE_LEVEL_NAMESPACES
                    and not isinstance(node.names, cst.ImportStar)):
                for alias in node.names:
                    sub = helpers.get_full_name_for_node(alias.name)
                    if sub:
                        self._add(f"{name}.{sub}")
                return False
            self._add(name)
        return False


_MAX_LIBCST_BYTES = 2 * 1024 * 1024


def _extract_via_stdlib_ast(source_code: str) -> list[str]:
    tree = ast.parse(source_code)
    deps: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                pkg = resolve_python_package(alias.name)
                if pkg:
                    deps.add(pkg)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            if node.module:
                parts = node.module.split(".")
                if len(parts) == 2 and tuple(parts) in _THREE_LEVEL_NAMESPACES:
                    has_star = any(a.name == "*" for a in node.names)
                    if not has_star:
                        for alias in node.names:
                            pkg = resolve_python_package(f"{node.module}.{alias.name}")
                            if pkg:
                                deps.add(pkg)
                        continue
                pkg = resolve_python_package(node.module)
                if pkg:
                    deps.add(pkg)
    return sorted(deps)


def extract_python_dependencies(source_code: str) -> list[str]:
    """Parse Python source using C-backed stdlib `ast.parse` first (20x-50x faster
    and bounded against pathological inputs), falling back to `libcst` on SyntaxError
    for files <= 2 MiB."""
    if source_code.startswith("\ufeff"):
        source_code = source_code[1:]
    try:
        return _extract_via_stdlib_ast(source_code)
    except (SyntaxError, ValueError, RecursionError):
        if cst is None or len(source_code) > _MAX_LIBCST_BYTES:
            raise
    module = cst.parse_module(source_code)
    extractor = DependencyExtractor()
    module.visit(extractor)
    return sorted(extractor.dependencies)


def parse_python(source_code, source_url):
    try:
        for dep in extract_python_dependencies(source_code):
            # We don't know versions for standard AST imports
            print(json.dumps({
                "type": "python_package",
                "filename": source_url,
                "sourceEndpoint": source_url,
                "dependency": dep,
                "version": "",
                "evidence": ["IMPORT"],
            }))
    except Exception as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)


def main():
    """
    Python AST Daemon using libcst.
    Listens on stdin for chunks:
      CHUNK|<url>|<b64_data>
      EXECUTE|<url>
    """
    chunks = []
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line: continue

        try:
            if line.startswith("CHUNK|"):
                # The base64 slice follows the last '|' (the URL may contain '|')
                chunks.append(line.rsplit("|", 1)[1])
            elif line.startswith("EXECUTE|"):
                source_url = line[len("EXECUTE|"):] or "unknown"
                source_code = base64.b64decode("".join(chunks)).decode("utf-8", errors="replace")
                chunks = []
                if source_code.startswith("﻿"):
                    source_code = source_code[1:]
                parse_python(source_code, source_url)

                print("IPC_DONE")
                sys.stdout.flush()
        except Exception as e:
            chunks = []
            print(json.dumps({"error": str(e)}), file=sys.stderr)
            print("IPC_DONE")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
