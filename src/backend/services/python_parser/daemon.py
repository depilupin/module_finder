import sys
import json
import base64
import libcst as cst
from libcst.metadata import PositionProvider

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

def resolve_python_package(full_name: str) -> str:
    if not full_name:
        return ""
    parts = full_name.split(".")
    if len(parts) >= 2 and parts[0] in KNOWN_PYTHON_NAMESPACES:
        return f"{parts[0]}-{parts[1]}"
    return parts[0]

class DependencyExtractor(cst.CSTVisitor):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self):
        super().__init__()
        self.dependencies = set()

    def visit_Import(self, node: "cst.Import"):
        for alias in node.names:
            import libcst.helpers as helpers
            name = helpers.get_full_name_for_node(alias.name)
            if name:
                pkg = resolve_python_package(name)
                if pkg:
                    self.dependencies.add(pkg)
        return False

    def visit_ImportFrom(self, node: "cst.ImportFrom"):
        if node.module:
            import libcst.helpers as helpers
            name = helpers.get_full_name_for_node(node.module)
            if name:
                pkg = resolve_python_package(name)
                if pkg:
                    self.dependencies.add(pkg)
        return False


def parse_python(source_code, source_url):
    try:
        module = cst.parse_module(source_code)
        extractor = DependencyExtractor()
        module.visit(extractor)
        for dep in extractor.dependencies:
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
    current_buffer = ""
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line: continue
        
        try:
            if line.startswith("CHUNK|"):
                # CHUNK|sourceUrl|base64Chunk
                parts = line.split("|", 2)
                if len(parts) == 3:
                    current_buffer += parts[2]
            elif line.startswith("EXECUTE|"):
                # EXECUTE|sourceUrl
                parts = line.split("|", 1)
                source_url = parts[1] if len(parts) == 2 else "unknown"
                source_code = base64.b64decode(current_buffer).decode("utf-8")
                parse_python(source_code, source_url)
                
                # Cleanup and signify done
                current_buffer = ""
                print("IPC_DONE")
                sys.stdout.flush()
        except Exception as e:
            current_buffer = ""
            print(json.dumps({"error": str(e)}), file=sys.stderr)
            print("IPC_DONE")
            sys.stdout.flush()

if __name__ == "__main__":
    main()
