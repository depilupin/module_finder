import os
from src.backend.core.ipc_pool import IPCPool


class NodePool(IPCPool):
    """Pool of persistent Node.js js_parser.js daemons (see IPCPool for the protocol)."""

    def __init__(self, pool_size=15, **kwargs):
        js_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parsers", "js_parser.js")
        # Cap each V8 old-gen heap to 256 MB so daemons GC aggressively between bundles.
        super().__init__(
            ["node", "--max-old-space-size=256", js_script, "--daemon"],
            cwd=None,
            pool_size=pool_size,
            **kwargs,
        )
