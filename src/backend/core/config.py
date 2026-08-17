import json
import os
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def load_config():
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    config_path = os.path.join(project_root, "config", "config.json")
    try:
        with open(config_path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return {
            "subfinder": {"threads": 10},
            "httpx": {"threads": 50},
            "katana": {"concurrency": 10, "parallelism": 5, "depth": 3},
            "checker": {"threads": 50, "timeout": 10},
            "extractor": {"max_workers": 50, "node_pool_size": 15, "network_timeout": 30}
        }
