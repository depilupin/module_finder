import copy
import json
import os
import urllib3

if os.environ.get("MODULE_FINDER_TLS_VERIFY", "true").strip().lower() in {"0", "false", "no", "off", "disable", "disabled"}:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_DEFAULT_CONFIG = {
    "subfinder": {"threads": 10, "max_time_minutes": 60},
    "httpx": {"threads": 30, "timeout_hours": 2},
    "katana": {"concurrency": 5, "parallelism": 3, "depth": 3, "crawl_duration": "6h"},
    "checker": {"threads": 30, "timeout": 10},
    "extractor": {"max_workers": 25, "node_pool_size": 6, "python_pool_size": 3, "php_pool_size": 2, "java_pool_size": 2, "network_timeout": 30},
    "limits": {"max_hosts": None, "max_files": None},
}

# Per-request "profile" field overrides, applied on top of config.json by apply_profile().
# Sizes follow INFRA.md §2 ("lean profile").
PROFILES = {
    "standard": {},
    "lean": {
        "extractor": {"node_pool_size": 4, "python_pool_size": 2, "php_pool_size": 2,
                      "java_pool_size": 1, "max_workers": 16},
        "httpx": {"threads": 25},
        "checker": {"threads": 25},
        "katana": {"concurrency": 5, "parallelism": 3},
    },
}


def load_config():
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    config_path = os.path.join(project_root, "config", "config.json")
    try:
        with open(config_path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return copy.deepcopy(_DEFAULT_CONFIG)


def _deep_merge(base: dict, overrides: dict) -> dict:
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def apply_profile(config: dict, profile: str | None) -> dict:
    """Return a copy of *config* with the named profile's overrides applied.

    Profile overrides come from config.json's own "profiles" key when present
    (so operators can tune them without editing code), falling back to the
    built-in PROFILES. "standard" and an unknown/missing name both mean
    config.json's own values, unchanged.
    """
    if not profile or profile == "standard":
        overrides = {}
    else:
        overrides = (config.get("profiles") or {}).get(profile) or PROFILES.get(profile, {})
    return _deep_merge(copy.deepcopy(config), overrides)
