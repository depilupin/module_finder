import os
import json
from utils.logger import get_logger

log = get_logger()

def generate_report(output_dir, result_file):
    if not os.path.exists(result_file):
        log.warning("No results found.")
        return None

    entries = []
    with open(result_file, "r") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                log.warning(f"Skipped corrupted JSON line: {e}")
                continue

    grouped = {
        "js_files": [], 
        "js_map_files": [], 
        "package_json_files": [],
        "package_lock_files": [], 
        "source_files": [],
        "php_packages": [],
        "python_packages": [],
        "java_packages": [],
        "wp_core": [],
        "wp_plugins": [],
        "wp_themes": []
    }
    type_map = {
        "js": "js_files", 
        "map": "js_map_files", 
        "package_json": "package_json_files",
        "package_lock": "package_lock_files", 
        "source": "source_files",
        "php_package": "php_packages",
        "python_package": "python_packages",
        "java_package": "java_packages",
        "wp_core": "wp_core",
        "wp_plugin": "wp_plugins",
        "wp_theme": "wp_themes"
    }
    
    for entry in entries:
        key = type_map.get(entry.get("type"), "js_files")
        if key in grouped:
            grouped[key].append({
                "filename": entry.get("filename", ""),
                "dependency": entry.get("dependency", ""),
                "version": entry.get("version", "")
            })

    json_path = os.path.join(output_dir, "scan_result.json")
    tmp_json = json_path + ".tmp"
    with open(tmp_json, "w") as f:
        json.dump(grouped, f, indent=2)
    os.replace(tmp_json, json_path)

    return {"total": sum(len(v) for v in grouped.values()), "path": json_path}
