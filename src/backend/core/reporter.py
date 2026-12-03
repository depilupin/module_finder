"""Streaming JSONL report finalizer (O(1) RAM — no full-JSON report building).

Finalizes `scan_result.jsonl` (normalized, deduplicated, enriched — one JSON
object per line) and `private.jsonl` in a single streaming pass, computing
headline summary counts without loading the scan into memory.
"""

import json
import os
import re

from utils.disk_set import DiskSet
from utils.fast_io import json_dumps, json_loads
from utils.logger import get_logger
from src.backend.core.risk import (
    TAKEOVER_CLASSES,
    is_private_finding,
    risk_reason,
    risk_score,
    risk_tier,
    tier_bucket,
)

log = get_logger()

_TYPE_TO_ECOSYSTEM = {
    "js": "npm",
    "map": "npm",
    "package_json": "npm",
    "package_lock": "npm",
    "source": "npm",
    "har": "npm",
    "php_package": "packagist",
    "php_local_file": "local",
    "python_package": "pypi",
    "java_package": "maven",
    "wp_core": "wordpress",
    "wp_plugin": "wordpress",
    "wp_theme": "wordpress",
    "go_package": "go",
    "rust_package": "crates.io",
    "ruby_package": "rubygems",
    "nuget_package": "nuget",
}

_LOOKUP_NAME_PATTERNS = {
    "php_package": re.compile(r"[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*|[A-Za-z_][\w\\]*", re.I),
    "java_package": re.compile(r"[\w.-]+(:[\w.-]+)?"),
    "python_package": re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"),
    "go_package": re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._~-]+)+"),
    "rust_package": re.compile(r"[A-Za-z][A-Za-z0-9_-]*"),
    "ruby_package": re.compile(r"[A-Za-z0-9._-]+"),
    "nuget_package": re.compile(r"[A-Za-z0-9._-]+"),
    "php_local_file": re.compile(r".+"),
}
_NPM_LOOKUP_RE = re.compile(r"(@[a-z0-9._~-]+/[a-z0-9._~-]+|[a-z0-9][a-z0-9._~-]*)", re.I)


def _normalise_package_name(value, entry_type=None):
    if value is None:
        return ""
    name = str(value).strip().strip('"\'')
    if not name:
        return ""
    if entry_type == "php_package":
        return name.lower() if "/" in name and "\\" not in name else name
    if entry_type == "java_package":
        return name
    if entry_type == "python_package":
        return name.split("[", 1)[0].strip()
    if entry_type in ("wp_plugin", "wp_theme", "wp_core"):
        return name.lower()
    if entry_type in ("go_package", "rust_package", "ruby_package", "nuget_package", "php_local_file"):
        return name

    # npm
    name = name.split("#", 1)[0].strip()
    if name.startswith("npm:"):
        name = name[4:]
    if name.startswith("node:"):
        name = name[5:]
    if name.startswith(("./", "../", "/")):
        return ""
    if "//" in name and name.startswith(("http://", "https://")):
        return ""
    name = name.replace("\\", "/")
    if "?" in name:
        name = name.split("?", 1)[0]
    if name.startswith("@"):
        if "/" in name:
            scoped = name.split("/", 2)
            return f"{scoped[0]}/{scoped[1]}" if len(scoped) >= 2 and scoped[0] and scoped[1] else ""
        return ""
    if "/" in name:
        name = name.split("/", 1)[0]
    return name.strip()


def _is_valid_lookup_name(name, entry_type=None):
    name = _normalise_package_name(name, entry_type)
    if not name or name.isdigit():
        return False
    pattern = _LOOKUP_NAME_PATTERNS.get(entry_type, _NPM_LOOKUP_RE)
    return bool(pattern.fullmatch(name))


def _normalise_evidence(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out, seen = [], set()
        for item in value:
            if item is None:
                continue
            text = str(item).strip()
            if text and text not in seen:
                seen.add(text)
                out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


def _entry_endpoint(entry):
    endpoint = entry.get("sourceEndpoint") or entry.get("filename") or entry.get("url") or entry.get("source") or "unknown"
    return str(endpoint).strip()


def _default_classification(entry):
    is_public = entry.get("isPublic", True)
    if is_public is None:
        return "UNVERIFIED"
    return "PUBLIC" if is_public else "UNCLAIMED_PUBLIC"


def initialize_private_jsonl(output_dir):
    """Create an empty private findings JSONL stream for the current scan."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "private.jsonl")
    with open(path, "w", encoding="utf-8"):
        pass
    return path


def append_private_jsonl(output_dir, entries, seen_lines=None):
    """Append newly classified private findings as JSONL lines."""
    path = os.path.join(output_dir, "private.jsonl")
    existing = seen_lines if seen_lines is not None else set()
    if seen_lines is None and os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            existing.update(line.rstrip("\n") for line in stream if line.strip())

    additions = []
    for entry in entries:
        if not entry or not is_private_finding(entry):
            continue
        pkg = _normalise_package_name(entry.get("dependency"), entry.get("type"))
        if not _is_valid_lookup_name(pkg, entry.get("type")):
            continue
        endpoint = _entry_endpoint(entry)
        line = json.dumps({
            "endpoint": endpoint,
            "package": pkg,
            "ecosystem": _TYPE_TO_ECOSYSTEM.get(entry.get("type"), "unknown"),
            "classification": entry.get("classification") or entry.get("confusionRisk") or "UNCLAIMED_PUBLIC",
        })
        if line not in existing:
            existing.add(line)
            additions.append(line)

    if additions:
        with open(path, "a", encoding="utf-8") as stream:
            stream.writelines(f"{line}\n" for line in additions)
            stream.flush()
    return len(additions)


def _normalize_row(entry: dict) -> dict | None:
    entry_type = entry.get("type")
    if entry_type not in _TYPE_TO_ECOSYSTEM:
        return None
    dep = _normalise_package_name(entry.get("dependency"), entry_type) or str(entry.get("dependency") or "").strip()
    if not dep:
        return None
    endpoint = _entry_endpoint(entry)
    classification = entry.get("classification") or entry.get("confusionRisk") or _default_classification(entry)
    is_public = entry.get("isPublic", True)
    score = entry.get("riskScore", risk_score(classification, is_public))
    tier = entry.get("riskTier") or risk_tier(score)
    reason = entry.get("riskReason") or risk_reason(classification, is_public)
    vulns = entry.get("vulnerabilities") or []
    return {
        "dependency": dep,
        "version": str(entry.get("version") or "").strip(),
        "ecosystem": _TYPE_TO_ECOSYSTEM[entry_type],
        "type": entry_type,
        "sourceEndpoint": endpoint,
        "isPublic": is_public,
        "classification": classification,
        "riskScore": score,
        "riskTier": tier,
        "riskReason": reason,
        "evidence": _normalise_evidence(entry.get("evidence")) or [entry_type],
        "vulnerabilities": vulns,
    }


def generate_report(output_dir, result_file):
    """Stream-finalize `scan_result.jsonl` and `private.jsonl` in O(1) RAM.

    Returns headline counts and output JSONL paths (no full JSON files built).
    """
    if not os.path.exists(result_file):
        log.warning("No results found.")
        return None

    os.makedirs(output_dir, exist_ok=True)
    tmp_result = result_file + ".final.tmp"
    private_jsonl_path = os.path.join(output_dir, "private.jsonl")
    tmp_private = private_jsonl_path + ".final.tmp"

    total = 0
    public_count = 0
    private_count = 0
    takeover_count = 0
    vuln_count = 0
    by_tier = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    with DiskSet() as seen_rows, DiskSet() as seen_private, \
            open(result_file, "r", encoding="utf-8", errors="replace", buffering=65536) as src, \
            open(tmp_result, "w", encoding="utf-8", buffering=65536) as dst, \
            open(tmp_private, "w", encoding="utf-8", buffering=65536) as priv_dst:
        for line in src:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json_loads(line)
            except ValueError:
                continue
            if not isinstance(raw, dict):
                continue
            row = _normalize_row(raw)
            if row is None:
                continue

            dedupe_key = f"{row['type']}\t{row['dependency']}\t{row['version']}\t{row['sourceEndpoint']}"
            if not seen_rows.add(dedupe_key):
                continue

            dst.write(json_dumps(row) + "\n")
            total += 1
            if row["isPublic"] is True:
                public_count += 1
            if is_private_finding(row):
                private_count += 1
                if _is_valid_lookup_name(row["dependency"], row["type"]):
                    pkey = f"{row['sourceEndpoint']}\t{row['dependency']}"
                    if seen_private.add(pkey):
                        priv_dst.write(json_dumps({
                            "endpoint": row["sourceEndpoint"],
                            "package": row["dependency"],
                            "ecosystem": row["ecosystem"],
                            "classification": row["classification"],
                            "riskScore": row["riskScore"],
                            "riskTier": row["riskTier"],
                        }) + "\n")
            if row["classification"] in TAKEOVER_CLASSES:
                takeover_count += 1
            vuln_count += len(row["vulnerabilities"])
            by_tier[tier_bucket(row)] += 1

    os.replace(tmp_result, result_file)
    os.replace(tmp_private, private_jsonl_path)

    summary = {
        "total_entries": total,
        "public": public_count,
        "private": private_count,
        "takeover_risks": takeover_count,
        "vulnerabilities": vuln_count,
        "by_tier": by_tier,
    }
    log.info(
        f"[Report] Finalized {result_file}: total={total}, public={public_count}, "
        f"private={private_count}, takeover_risks={takeover_count}, vulns={vuln_count}, by_tier={by_tier}"
    )
    return {
        "total": total,
        "path": result_file,
        "private_jsonl_path": private_jsonl_path,
        "summary": summary,
        "by_tier": by_tier,
    }
