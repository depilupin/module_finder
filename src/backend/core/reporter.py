import json
import os
import re

from utils.logger import get_logger
from src.backend.core.risk import risk_score, risk_reason, risk_tier, is_private_finding, tier_bucket

log = get_logger()


_NPM_TYPES = {"js", "source", "map", "har", "package_json", "package_lock"}


def _normalise_package_name(value, entry_type=None):
    """Return a canonical package identifier for filtering and output generation.

    Normalisation is ecosystem-aware: npm specifiers are reduced to their package
    root, while Composer "vendor/package" and Maven "group:artifact" coordinates
    are preserved intact.
    """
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
    if entry_type == "php_local_file":
        return name

    # npm (and legacy untyped entries)
    name = name.split("#", 1)[0].strip()
    if name.startswith("npm:"):
        name = name[4:]
    if name.startswith("node:"):
        name = name[5:]
    if name.startswith("./") or name.startswith("../") or name.startswith("/"):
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
        # Strip subpaths like "package/dist/index.js" -> "package"
        name = name.split("/", 1)[0]
    return name.strip()


_LOOKUP_NAME_PATTERNS = {
    "php_package": re.compile(r"[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*|[A-Za-z_][\w\\]*", re.I),
    "java_package": re.compile(r"[\w.-]+(:[\w.-]+)?"),
    "python_package": re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"),
    "php_local_file": re.compile(r".+"),
}
_NPM_LOOKUP_RE = re.compile(r"(@[a-z0-9._~-]+/[a-z0-9._~-]+|[a-z0-9][a-z0-9._~-]*)", re.I)


def _is_valid_lookup_name(name, entry_type=None):
    """True for names that are plausible registry identifiers in their ecosystem."""
    name = _normalise_package_name(name, entry_type)
    if not name or name.isdigit():
        return False
    pattern = _LOOKUP_NAME_PATTERNS.get(entry_type, _NPM_LOOKUP_RE)
    return bool(pattern.fullmatch(name))


def _dedupe_entries(entries):
    """Normalize package names and remove duplicate package/version hits."""
    evidence_by_type = {
        "package_json": "PACKAGE_JSON",
        "package_lock": "PACKAGE_LOCK",
        "js": "RUNTIME",
        "source": "RUNTIME",
        "map": "SOURCE_MAP",
        "har": "HAR",
        "php_package": "COMPOSER",
        "php_local_file": "PHP_IMPORT",
        "python_package": "PYTHON",
        "java_package": "JAVA_MANIFEST",
        "wp_core": "WORDPRESS_CORE",
        "wp_plugin": "WORDPRESS_PLUGIN",
        "wp_theme": "WORDPRESS_THEME",
    }
    seen = {}
    unique = []
    for entry in entries:
        if not entry:
            continue
        dep = _normalise_package_name(entry.get("dependency"), entry.get("type"))
        key = (
            entry.get("type"),
            dep or "",
            str(entry.get("version", "")).strip(),
        )
        entry = dict(entry)
        if dep:
            entry["dependency"] = dep
        endpoint = entry.get("sourceEndpoint") or entry.get("filename") or entry.get("url")
        if endpoint:
            entry["sourceEndpoint"] = str(endpoint)
        endpoints = _normalise_evidence(entry.get("sourceEndpoints"))
        if endpoint and str(endpoint) not in endpoints:
            endpoints.append(str(endpoint))
        entry["sourceEndpoints"] = endpoints
        evidence = _normalise_evidence(entry.get("evidence"))
        default_evidence = evidence_by_type.get(entry.get("type"))
        if default_evidence and default_evidence not in evidence:
            evidence.append(default_evidence)
        entry["evidence"] = evidence
        if key in seen:
            existing = unique[seen[key]]
            existing["evidence"] = _normalise_evidence(existing.get("evidence") + evidence)
            existing["sourceEndpoints"] = _normalise_evidence(existing.get("sourceEndpoints") + endpoints)
            continue
        seen[key] = len(unique)
        unique.append(entry)
    return unique


def _entry_endpoint(entry):
    endpoint = entry.get("sourceEndpoint") or entry.get("filename") or entry.get("url") or entry.get("source") or "unknown"
    return str(endpoint).strip()


def _collect_entries(result_file):
    entries = []
    with open(result_file, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                log.warning(f"Skipped corrupted JSON line: {e}")
                continue
    return entries


def _build_private_entries(entries):
    seen = set()
    private_entries = []
    for entry in entries:
        if not entry or not is_private_finding(entry):
            continue
        package_name = _normalise_package_name(entry.get("dependency"), entry.get("type"))
        if not _is_valid_lookup_name(package_name, entry.get("type")):
            continue
        endpoints = _normalise_evidence(entry.get("sourceEndpoints"))
        if not endpoints:
            endpoints = [_entry_endpoint(entry)]
        for endpoint in endpoints:
            key = (endpoint, package_name)
            if key in seen:
                continue
            seen.add(key)
            private_entries.append({"endpoint": endpoint, "package": package_name})
    return private_entries


def initialize_private_jsonl(output_dir):
    """Create an empty private findings stream for the current scan."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "private.jsonl")
    with open(path, "w", encoding="utf-8"):
        pass
    return path


def append_private_jsonl(output_dir, entries, seen_lines=None):
    """Append newly classified private findings as endpoint/package text lines."""
    path = os.path.join(output_dir, "private.jsonl")
    existing = seen_lines if seen_lines is not None else set()
    if seen_lines is None and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as stream:
            existing.update(line.rstrip("\n") for line in stream if line.strip())

    additions = []
    for record in _build_private_entries(entries):
        line = f"{record['endpoint']} | {record['package']}"
        if line not in existing:
            existing.add(line)
            additions.append(line)

    if additions:
        with open(path, "a", encoding="utf-8") as stream:
            stream.writelines(f"{line}\n" for line in additions)
            stream.flush()
    return len(additions)


def _normalise_evidence(value):
    """Return a de-duplicated evidence list for output metadata."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out = []
        seen = set()
        for item in value:
            if item is None:
                continue
            text = str(item).strip()
            if not text or text in seen:
                continue
            seen.add(text)
            out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


_risk_score = risk_score
_risk_reason = risk_reason
_risk_tier = risk_tier


def _default_classification(entry):
    is_public = entry.get("isPublic", True)
    if is_public is None:
        return "UNVERIFIED"
    return "PUBLIC" if is_public else "UNCLAIMED_PUBLIC"


def _write_json_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _build_public_package_rows(entries):
    rows = []
    row_indices = {}
    ecosystem_map = {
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
    }

    for entry in entries:
        if not entry:
            continue
        if entry.get("isPublic", True) is not True:
            continue
        entry_type = entry.get("type")
        package_name = _normalise_package_name(entry.get("dependency"), entry_type)
        if not _is_valid_lookup_name(package_name, entry_type):
            continue
        ecosystem = ecosystem_map.get(entry_type, "unknown")
        version = str(entry.get("version", "") or "").strip()
        key = (package_name, ecosystem, version)
        if key in row_indices:
            row = rows[row_indices[key]]
            row["evidence"] = _normalise_evidence(row["evidence"] + _normalise_evidence(entry.get("evidence")))
            endpoints = _normalise_evidence(entry.get("sourceEndpoints"))
            endpoint = entry.get("sourceEndpoint") or _entry_endpoint(entry)
            if endpoint and endpoint not in endpoints:
                endpoints.append(endpoint)
            row["sourceEndpoints"] = _normalise_evidence(row["sourceEndpoints"] + endpoints)
            continue

        evidence = _normalise_evidence(entry.get("evidence"))
        if entry_type and entry_type not in evidence:
            evidence.insert(0, entry_type)
        if entry.get("versionSource") and entry["versionSource"] not in evidence:
            evidence.append(entry["versionSource"])

        classification = entry.get("classification") or entry.get("confusionRisk") or _default_classification(entry)
        risk_score = entry.get("riskScore", _risk_score(classification, entry.get("isPublic", True)))
        risk_reason = entry.get("riskReason") or _risk_reason(classification, entry.get("isPublic", True))
        risk_tier = entry.get("riskTier") or _risk_tier(risk_score)
        risk_summary = entry.get("riskSummary") or f"{classification} ({risk_tier}): {risk_reason}"

        row = {
            "package": package_name,
            "normalizedDependency": entry.get("normalizedDependency") or package_name,
            "version": version,
            "ecosystem": ecosystem,
            "dependencyType": entry_type,
            "runtimeObserved": bool(entry.get("runtimeObserved", True)),
            "classification": classification,
            "source": _entry_endpoint(entry),
            "sourceEndpoint": entry.get("sourceEndpoint") or _entry_endpoint(entry),
            "sourceEndpoints": _normalise_evidence(entry.get("sourceEndpoints")) or [_entry_endpoint(entry)],
            "subpaths": [],
            "evidence": evidence,
            "versionSource": entry.get("versionSource") or "manifest",
            "confidence": entry.get("confidence", 1.0),
            "riskScore": risk_score,
            "riskReason": risk_reason,
            "riskTier": risk_tier,
            "riskSummary": risk_summary,
        }
        row_indices[key] = len(rows)
        rows.append(row)
    return rows


def generate_report(output_dir, result_file):
    if not os.path.exists(result_file):
        log.warning("No results found.")
        return None

    entries = _dedupe_entries(_collect_entries(result_file))

    grouped = {
        "js_files": [],
        "js_map_files": [],
        "har_files": [],
        "package_json_files": [],
        "package_lock_files": [],
        "source_files": [],
        "php_packages": [],
        "python_packages": [],
        "java_packages": [],
        "wp_core": [],
        "wp_plugins": [],
        "wp_themes": [],
    }
    type_map = {
        "js": "js_files",
        "map": "js_map_files",
        "har": "har_files",
        "package_json": "package_json_files",
        "package_lock": "package_lock_files",
        "source": "source_files",
        "php_package": "php_packages",
        "php_local_file": "php_packages",
        "python_package": "python_packages",
        "java_package": "java_packages",
        "wp_core": "wp_core",
        "wp_plugin": "wp_plugins",
        "wp_theme": "wp_themes",
    }

    for entry in entries:
        entry_type = entry.get("type")
        key = type_map.get(entry_type)
        if key is None:
            log.warning(f"Skipped result entry with unknown type '{entry_type}' — check parser output.")
            continue
        normalized_dependency = _normalise_package_name(entry.get("dependency"), entry_type)
        bucket_entry = {
            "filename": entry.get("filename", ""),
            "sourceEndpoint": entry.get("sourceEndpoint") or entry.get("filename", ""),
            "sourceEndpoints": entry.get("sourceEndpoints") or [entry.get("sourceEndpoint") or entry.get("filename", "")],
            "dependency": entry.get("dependency", ""),
            "normalizedDependency": normalized_dependency or entry.get("normalizedDependency") or entry.get("dependency", ""),
            "version": entry.get("version", ""),
            "isPublic": entry.get("isPublic", True),
            "confusionRisk": entry.get("confusionRisk") or _default_classification(entry),
            "vulnerabilities": entry.get("vulnerabilities", []),
        }
        for field in ("classification", "versionSource", "confidence", "runtimeObserved", "evidence", "source", "sourceEndpoint", "sourceEndpoints", "riskScore", "riskReason", "riskTier", "riskSummary", "normalizedDependency"):
            if field in entry:
                bucket_entry[field] = entry[field]
        if "classification" not in bucket_entry:
            bucket_entry["classification"] = bucket_entry["confusionRisk"]
        if "evidence" not in bucket_entry:
            bucket_entry["evidence"] = [entry_type] if entry_type else []
        if "riskScore" not in bucket_entry:
            bucket_entry["riskScore"] = _risk_score(bucket_entry.get("classification"), bucket_entry.get("isPublic", True))
        if "riskReason" not in bucket_entry:
            bucket_entry["riskReason"] = _risk_reason(bucket_entry.get("classification"), bucket_entry.get("isPublic", True))
        if "riskTier" not in bucket_entry:
            bucket_entry["riskTier"] = _risk_tier(bucket_entry["riskScore"])
        if "riskSummary" not in bucket_entry:
            bucket_entry["riskSummary"] = f"{bucket_entry['classification']} ({bucket_entry['riskTier']}): {bucket_entry['riskReason']}"
        bucket_entry["group"] = key
        grouped[key].append(bucket_entry)

    json_path = os.path.join(output_dir, "scan_result.json")
    _write_json_atomic(json_path, grouped)

    # Flat, risk-sorted index for GET /scans/{id}/findings pagination, and a
    # by-tier breakdown for the status summary — both built from the same rows
    # already assembled above, so they can never disagree with scan_result.json.
    findings_index = sorted(
        (e for rows in grouped.values() for e in rows),
        key=lambda e: e.get("riskScore", 0), reverse=True,
    )
    findings_index_path = os.path.join(output_dir, "findings_index.json")
    _write_json_atomic(findings_index_path, findings_index)

    by_tier = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for e in findings_index:
        by_tier[tier_bucket(e)] += 1

    private_entries = _build_private_entries(entries)
    private_path = os.path.join(output_dir, "private.json")
    _write_json_atomic(private_path, private_entries)

    private_jsonl_path = initialize_private_jsonl(output_dir)
    append_private_jsonl(output_dir, entries)

    public_rows = _build_public_package_rows(entries)
    public_path = os.path.join(output_dir, "public_packages.json")
    _write_json_atomic(public_path, public_rows)

    return {
        "total": sum(len(v) for v in grouped.values()),
        "path": json_path,
        "private_path": private_path,
        "private_jsonl_path": private_jsonl_path,
        "public_packages_path": public_path,
        "findings_index_path": findings_index_path,
        "by_tier": by_tier,
    }
