import json
import os
import re

from utils.logger import get_logger

log = get_logger()


def _normalise_package_name(value):
    """Return a canonical package identifier for filtering and output generation."""
    if value is None:
        return ""

    name = str(value).strip().strip('"\'')
    if not name:
        return ""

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
    if name.startswith("@"):
        if "/" in name:
            scoped = name.split("/", 2)
            return f"{scoped[0]}/{scoped[1]}".lower() if len(scoped) >= 2 and scoped[0] and scoped[1] else ""
        return ""

    if "/" in name:
        # Strip subpaths like "package/dist/index.js" -> "package"
        name = name.split("/", 1)[0]
    if "?" in name:
        name = name.split("?", 1)[0]
    if ":" in name and not name.startswith(("http://", "https://")):
        if name.count(":") == 1:
            name = name.split(":", 1)[1]

    return name.strip().lower()


def _is_valid_lookup_name(name):
    """Package names are filtered to lowercase and may include npm scope prefixes."""
    name = _normalise_package_name(name)
    if not name or len(name) <= 2:
        return False
    if name.isdigit():
        return False
    if not re.fullmatch(r"(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]*)", name):
        return False
    return True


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
        dep = _normalise_package_name(entry.get("dependency"))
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
        if not entry:
            continue
        if entry.get("isPublic", True):
            continue
        package_name = _normalise_package_name(entry.get("dependency"))
        if not _is_valid_lookup_name(package_name):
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


def _risk_score(classification, is_public=True):
    """Return a coarse numeric score used by dashboards and triage heuristics."""
    risk = (classification or "").upper()
    if risk in {"PUBLIC", "KNOWN_PUBLIC"}:
        return 0
    if risk == "STDLIB_OR_LOCAL":
        return 15
    if risk == "UNCLAIMED_PUBLIC":
        return 75
    if risk == "SCOPED_PRIVATE_CLAIMED_ORG":
        return 80
    if risk == "SCOPED_PRIVATE_UNCLAIMED_ORG":
        return 90
    if is_public is False:
        return 60
    return 0


def _risk_reason(classification, is_public=True):
    """Return a human-readable explanation for the chosen classification."""
    risk = (classification or "").upper()
    if risk == "PUBLIC":
        return "public package confirmed in canonical registry"
    if risk == "STDLIB_OR_LOCAL":
        return "stdlib/local module or private local include"
    if risk == "UNCLAIMED_PUBLIC":
        return "package exists publicly but ownership does not match expected private scope"
    if risk == "SCOPED_PRIVATE_CLAIMED_ORG":
        return "private scoped package claimed by org; namespace ownership mismatch"
    if risk == "SCOPED_PRIVATE_UNCLAIMED_ORG":
        return "private scoped package unclaimed in public registry; high confusion risk"
    if is_public is False:
        return "private or non-public dependency detected"
    return "default public classification"


def _risk_tier(score):
    """Convert a numeric score into a simple triage tier."""
    try:
        score = int(score)
    except (TypeError, ValueError):
        return "LOW"
    if score >= 90:
        return "CRITICAL"
    if score >= 75:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _build_public_package_rows(entries):
    rows = []
    row_indices = {}
    ecosystem_map = {
        "js": "npm",
        "map": "npm",
        "package_json": "npm",
        "package_lock": "npm",
        "source": "npm",
        "php_package": "packagist",
        "php_local_file": "packagist",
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
        package_name = _normalise_package_name(entry.get("dependency"))
        if not _is_valid_lookup_name(package_name):
            continue
        entry_type = entry.get("type")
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

        classification = entry.get("classification") or entry.get("confusionRisk") or ("PUBLIC" if entry.get("isPublic", True) else "UNCLAIMED_PUBLIC")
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
        normalized_dependency = _normalise_package_name(entry.get("dependency"))
        bucket_entry = {
            "filename": entry.get("filename", ""),
            "sourceEndpoint": entry.get("sourceEndpoint") or entry.get("filename", ""),
            "sourceEndpoints": entry.get("sourceEndpoints") or [entry.get("sourceEndpoint") or entry.get("filename", "")],
            "dependency": entry.get("dependency", ""),
            "normalizedDependency": normalized_dependency or entry.get("normalizedDependency") or entry.get("dependency", ""),
            "version": entry.get("version", ""),
            "isPublic": entry.get("isPublic", True),
            "confusionRisk": entry.get("confusionRisk", "PUBLIC" if entry.get("isPublic", True) else "UNCLAIMED_PUBLIC"),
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
        grouped[key].append(bucket_entry)

    json_path = os.path.join(output_dir, "scan_result.json")
    tmp_json = json_path + ".tmp"
    with open(tmp_json, "w") as f:
        json.dump(grouped, f, indent=2)
    os.replace(tmp_json, json_path)

    private_entries = _build_private_entries(entries)
    private_path = os.path.join(output_dir, "private.json")
    tmp_private = private_path + ".tmp"
    with open(tmp_private, "w", encoding="utf-8") as f:
        json.dump(private_entries, f, indent=2)
    os.replace(tmp_private, private_path)

    private_jsonl_path = initialize_private_jsonl(output_dir)
    append_private_jsonl(output_dir, entries)

    public_rows = _build_public_package_rows(entries)
    public_path = os.path.join(output_dir, "public_packages.json")
    with open(public_path, "w") as f:
        json.dump(public_rows, f, indent=2)

    return {
        "total": sum(len(v) for v in grouped.values()),
        "path": json_path,
        "private_path": private_path,
        "private_jsonl_path": private_jsonl_path,
        "public_packages_path": public_path,
    }
