"""Shared dependency-confusion risk vocabulary for the resolver, reporter, and CLI."""

PUBLIC = "PUBLIC"
STDLIB_OR_LOCAL = "STDLIB_OR_LOCAL"
UNVERIFIED = "UNVERIFIED"
NOT_FOUND_WEAK_EVIDENCE = "NOT_FOUND_WEAK_EVIDENCE"
UNCLAIMED_PUBLIC = "UNCLAIMED_PUBLIC"
SCOPED_PRIVATE_CLAIMED_ORG = "SCOPED_PRIVATE_CLAIMED_ORG"
SCOPED_PRIVATE_UNCLAIMED_ORG = "SCOPED_PRIVATE_UNCLAIMED_ORG"

# Classifications where an attacker could register the missing name publicly.
TAKEOVER_CLASSES = {UNCLAIMED_PUBLIC, SCOPED_PRIVATE_UNCLAIMED_ORG}
# Classifications that belong in the private-package outputs (private.json / private.jsonl).
PRIVATE_OUTPUT_CLASSES = TAKEOVER_CLASSES | {SCOPED_PRIVATE_CLAIMED_ORG}
# Classifications that never belong in private outputs even though isPublic is not True.
NON_PRIVATE_CLASSES = {STDLIB_OR_LOCAL, UNVERIFIED, NOT_FOUND_WEAK_EVIDENCE}

_SCORES = {
    PUBLIC: 0,
    "KNOWN_PUBLIC": 0,
    UNVERIFIED: 10,
    STDLIB_OR_LOCAL: 15,
    NOT_FOUND_WEAK_EVIDENCE: 25,
    # The scope exists on the registry, so outsiders cannot publish into it. Verify
    # that the scope owner is the target organisation.
    SCOPED_PRIVATE_CLAIMED_ORG: 40,
    UNCLAIMED_PUBLIC: 75,
    SCOPED_PRIVATE_UNCLAIMED_ORG: 90,
}

_REASONS = {
    PUBLIC: "public package confirmed in canonical registry",
    UNVERIFIED: "registry lookup was inconclusive (network error or rate limit); re-run to verify",
    STDLIB_OR_LOCAL: "stdlib/local module or private local include",
    NOT_FOUND_WEAK_EVIDENCE: "name not found in registry, but only inferred from weak evidence (banner, import name, namespace); likely not a package-manager reference",
    UNCLAIMED_PUBLIC: "package name is not registered on the public registry; anyone can claim it",
    SCOPED_PRIVATE_CLAIMED_ORG: "private scoped package; the scope is claimed on the public registry — confirm the owner is the target",
    SCOPED_PRIVATE_UNCLAIMED_ORG: "private scoped package and its scope are unclaimed in the public registry; high confusion risk",
}


def risk_score(classification, is_public=None):
    """Return a coarse numeric triage score for downstream dashboards."""
    risk = (classification or "").upper()
    if risk in _SCORES:
        return _SCORES[risk]
    if is_public is False:
        return 60
    return 0


def risk_reason(classification, is_public=None):
    """Return a short human-readable explanation for the risk label."""
    risk = (classification or "").upper()
    if risk in _REASONS:
        return _REASONS[risk]
    if is_public is False:
        return "private or non-public dependency detected"
    return "default public classification"


def risk_tier(score):
    """Convert a numeric triage score into a coarse risk tier."""
    try:
        score_value = int(score)
    except (TypeError, ValueError):
        return "LOW"
    if score_value >= 90:
        return "CRITICAL"
    if score_value >= 75:
        return "HIGH"
    if score_value >= 40:
        return "MEDIUM"
    return "LOW"


def vuln_risk_score(vulnerabilities) -> tuple[int, str | None]:
    """Compute a minimum risk score and reason from correlated vulnerabilities.

    Returns (score, reason) where score is 0 if there are no vulnerabilities.
    """
    if not vulnerabilities:
        return 0, None
    best_score = 0
    best_reason = None
    for v in vulnerabilities:
        if not isinstance(v, dict):
            continue
        vid = v.get("id") or "CVE"
        if v.get("cisaKev"):
            if 95 > best_score:
                best_score = 95
                best_reason = f"known actively exploited vulnerability (CISA KEV: {vid})"
            continue
        if v.get("exploitDbIds"):
            if 90 > best_score:
                best_score = 90
                best_reason = f"public exploit available on Exploit-DB ({vid})"
            continue
        sev = str(v.get("severity") or "").upper()
        score = 25
        if sev == "CRITICAL":
            score = 85
        elif sev == "HIGH":
            score = 75
        elif sev in ("MODERATE", "MEDIUM"):
            score = 45
        elif sev == "LOW":
            score = 25
        else:
            # Handle numeric CVSS scores if present
            try:
                cvss = float(sev)
                if cvss >= 9.0:
                    score = 85
                elif cvss >= 7.0:
                    score = 75
                elif cvss >= 4.0:
                    score = 45
            except ValueError:
                pass
        if score > best_score:
            best_score = score
            best_reason = f"known vulnerability {vid} ({sev or 'UNKNOWN'})"
    return best_score, best_reason


def tier_bucket(entry):
    """Map an entry to one of the five summary.by_tier buckets.

    risk_tier() alone only distinguishes LOW/MEDIUM/HIGH/CRITICAL; "info" further
    separates genuinely benign entries (confirmed public, stdlib/local) from the
    rest of the LOW tier (unverified lookups, weak-evidence near-misses), which
    still deserve a human glance even though they score low.
    """
    classification = (entry.get("classification") or entry.get("confusionRisk") or "").upper()
    vulns = entry.get("vulnerabilities") or []
    if classification in (PUBLIC, "KNOWN_PUBLIC", STDLIB_OR_LOCAL) and not vulns:
        return "info"
    tier = entry.get("riskTier") or risk_tier(entry.get("riskScore"))
    return tier.lower()


def is_private_finding(entry):
    """True when an enriched entry should be listed as a private/confusable package."""
    if entry.get("isPublic", True) is not False:
        return False
    classification = (entry.get("classification") or entry.get("confusionRisk") or "").upper()
    if classification in NON_PRIVATE_CLASSES:
        return False
    return True
