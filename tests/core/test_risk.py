from src.backend.core.risk import tier_bucket


def test_public_and_stdlib_are_info_not_low():
    assert tier_bucket({"classification": "PUBLIC"}) == "info"
    assert tier_bucket({"classification": "STDLIB_OR_LOCAL"}) == "info"


def test_unverified_and_weak_evidence_are_low():
    assert tier_bucket({"classification": "UNVERIFIED", "riskTier": "LOW"}) == "low"
    assert tier_bucket({"classification": "NOT_FOUND_WEAK_EVIDENCE", "riskTier": "LOW"}) == "low"


def test_takeover_classes_map_to_their_own_tier():
    assert tier_bucket({"classification": "SCOPED_PRIVATE_CLAIMED_ORG", "riskTier": "MEDIUM"}) == "medium"
    assert tier_bucket({"classification": "UNCLAIMED_PUBLIC", "riskTier": "HIGH"}) == "high"
    assert tier_bucket({"classification": "SCOPED_PRIVATE_UNCLAIMED_ORG", "riskTier": "CRITICAL"}) == "critical"


def test_falls_back_to_computing_the_tier_when_riskTier_is_missing():
    assert tier_bucket({"classification": "UNCLAIMED_PUBLIC", "riskScore": 75}) == "high"


def test_confusionRisk_key_is_accepted_as_a_fallback():
    assert tier_bucket({"confusionRisk": "PUBLIC"}) == "info"
