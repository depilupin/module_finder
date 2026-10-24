from src.backend.core.config import apply_profile


def _base():
    return {
        "extractor": {"node_pool_size": 15, "max_workers": 50},
        "httpx": {"threads": 50},
        "katana": {"concurrency": 10, "parallelism": 5},
    }


def test_standard_profile_is_an_unmodified_copy():
    base = _base()
    result = apply_profile(base, "standard")
    assert result == base
    assert result is not base  # a copy — mutating it must not affect the caller's config


def test_none_profile_behaves_like_standard():
    base = _base()
    assert apply_profile(base, None) == base


def test_lean_profile_overrides_only_named_keys():
    result = apply_profile(_base(), "lean")
    assert result["extractor"]["node_pool_size"] == 4
    assert result["extractor"]["max_workers"] == 16
    assert result["httpx"]["threads"] == 25
    assert result["katana"]["concurrency"] == 5
    assert result["katana"]["parallelism"] == 3


def test_unknown_profile_falls_back_to_standard():
    base = _base()
    assert apply_profile(base, "nonexistent") == base


def test_profiles_in_config_json_take_precedence_over_built_ins():
    config = _base()
    config["profiles"] = {"lean": {"extractor": {"node_pool_size": 1}}}
    result = apply_profile(config, "lean")
    assert result["extractor"]["node_pool_size"] == 1
    # Keys the custom profile didn't mention keep their original values.
    assert result["extractor"]["max_workers"] == 50
