import json
import time

from utils.registry_cache import RegistryCache


def test_set_get_roundtrip_bool_and_list_values(tmp_path):
    cache = RegistryCache(str(tmp_path))
    cache.set("npm", "react", True)
    cache.set("npm", "internal-sdk", [False, "UNCLAIMED_PUBLIC"])
    assert cache.get("npm", "react") is True
    assert cache.get("npm", "internal-sdk") == [False, "UNCLAIMED_PUBLIC"]


def test_missing_key_returns_none(tmp_path):
    cache = RegistryCache(str(tmp_path))
    assert cache.get("npm", "nope") is None


def test_value_persists_across_instances(tmp_path):
    RegistryCache(str(tmp_path)).set("pypi", "requests", True)
    reopened = RegistryCache(str(tmp_path))
    assert reopened.get("pypi", "requests") is True


def test_expired_entry_is_dropped(tmp_path):
    cache = RegistryCache(str(tmp_path), ttl_seconds=0)
    cache.set("npm", "react", True)
    time.sleep(0.01)
    assert cache.get("npm", "react") is None


def test_bulk_set(tmp_path):
    cache = RegistryCache(str(tmp_path))
    cache.bulk_set([("npm", "a", True), ("npm", "b", False)])
    assert cache.get("npm", "a") is True
    assert cache.get("npm", "b") is False


def test_multiple_processes_worth_of_connections_share_one_file(tmp_path):
    """WAL mode: two separate RegistryCache instances (standing in for two
    concurrently running scans) can both read and write the same file."""
    a = RegistryCache(str(tmp_path))
    b = RegistryCache(str(tmp_path))
    a.set("npm", "x", True)
    b.set("npm", "y", False)
    assert a.get("npm", "y") is False
    assert b.get("npm", "x") is True


def test_legacy_json_cache_is_migrated(tmp_path):
    legacy = tmp_path / "registry_cache.json"
    legacy.write_text(json.dumps({
        "npm:react": {"isPublic": True, "ts": int(time.time())},
        "npm:old-pkg": {"isPublic": [False, "UNCLAIMED_PUBLIC"], "ts": int(time.time()) - 10 ** 9},  # expired
    }))
    cache = RegistryCache(str(tmp_path))
    assert cache.get("npm", "react") is True
    assert cache.get("npm", "old-pkg") is None  # expired entries are not migrated
    assert not legacy.exists()
    assert (tmp_path / "registry_cache.json.migrated").exists()


def test_unwritable_cache_dir_falls_back_to_in_memory_instead_of_crashing(tmp_path):
    readonly_dir = tmp_path / "readonly"
    readonly_dir.mkdir(mode=0o555)
    try:
        cache = RegistryCache(str(readonly_dir / "nested"))  # nested: makedirs itself must fail
        assert cache.persistent is False
        # Still fully usable for the rest of this scan, just not saved to disk.
        cache.set("npm", "react", True)
        assert cache.get("npm", "react") is True
    finally:
        readonly_dir.chmod(0o755)


def test_flush_is_a_harmless_noop(tmp_path):
    cache = RegistryCache(str(tmp_path))
    cache.set("npm", "react", True)
    cache.flush()  # every set() already commits; this must not raise or lose data
    assert cache.get("npm", "react") is True
