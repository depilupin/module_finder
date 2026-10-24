import time

from src.backend.core.discovery_budget import DiscoveryBudget


def test_unlimited_budget_never_blocks():
    budget = DiscoveryBudget()
    for _ in range(1000):
        assert budget.allow_host() is True
        assert budget.allow_file() is True
    assert budget.truncated is False
    assert budget.partial is False


def test_max_hosts_blocks_after_the_cap_and_sets_truncated():
    budget = DiscoveryBudget(max_hosts=3)
    assert [budget.allow_host() for _ in range(5)] == [True, True, True, False, False]
    assert budget.truncated is True
    assert budget.partial is False


def test_max_files_is_independent_of_max_hosts():
    budget = DiscoveryBudget(max_hosts=1, max_files=2)
    assert budget.allow_host() is True
    assert budget.allow_host() is False
    assert budget.allow_file() is True
    assert budget.allow_file() is True
    assert budget.allow_file() is False


def test_past_deadline_blocks_everything_and_sets_partial_not_truncated():
    budget = DiscoveryBudget(deadline=time.time() - 1)
    assert budget.allow_host() is False
    assert budget.allow_file() is False
    assert budget.partial is True
    assert budget.truncated is False
    assert budget.stopped() is True


def test_future_deadline_does_not_block():
    budget = DiscoveryBudget(deadline=time.time() + 3600)
    assert budget.allow_host() is True
    assert budget.stopped() is False


def test_snapshot_reflects_counts_and_flags():
    budget = DiscoveryBudget(max_hosts=1)
    budget.allow_host()
    budget.allow_host()  # over the cap
    snap = budget.snapshot()
    assert snap == {"truncated": True, "partial": False, "hosts": 1, "files": 0}
