"""Tests for utils/target_guard.py (the SSRF guard).

conftest.py disables the guard for every other test (MODULE_FINDER_ALLOW_PRIVATE_TARGETS=true);
these tests re-enable it explicitly to exercise the real blocking behaviour.
"""
import socket

import pytest

from utils import target_guard
from utils.target_guard import BlockedTarget, check_host, check_url, is_allowed


@pytest.fixture(autouse=True)
def _enable_guard(monkeypatch):
    monkeypatch.setenv("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "false")


class TestLiteralAddresses:
    """No DNS involved — these never touch the network."""

    def test_loopback_ipv4_blocked(self):
        with pytest.raises(BlockedTarget):
            check_url("http://127.0.0.1/app.js")

    def test_loopback_ipv6_blocked(self):
        with pytest.raises(BlockedTarget):
            check_url("http://[::1]/app.js")

    def test_cloud_metadata_ip_blocked(self):
        with pytest.raises(BlockedTarget):
            check_url("http://169.254.169.254/latest/meta-data/")

    def test_metadata_hostname_blocked(self):
        with pytest.raises(BlockedTarget):
            check_url("http://metadata.google.internal/computeMetadata/v1/")

    def test_localhost_blocked(self):
        with pytest.raises(BlockedTarget):
            check_host("localhost")

    def test_private_rfc1918_blocked(self):
        for ip in ("10.0.0.1", "172.16.0.1", "192.168.1.1"):
            with pytest.raises(BlockedTarget):
                check_host(ip)

    def test_link_local_blocked(self):
        with pytest.raises(BlockedTarget):
            check_host("169.254.1.1")

    def test_public_ip_allowed(self):
        check_host("1.1.1.1")  # must not raise

    def test_non_http_scheme_rejected(self):
        with pytest.raises(BlockedTarget):
            check_url("file:///etc/passwd")
        with pytest.raises(BlockedTarget):
            check_url("ftp://example.com/x")

    def test_check_host_accepts_bare_host_port_and_origin_forms(self):
        for form in ("example.com", "example.com:8443", "https://example.com/path"):
            check_host(form)  # all must resolve to the same (public) host


class TestDomainResolution:
    """A domain that resolves to a non-public address must be blocked."""

    def test_domain_resolving_to_private_ip_is_blocked(self, mocker):
        mocker.patch("utils.target_guard.resolve_all", return_value={"10.0.0.1"})
        with pytest.raises(BlockedTarget):
            check_host("internal.example.com")

    def test_domain_resolving_to_public_ip_is_allowed(self, mocker):
        mocker.patch("utils.target_guard.resolve_all", return_value={"93.184.216.34"})
        check_host("example.com")  # must not raise

    def test_domain_with_mixed_public_and_private_ips_is_blocked(self, mocker):
        # Every resolved address must be public — one private hit is enough to block.
        mocker.patch("utils.target_guard.resolve_all", return_value={"93.184.216.34", "10.0.0.5"})
        with pytest.raises(BlockedTarget):
            check_host("mixed.example.com")

    def test_unresolvable_host_is_blocked(self):
        with pytest.raises(BlockedTarget):
            check_host("this-host-does-not-exist.invalid")


class TestIsAllowed:
    def test_is_allowed_never_raises(self):
        assert is_allowed("http://127.0.0.1/") is False
        assert is_allowed("http://169.254.169.254/") is False
        assert is_allowed("1.1.1.1") is True

    def test_is_allowed_dispatches_url_vs_host(self, mocker):
        check_url_spy = mocker.patch("utils.target_guard.check_url")
        is_allowed("https://example.com/x")
        check_url_spy.assert_called_once()

        check_host_spy = mocker.patch("utils.target_guard.check_host")
        is_allowed("example.com")
        check_host_spy.assert_called_once()


class TestOverride:
    def test_allow_private_targets_env_disables_the_guard(self, monkeypatch):
        monkeypatch.setenv("MODULE_FINDER_ALLOW_PRIVATE_TARGETS", "true")
        check_url("http://127.0.0.1/app.js")  # must not raise
        check_host("169.254.169.254")  # must not raise
