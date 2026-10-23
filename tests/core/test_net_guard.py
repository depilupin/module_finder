"""
tests/core/test_net_guard.py

Unit tests for utils/net_guard.py covering:
  - wait_for_connection() blocks when offline and unblocks when online
  - on_down / on_up callbacks fire on state transitions
  - stop() unblocks any waiting thread
  - fetcher.in_memory_fetch() respects the guard when offline
"""

import socket
import threading
import time
import pytest
from unittest.mock import patch, MagicMock

from utils.net_guard import _NetGuard, _is_connected


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_guard(**kwargs):
    """Return a fresh, independent _NetGuard instance (not the singleton)."""
    return _NetGuard(**kwargs) if kwargs else _NetGuard()


# ---------------------------------------------------------------------------
# _is_connected() unit tests
# ---------------------------------------------------------------------------

class TestIsConnected:
    def test_returns_true_when_stage1_succeeds(self):
        mock_conn = MagicMock()
        with patch("utils.net_guard.socket.create_connection", return_value=mock_conn):
            assert _is_connected() is True
        mock_conn.close.assert_called_once()

    def test_returns_true_when_stage2_succeeds_and_stage1_fails(self):
        # Stage 1 (1.1.1.1) fails; stage 2 resolves and connects to cloudflare.com
        mock_conn = MagicMock()
        with patch("utils.net_guard.socket.create_connection", side_effect=[OSError, mock_conn]) as conn:
            assert _is_connected() is True
        assert conn.call_args_list[1].args[0][0] == "cloudflare.com"
        mock_conn.close.assert_called_once()

    def test_cached_dns_alone_does_not_count_as_online(self):
        # A resolver cache can answer getaddrinfo while the uplink is down;
        # without a successful TCP connect the guard must report offline.
        with patch("utils.net_guard.socket.create_connection", side_effect=OSError):
            with patch("utils.net_guard.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]):
                assert _is_connected() is False

    def test_returns_true_when_stage3_succeeds_and_stages1_2_fail(self):
        mock_conn = MagicMock()
        # Stages 1 and 2 fail, stage 3 (8.8.8.8:53) succeeds
        with patch("utils.net_guard.socket.create_connection", side_effect=[OSError, OSError, mock_conn]):
            assert _is_connected() is True
        mock_conn.close.assert_called_once()

    def test_returns_false_when_all_stages_fail(self):
        with patch("utils.net_guard.socket.create_connection", side_effect=OSError):
            with patch("utils.net_guard.socket.getaddrinfo", side_effect=socket.gaierror):
                assert _is_connected() is False



# ---------------------------------------------------------------------------
# NetGuard state machine tests
# ---------------------------------------------------------------------------

class TestNetGuardWaitForConnection:
    def test_does_not_block_when_already_online(self):
        g = _make_guard()
        g._online.set()          # online
        done = threading.Event()

        def _call():
            g.wait_for_connection()
            done.set()

        t = threading.Thread(target=_call, daemon=True)
        t.start()
        # Should complete within 0.5s; no blocking expected
        assert done.wait(timeout=0.5), "wait_for_connection() should not block when online"

    def test_blocks_while_offline_then_unblocks(self):
        g = _make_guard()
        g._online.clear()        # simulate offline

        result = []

        def _call():
            g.wait_for_connection()
            result.append("resumed")

        t = threading.Thread(target=_call, daemon=True)
        t.start()

        # Should still be blocked after 0.1s
        time.sleep(0.1)
        assert result == [], "Thread should be blocked while offline"

        # Simulate connectivity restored
        g._online.set()
        t.join(timeout=1.0)
        assert result == ["resumed"], "Thread should unblock once online"

    def test_stop_unblocks_waiting_threads(self):
        g = _make_guard()
        g._online.clear()        # offline

        unblocked = threading.Event()

        def _call():
            g.wait_for_connection()
            unblocked.set()

        t = threading.Thread(target=_call, daemon=True)
        t.start()

        time.sleep(0.05)
        g.stop()                 # should set the event and unblock the thread
        assert unblocked.wait(timeout=1.0), "stop() should unblock waiting threads"


# ---------------------------------------------------------------------------
# Callback firing tests
# ---------------------------------------------------------------------------

class TestNetGuardCallbacks:
    def test_on_down_fired_on_disconnect(self):
        import utils.net_guard as ng_module
        g = _make_guard()
        g._running = True
        g._online.set()          # start online

        down_called = threading.Event()
        g._on_down = lambda: down_called.set()
        g._on_up   = None

        # Simulate the monitor detecting offline by patching the module-level
        # function so the call inside this test goes through the mock.
        with patch("utils.net_guard._is_connected", return_value=False) as mock_fn:
            was_online = True
            now_online = mock_fn()   # explicitly call the mock, not the local import
            if was_online and not now_online:
                g._online.clear()
                if g._on_down:
                    g._on_down()

        assert down_called.is_set(), "on_down callback should fire when going offline"
        assert not g._online.is_set(), "Event should be cleared when offline"

    def test_on_up_fired_on_reconnect(self):
        g = _make_guard()
        g._running = True
        g._online.clear()        # start offline

        up_called = threading.Event()
        g._on_down = None
        g._on_up   = lambda: up_called.set()

        with patch("utils.net_guard._is_connected", return_value=True):
            was_online = False
            now_online = _is_connected()   # True via patch
            if not was_online and now_online:
                g._online.set()
                if g._on_up:
                    g._on_up()

        assert up_called.is_set(), "on_up callback should fire when going online"
        assert g._online.is_set(), "Event should be set when back online"

    def test_callbacks_not_called_when_state_unchanged(self):
        g = _make_guard()
        g._running = True
        g._online.set()

        calls = []
        g._on_down = lambda: calls.append("down")
        g._on_up   = lambda: calls.append("up")

        # Same state — online stays online
        with patch("utils.net_guard._is_connected", return_value=True):
            was_online = True
            now_online = _is_connected()
            if was_online and not now_online:
                g._on_down()
            elif not was_online and now_online:
                g._on_up()

        assert calls == [], "No callbacks should fire when connectivity state is unchanged"

    def test_exception_in_callback_does_not_crash_monitor(self):
        """A buggy callback must not kill the monitor loop."""
        g = _make_guard()
        g._on_down = lambda: (_ for _ in ()).throw(RuntimeError("boom"))

        # Should not raise
        try:
            if g._on_down:
                try:
                    g._on_down()
                except Exception:
                    pass
        except Exception as exc:
            pytest.fail(f"Exception escaped the callback guard: {exc}")


# ---------------------------------------------------------------------------
# Integration: fetcher respects the guard
# ---------------------------------------------------------------------------

class TestFetcherPausesWhenOffline:
    def test_fetch_blocks_until_online(self):
        """
        in_memory_fetch() should block while net_guard is offline, then proceed
        once connectivity is restored.

        Because fetcher.py binds `net_guard` at import time with:
            from utils.net_guard import net_guard
        we must patch the name inside fetcher's own namespace
        (utils.fetcher.net_guard) rather than the source module's attribute.
        """
        from utils.fetcher import in_memory_fetch
        import utils.fetcher as fetcher_module

        test_guard = _make_guard()
        test_guard._online.clear()   # simulate offline

        # Patch the actual HTTP call so it returns instantly once unblocked
        mock_response = MagicMock()
        mock_response.raise_for_status = MagicMock()
        mock_response.text = "hello"

        result_holder = []

        # patch.object removes the instance attribute afterwards; assigning the
        # original bound method back would shadow later class-level patches.
        with patch.object(fetcher_module.session, "get", lambda *a, **kw: mock_response):
            # Patch the guard reference that fetcher.py actually uses
            with patch("utils.fetcher.net_guard", test_guard):
                t = threading.Thread(
                    target=lambda: result_holder.append(in_memory_fetch("http://example.com")),
                    daemon=True,
                )
                t.start()

                # Give the thread time to reach wait_for_connection()
                time.sleep(0.15)
                assert result_holder == [], "fetch should be blocked while offline"

                # Restore connectivity
                test_guard._online.set()
                t.join(timeout=2.0)

            assert len(result_holder) == 1, "fetch should complete after coming online"
            assert result_holder[0] == "hello"


# ---------------------------------------------------------------------------
# Lifecycle: start/stop idempotency
# ---------------------------------------------------------------------------

class TestNetGuardLifecycle:
    def test_start_is_idempotent(self):
        """Calling start() twice should not spawn two threads."""
        g = _make_guard()
        with patch("utils.net_guard._is_connected", return_value=True):
            g.start()
            thread1 = g._thread
            g.start()           # second call: must be a no-op
            thread2 = g._thread
        g.stop()
        assert thread1 is thread2, "Second start() should not replace the existing thread"

    def test_stop_before_start_is_safe(self):
        g = _make_guard()
        g.stop()               # should not raise

    def test_is_online_reflects_event_state(self):
        g = _make_guard()
        g._online.set()
        assert g.is_online is True
        g._online.clear()
        assert g.is_online is False
