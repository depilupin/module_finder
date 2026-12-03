"""
utils/net_guard.py — Network connectivity monitor for Module Finder v2.

Runs a lightweight background daemon thread that probes Google DNS (8.8.8.8:53)
every POLL_INTERVAL seconds. All worker threads that need the network call
`net_guard.wait_for_connection()` before making HTTP requests — if the link is
down, the call blocks until connectivity is restored, effectively pausing the
entire download pipeline with zero busy-waiting.

Usage (managed entirely by the CLI):
    net_guard.start(on_down_cb, on_up_cb)
    ...run pipeline...
    net_guard.stop()
"""

import socket
import threading
import time
from utils.logger import get_logger

log = get_logger()

# How often the background thread re-checks connectivity (seconds)
POLL_INTERVAL = 2

# 3-Stage Connectivity Probe targets
_STAGE1_HOST = "1.1.1.1"
_STAGE1_PORT = 443
_STAGE2_DOMAIN = "cloudflare.com"
_STAGE3_HOST = "8.8.8.8"
_STAGE3_PORT = 53
_PROBE_TIMEOUT = 3


def _is_connected() -> bool:
    """Check connectivity using a 3-stage probe resilient to corporate firewalls."""
    # Stage 1: Cloudflare Public HTTPS (port 443 is universally open)
    try:
        sock = socket.create_connection((_STAGE1_HOST, _STAGE1_PORT), timeout=_PROBE_TIMEOUT)
        sock.close()
        return True
    except OSError:
        pass

    # Stage 2: resolve and connect through system DNS (works with corporate DNS
    # proxies). A bare getaddrinfo() can be answered from a local cache while the
    # uplink is down, so a TCP connect is required to prove connectivity.
    try:
        sock = socket.create_connection((_STAGE2_DOMAIN, 443), timeout=_PROBE_TIMEOUT)
        sock.close()
        return True
    except (socket.gaierror, OSError):
        pass

    # Stage 3: Direct DNS probe (fallback to 8.8.8.8:53)
    try:
        sock = socket.create_connection((_STAGE3_HOST, _STAGE3_PORT), timeout=_PROBE_TIMEOUT)
        sock.close()
        return True
    except OSError:
        pass

    return False



class _NetGuard:
    """
    Singleton connectivity guard.

    Internal state:
        _online  (threading.Event) — set when online, cleared when offline.
        _running (bool)            — controls the monitor loop.
        _thread  (Thread | None)   — the background daemon thread.
    """

    def __init__(self):
        self._online = threading.Event()
        self._online.set()          # Optimistically assume online at startup
        self._running = False
        self._thread: threading.Thread | None = None
        self._on_down = None        # Callable | None
        self._on_up   = None        # Callable | None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self, on_down=None, on_up=None):
        """
        Start the background connectivity monitor.

        Args:
            on_down: Optional zero-arg callable invoked when connectivity is lost.
            on_up:   Optional zero-arg callable invoked when connectivity is restored.
        """
        with self._lock:
            if self._running:
                return
            self._on_down = on_down
            self._on_up   = on_up
            self._running = True

        # The initial probe is done inside the monitor thread on its first tick,
        # so start() returns instantly and never blocks the caller (e.g. test
        # import-time or a slow CI environment without network access).
        self._thread = threading.Thread(
            target=self._monitor_loop,
            name="net-guard-monitor",
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        """Stop the background monitor thread. Unblocks any waiting callers."""
        with self._lock:
            self._running = False
        # Always unblock any threads that might be waiting so they can
        # finish cleanly and observe the running=False sentinel if needed.
        self._online.set()
        if self._thread is not None:
            self._thread.join(timeout=POLL_INTERVAL + 1)
            self._thread = None

    def wait_for_connection(self, timeout: float | None = None):
        """
        Block the calling thread until internet connectivity is available (bounded
        by *timeout* / `MODULE_FINDER_OFFLINE_WAIT_SECONDS`, default 120s, so a
        firewalled probe host can never deadlock workers indefinitely).
        Returns immediately if already online. No-op if NetGuard was never started.
        """
        if self._online.is_set():
            return
        if timeout is None:
            import os
            timeout = float(os.environ.get("MODULE_FINDER_OFFLINE_WAIT_SECONDS", "120") or "120")
        self._online.wait(timeout=timeout if timeout > 0 else None)

    @property
    def is_online(self) -> bool:
        """True if the last probe succeeded."""
        return self._online.is_set()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _monitor_loop(self):
        """Background thread: probe connectivity on a fixed interval.

        The first iteration performs an immediate probe so the guard's initial
        state is accurate before any pipeline thread calls wait_for_connection().
        This avoids blocking the main thread inside start().
        """
        # Immediate probe on startup (runs in the background thread, not the
        # caller's thread, so start() returns instantly).
        #
        # If the public probe targets are unreachable from the very start, this
        # is most likely an isolated/internal engagement network rather than a
        # transient outage. Pausing would block the scan forever, so the guard
        # stays passive for this run instead of gating requests.
        if not _is_connected():
            log.warning(
                "Public connectivity probes failed at startup — NetGuard disabled "
                "for this run (internal network?). Requests will not be paused."
            )
            return
        was_online = True

        while self._running:
            time.sleep(POLL_INTERVAL)
            if not self._running:
                break

            now_online = _is_connected()

            if was_online and not now_online:
                # Transition: online → offline
                self._online.clear()
                was_online = False
                log.warning("Internet disconnected — scan paused.")
                if self._on_down:
                    try:
                        self._on_down()
                    except Exception:
                        pass

            elif not was_online and now_online:
                # Transition: offline → online
                self._online.set()
                was_online = True
                log.info("Internet restored — resuming scan.")
                if self._on_up:
                    try:
                        self._on_up()
                    except Exception:
                        pass


# ---------------------------------------------------------------------------
# Module-level singleton — import and use directly:
#   from utils.net_guard import net_guard
# ---------------------------------------------------------------------------
net_guard = _NetGuard()
