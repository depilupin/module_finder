"""Wall-clock watchdog for subprocess pipelines that have no native duration flag.

httpx-toolkit has a per-request -timeout but no overall "stop after N hours" flag,
so a pipe like `subfinder | httpx-toolkit` (or a long-running httpx-toolkit probe)
can only be capped from the Python side: terminate it if it's still running after
the deadline. This is a hang-prevention cap, not a normal stopping point — tools
with a native duration flag (subfinder -max-time, katana -crawl-duration) should
use that instead and don't need this helper.
"""

import threading


def watchdog(proc, seconds):
    """Start a daemon timer that terminates (then kills) *proc* if it outlives
    *seconds*. Returns the Timer so the caller can cancel() it once the process
    finishes normally — a cancelled timer never fires."""
    def _expire():
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    timer = threading.Timer(seconds, _expire)
    timer.daemon = True
    timer.start()
    return timer
