import subprocess
import queue
import os
from utils.logger import get_logger

log = get_logger()

class NodePool:
    def __init__(self, pool_size=15):
        self.pool_size = pool_size
        self.pool = queue.Queue(maxsize=pool_size)
        self.procs = []
        self._js_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parsers", "js_parser.js")

        for _ in range(pool_size):
            p = self._spawn()
            self.procs.append(p)
            self.pool.put(p)

    def _spawn(self):
        try:
            return subprocess.Popen(
                ["node", self._js_script, "--daemon"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1
            )
        except Exception as e:
            log.error(f"Failed to spawn Node.js daemon: {e}")
            return None

    def acquire(self, timeout=60):
        """Acquire a Node.js daemon from the pool.

        Raises RuntimeError if no worker becomes available within *timeout* seconds,
        preventing callers from blocking indefinitely when all daemons have crashed.
        """
        try:
            return self.pool.get(timeout=timeout)
        except queue.Empty:
            raise RuntimeError(
                f"NodePool.acquire: no worker available after {timeout}s – "
                "all Node.js daemons may have crashed."
            )

    def release(self, p):
        self.pool.put(p)

    def recreate(self, old_p):
        """Kill a dead/hung Node.js process, spawn a replacement, and add it to the pool.

        The replacement is placed back into the pool queue so the next caller
        can use it immediately. The caller must NOT call release() after recreate().
        """
        try:
            old_p.stdin.close()
        except Exception:
            pass
        try:
            old_p.terminate()
            old_p.wait(timeout=2)
        except Exception:
            try:
                old_p.kill()
                old_p.wait()
            except Exception:
                pass

        if old_p in self.procs:
            self.procs.remove(old_p)

        new_p = self._spawn()
        self.procs.append(new_p)
        # Put the replacement back in the pool so subsequent callers don't block
        self.pool.put(new_p)
        return new_p

    def shutdown(self):
        """Drain the pool queue and forcefully terminate all processes (active and idle)."""
        # Empty the queue so no other thread can acquire one while shutting down
        while not self.pool.empty():
            try:
                self.pool.get_nowait()
            except queue.Empty:
                break

        # BUG-22 FIX: Terminate ALL processes we spawned, not just idle ones.
        # This prevents active daemons from leaking as zombies when Ctrl+C is pressed.
        for p in self.procs:
            if p is None:
                continue
            try:
                p.stdin.close()
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                    p.wait()
                except Exception as e:
                    log.warning(f"Failed to cleanly terminate Node daemon process: {e}")
