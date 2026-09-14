import subprocess
import queue
import os
from utils.logger import get_logger

log = get_logger()

class IPCPool:
    def __init__(self, command, cwd, pool_size=5):
        self.pool_size = pool_size
        self.command = command
        self.cwd = cwd
        self.pool = queue.Queue(maxsize=pool_size)
        self.procs = []

        for _ in range(pool_size):
            p = self._spawn()
            if p:
                self.procs.append(p)
                self.pool.put(p)

    def _spawn(self):
        try:
            return subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                cwd=self.cwd,
                text=True,
                bufsize=1
            )
        except Exception as e:
            log.error(f"Failed to spawn IPC daemon {self.command}: {e}")
            return None

    def acquire(self, timeout=60):
        """Acquire a daemon from the pool."""
        try:
            return self.pool.get(timeout=timeout)
        except queue.Empty:
            raise RuntimeError(
                f"IPCPool.acquire: no worker available after {timeout}s – "
                f"all daemons for {self.command} may have crashed."
            )

    def release(self, p):
        self.pool.put(p)

    def recreate(self, old_p):
        """Kill a dead/hung process, spawn a replacement, and add it to the pool."""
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
        if new_p:
            self.procs.append(new_p)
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
            try:
                p.stdin.close()
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                    p.wait()
                except Exception as e:
                    log.warning(f"Failed to cleanly terminate daemon process {self.command}: {e}")
