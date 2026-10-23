import subprocess
import queue
import threading
import time
from utils.logger import get_logger

log = get_logger()

# How long acquire() waits for a busy daemon by default. Every request has its own
# wall-clock timeout, so a healthy-but-busy pool always frees a slot well before this.
DEFAULT_ACQUIRE_TIMEOUT = 900.0


class IPCError(RuntimeError):
    """A daemon round-trip failed (timeout, crash, or broken pipe)."""


class IPCPool:
    """Pool of long-lived parser daemons speaking the CHUNK/EXECUTE/IPC_DONE line protocol.

    Protocol (one request):
        CHUNK|<header>|<base64 slice>   (repeated)
        EXECUTE|<header>
    The daemon answers with zero or more output lines followed by ``IPC_DONE``.
    Daemons locate the base64 slice after the *last* '|' so headers (URLs) may contain '|'.
    """

    def __init__(self, command, cwd=None, pool_size=5, acquire_timeout=DEFAULT_ACQUIRE_TIMEOUT):
        self.pool_size = pool_size
        self.command = command
        self.cwd = cwd
        self.acquire_timeout = acquire_timeout
        self.pool = queue.Queue()
        self.procs = []
        self._lock = threading.Lock()
        self._closed = False

        for _ in range(pool_size):
            p = self._spawn()
            if p is not None:
                self.procs.append(p)
                self.pool.put(p)
        if not self.procs:
            log.error(f"No IPC daemons could be started for {self.command}; this parser is disabled.")

    @property
    def available(self):
        return bool(self.procs) and not self._closed

    def _spawn(self):
        try:
            return subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                cwd=self.cwd,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1
            )
        except Exception as e:
            log.error(f"Failed to spawn IPC daemon {self.command}: {e}")
            return None

    def acquire(self, timeout=None):
        """Acquire a daemon from the pool.

        Raises RuntimeError immediately when no daemon is alive at all, and after
        *timeout* seconds when every daemon stays busy.
        """
        if not self.procs:
            raise RuntimeError(
                f"IPCPool.acquire: no worker available – no live daemons for {self.command}."
            )
        timeout = self.acquire_timeout if timeout is None else timeout
        try:
            return self.pool.get(timeout=timeout)
        except queue.Empty:
            raise RuntimeError(
                f"IPCPool.acquire: no worker available after {timeout}s for {self.command}."
            )

    def release(self, p):
        self.pool.put(p)

    @staticmethod
    def _kill(p):
        try:
            p.stdin.close()
        except Exception:
            pass
        try:
            p.terminate()
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
                p.wait(timeout=2)
            except Exception:
                pass

    def recreate(self, old_p):
        """Kill a dead/hung process, spawn a replacement, and add it to the pool.

        The caller must NOT call release() after recreate(). Returns the new process,
        or None when respawning failed (the pool then shrinks by one).
        """
        self._kill(old_p)
        with self._lock:
            if old_p in self.procs:
                self.procs.remove(old_p)
            if self._closed:
                return None
        new_p = self._spawn()
        if new_p is None:
            log.error(f"Could not respawn IPC daemon {self.command}; pool shrank to {len(self.procs)}.")
            return None
        with self._lock:
            if self._closed:
                self._kill(new_p)
                return None
            self.procs.append(new_p)
        self.pool.put(new_p)
        return new_p

    def request(self, header, payload_b64, timeout, chunk_size=1024 * 1024, line_filter=None):
        """Send one base64 payload to a daemon and return its output lines (without IPC_DONE).

        Handles acquire/release and replaces the daemon when it crashes or hangs.
        Raises IPCError on timeout or crash so callers can report the failure.
        """
        proc = self.acquire()
        healthy = False
        try:
            try:
                for i in range(0, len(payload_b64), chunk_size):
                    proc.stdin.write(f"CHUNK|{header}|{payload_b64[i:i + chunk_size]}\n")
                proc.stdin.write(f"EXECUTE|{header}\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as e:
                raise IPCError(f"daemon pipe closed: {e}") from e
            lines = self._read_until_done(proc, timeout, line_filter)
            healthy = True
            return lines
        finally:
            if healthy and proc.poll() is None:
                self.release(proc)
            else:
                self.recreate(proc)

    @staticmethod
    def _read_until_done(proc, timeout, line_filter=None):
        out_q = queue.Queue()

        def _reader():
            try:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        out_q.put(None)
                        return
                    out_q.put(line)
                    if line.strip() == "IPC_DONE":
                        return
            except Exception:
                out_q.put(None)

        threading.Thread(target=_reader, daemon=True).start()

        lines = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IPCError(f"daemon timed out after {timeout:.0f}s")
            try:
                line = out_q.get(timeout=remaining)
            except queue.Empty:
                raise IPCError(f"daemon timed out after {timeout:.0f}s")
            if line is None:
                raise IPCError("daemon exited before completing the request")
            stripped = line.strip()
            if stripped == "IPC_DONE":
                return lines
            if stripped and (line_filter is None or line_filter(stripped)):
                lines.append(stripped)

    def shutdown(self):
        """Drain the pool queue and forcefully terminate all processes (active and idle)."""
        with self._lock:
            self._closed = True
            procs = list(self.procs)
        while True:
            try:
                self.pool.get_nowait()
            except queue.Empty:
                break

        # Terminate ALL processes we spawned, not just idle ones, so active
        # daemons do not leak when Ctrl+C is pressed.
        for p in procs:
            self._kill(p)
            if p.poll() is None:
                log.warning(f"Failed to cleanly terminate daemon process {self.command} (pid {p.pid})")
