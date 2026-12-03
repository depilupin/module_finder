import os
import select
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
            # Binary mode (`text=False`) ensures `os.read(fd, 65536)` never fights with
            # TextIOWrapper's internal read-ahead buffer when reading stdout via select().
            return subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                cwd=self.cwd,
                bufsize=0,
            )
        except Exception as e:
            log.error(f"Failed to spawn IPC daemon {self.command}: {e}")
            return None

    def acquire(self, timeout=None):
        """Acquire a daemon from the pool.

        Raises RuntimeError immediately when no daemon is alive at all (including
        waking blocked waiters via a None sentinel if the last daemon dies), and
        after *timeout* seconds when every daemon stays busy.
        """
        with self._lock:
            closed = self._closed
            has_procs = bool(self.procs)
        if closed or not has_procs:
            raise RuntimeError(
                f"IPCPool.acquire: no worker available – no live daemons for {self.command}."
            )
        timeout = self.acquire_timeout if timeout is None else timeout
        try:
            proc = self.pool.get(timeout=timeout)
        except queue.Empty:
            raise RuntimeError(
                f"IPCPool.acquire: no worker available after {timeout}s for {self.command}."
            )
        if proc is None:
            # Propagate wake-up sentinel to any other threads blocked on acquire().
            self.pool.put(None)
            raise RuntimeError(
                f"IPCPool.acquire: pool closed or all daemons died for {self.command}."
            )
        return proc

    def release(self, p):
        with self._lock:
            if self._closed:
                self._kill(p)
                return
        self.pool.put(p)

    @staticmethod
    def _kill(p):
        for stream in (p.stdin, p.stdout):
            if stream is not None:
                try:
                    stream.close()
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
            with self._lock:
                remaining = len(self.procs)
            log.error(f"Could not respawn IPC daemon {self.command}; pool shrank to {remaining}.")
            if remaining == 0:
                # Immediately unblock any threads waiting inside acquire() instead of hanging 900s.
                self.pool.put(None)
            return None
        with self._lock:
            if self._closed:
                self._kill(new_p)
                return None
            self.procs.append(new_p)
        self.pool.put(new_p)
        return new_p

    @staticmethod
    def _write_line(proc, text: str, write_timeout: float = 10.0) -> None:
        if os.name == "posix":
            try:
                fd = proc.stdin.fileno()
                _, writable, _ = select.select([], [fd], [], write_timeout)
                if not writable:
                    raise IPCError(f"daemon stdin write timed out after {write_timeout:.0f}s")
            except IPCError:
                raise
            except Exception:
                pass
        data = text.encode("utf-8", errors="replace")
        try:
            proc.stdin.write(data)
        except TypeError:
            # Support mocked text-mode stdin in unit tests
            proc.stdin.write(text)

    def request_file(self, header, file_path, timeout, line_filter=None):
        """Send a single-line EXECUTE_FILE command so the daemon reads *file_path*
        directly from disk — zero base64 encode/decode and zero chunking overhead."""
        safe_header = str(header).replace("\r", "").replace("\n", "")
        safe_path = str(file_path).replace("\r", "").replace("\n", "")
        proc = self.acquire()
        healthy = False
        try:
            try:
                self._write_line(proc, f"EXECUTE_FILE|{safe_header}|{safe_path}\n", write_timeout=min(timeout, 10.0))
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

    def request(self, header, payload_b64, timeout, chunk_size=1024 * 1024, line_filter=None):
        """Send one base64 payload to a daemon and return its output lines (without IPC_DONE).

        Handles acquire/release and replaces the daemon when it crashes or hangs.
        Raises IPCError on timeout or crash so callers can report the failure.
        """
        # Strip line breaks from header to prevent IPC line-framing injection.
        safe_header = str(header).replace("\r", "").replace("\n", "")
        proc = self.acquire()
        healthy = False
        deadline = time.monotonic() + timeout
        try:
            write_err = []

            def _writer():
                try:
                    for i in range(0, len(payload_b64), chunk_size):
                        self._write_line(proc, f"CHUNK|{safe_header}|{payload_b64[i:i + chunk_size]}\n")
                    self._write_line(proc, f"EXECUTE|{safe_header}\n")
                    proc.stdin.flush()
                except (BrokenPipeError, OSError, ValueError) as e:
                    write_err.append(e)

            writer = threading.Thread(target=_writer, daemon=True)
            writer.start()
            writer.join(timeout=max(0.0, deadline - time.monotonic()))
            if writer.is_alive():
                raise IPCError(f"daemon stdin write timed out after {timeout:.0f}s")
            if write_err:
                raise IPCError(f"daemon pipe closed: {write_err[0]}") from write_err[0]

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IPCError(f"daemon timed out after {timeout:.0f}s")
            lines = self._read_until_done(proc, remaining, line_filter)
            healthy = True
            return lines
        finally:
            if healthy and proc.poll() is None:
                self.release(proc)
            else:
                self.recreate(proc)

    @staticmethod
    def _read_until_done(proc, timeout, line_filter=None):
        """Read lines from proc.stdout until `IPC_DONE` without spawning a thread per file.

        Uses `select.select` on POSIX pipes with `os.read` chunk buffering; falls back
        to a reader thread only if stdout has no real file descriptor (e.g. mock streams in tests).
        """
        try:
            fd = proc.stdout.fileno()
        except Exception:
            fd = None

        if fd is None or os.name != "posix":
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

        lines = []
        buf = getattr(proc, "_ipc_rx_buf", None)
        if buf is not None:
            delattr(proc, "_ipc_rx_buf")
        else:
            buf = bytearray()
        deadline = time.monotonic() + timeout
        while True:
            # First drain any complete lines already buffered
            while True:
                nl = buf.find(b"\n")
                if nl == -1:
                    break
                raw_line = bytes(buf[:nl])
                del buf[:nl + 1]
                stripped = raw_line.decode("utf-8", errors="replace").strip()
                if stripped == "IPC_DONE":
                    if buf:
                        setattr(proc, "_ipc_rx_buf", buf)
                    return lines
                if stripped and (line_filter is None or line_filter(stripped)):
                    lines.append(stripped)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IPCError(f"daemon timed out after {timeout:.0f}s")
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except (OSError, ValueError) as e:
                raise IPCError(f"daemon pipe error: {e}") from e
            if not ready:
                raise IPCError(f"daemon timed out after {timeout:.0f}s")
            try:
                chunk = os.read(fd, 65536)
            except OSError as e:
                raise IPCError(f"daemon pipe read failed: {e}") from e
            if not chunk:
                # Check trailing line without newline before declaring exit
                if buf:
                    stripped = bytes(buf).decode("utf-8", errors="replace").strip()
                    if stripped == "IPC_DONE":
                        return lines
                raise IPCError("daemon exited before completing the request")
            buf.extend(chunk)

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
        # Wake any threads blocked inside acquire().
        self.pool.put(None)

        # Terminate ALL processes we spawned, not just idle ones, so active
        # daemons do not leak when Ctrl+C is pressed.
        for p in procs:
            self._kill(p)
            if p.poll() is None:
                log.warning(f"Failed to cleanly terminate daemon process {self.command} (pid {p.pid})")
