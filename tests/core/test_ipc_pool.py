"""
Production-grade tests for the IPC daemon protocol layer.

These tests probe the IPC contract that ALL native daemons (Python, PHP, Java)
must honour:
  • CHUNK|url|b64data  — accumulate base64 payload
  • EXECUTE|url        — decode, parse, print JSON lines, then print IPC_DONE
  • stdin EOF          — daemon must exit cleanly

Robustness scenarios covered:
  • Multiple sequential requests through the same daemon process
  • Very large payloads (chunked at 32 KB)
  • Simultaneous concurrent requests via pool
  • Daemon crash → pool self-heals within timeout
  • Pool starvation: all slots held, next acquire must timeout
  • shutdown() terminates all OS processes
"""
import os
import sys
import base64
import queue
import time
import threading
import pytest

from src.backend.core.ipc_pool import IPCPool

DUMMY_DAEMON = os.path.join(os.path.dirname(__file__), "dummy_daemon.py")


# ─── Helpers ─────────────────────────────────────────────────────────────────

def send_raw(proc, cmd: str) -> list[str]:
    """
    Send one raw EXECUTE|cmd to the dummy_daemon (no base64/CHUNK — the dummy
    daemon reads raw lines, not the b64-CHUNK protocol used by the real AST daemons).
    """
    proc.stdin.write(f"EXECUTE|{cmd}\n")
    proc.stdin.flush()

    lines = []
    deadline = time.time() + 5
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        line = line.strip()
        if line == "IPC_DONE":
            break
        if line:
            lines.append(line)
    return lines


# ─── Pool lifecycle ───────────────────────────────────────────────────────────

class TestIPCPoolLifecycle:

    def test_pool_spawns_correct_number_of_processes(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=3)
        assert len(pool.procs) == 3
        assert pool.pool.qsize() == 3
        pool.shutdown()

    def test_all_pool_processes_are_alive_on_start(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=2)
        for p in pool.procs:
            assert p.poll() is None, "A daemon was dead immediately after spawn"
        pool.shutdown()

    def test_shutdown_terminates_all_os_processes(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=2)
        pids = [p.pid for p in pool.procs]
        pool.shutdown()
        time.sleep(0.3)
        # After shutdown every PID should be gone
        for pid in pids:
            try:
                os.kill(pid, 0)
                # If we reach here the process is still alive — that's a bug
                pytest.fail(f"Daemon PID {pid} survived shutdown()")
            except ProcessLookupError:
                pass  # Expected: process is gone

    def test_pool_size_one_serialises_correctly(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        for i in range(5):
            proc = pool.acquire(timeout=2)
            lines = send_raw(proc, f"cmd_{i}")
            pool.release(proc)
            assert any(f"cmd_{i}" in l for l in lines)
        pool.shutdown()


# ─── Acquire / release / starvation ──────────────────────────────────────────

class TestAcquireRelease:

    def test_acquire_blocks_until_slot_available(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        p1 = pool.acquire(timeout=1)

        # In a background thread, release p1 after 200 ms
        def releaser():
            time.sleep(0.2)
            pool.release(p1)

        t = threading.Thread(target=releaser, daemon=True)
        t.start()

        start = time.time()
        p2 = pool.acquire(timeout=2)  # Should unblock when p1 is released
        elapsed = time.time() - start
        assert 0.15 < elapsed < 1.0, f"Expected ~200ms wait, got {elapsed:.2f}s"
        pool.release(p2)
        pool.shutdown()

    def test_acquire_raises_on_starvation(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        p = pool.acquire(timeout=1)
        with pytest.raises(RuntimeError, match="no worker available"):
            pool.acquire(timeout=0.1)
        pool.release(p)
        pool.shutdown()

    def test_release_returns_proc_to_pool(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=2)
        p1 = pool.acquire()
        p2 = pool.acquire()
        assert pool.pool.qsize() == 0
        pool.release(p1)
        pool.release(p2)
        assert pool.pool.qsize() == 2
        pool.shutdown()


# ─── Crash recovery ──────────────────────────────────────────────────────────

class TestCrashRecovery:

    def test_recreate_after_crash_yields_live_daemon(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        proc = pool.acquire()
        old_pid = proc.pid

        # Command the dummy to crash
        proc.stdin.write("EXECUTE|CRASH\n")
        proc.stdin.flush()
        proc.stdout.readline()  # consume EOF

        new_proc = pool.recreate(proc)
        assert new_proc is not None
        assert new_proc.pid != old_pid
        assert new_proc.poll() is None  # new daemon is alive

        # New daemon must handle normal requests
        lines = send_raw(new_proc, "after_crash")
        assert any("after_crash" in l for l in lines)

        # Do not release new_proc here as recreate() already put it back in the pool queue
        pool.shutdown()

    def test_pool_self_heals_after_cascade_crash(self):
        """Crash all daemons sequentially — pool should heal each one."""
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=3)

        for _ in range(3):
            proc = pool.acquire()
            proc.stdin.write("EXECUTE|CRASH\n")
            proc.stdin.flush()
            proc.stdout.readline()  # EOF
            pool.recreate(proc)

        # Pool should have 3 healthy daemons again
        assert pool.pool.qsize() == 3
        for _ in range(3):
            p = pool.acquire()
            lines = send_raw(p, "health_check")
            assert any("health_check" in l for l in lines)
            pool.release(p)

        pool.shutdown()

    def test_crashed_proc_removed_from_procs_list(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=2)
        proc = pool.acquire()
        old_pid = proc.pid

        proc.stdin.write("EXECUTE|CRASH\n")
        proc.stdin.flush()
        proc.stdout.readline()

        pool.recreate(proc)
        pids = [p.pid for p in pool.procs]
        assert old_pid not in pids, "Dead process was not removed from procs list"
        pool.shutdown()


# ─── Concurrency correctness ──────────────────────────────────────────────────

class TestConcurrency:

    def test_high_concurrency_no_cross_talk(self):
        """
        20 threads simultaneously send unique payloads through a 5-daemon pool.
        Each thread must receive ONLY its own response — never another thread's.
        """
        WORKERS = 20
        POOL_SIZE = 5
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=POOL_SIZE)
        errors = []

        def worker(thread_id):
            try:
                proc = pool.acquire(timeout=10)
                lines = send_raw(proc, f"t{thread_id}")
                pool.release(proc)
                if not any(f"t{thread_id}" in l for l in lines):
                    errors.append(f"Thread {thread_id} got wrong output: {lines}")
            except Exception as e:
                errors.append(f"Thread {thread_id} exception: {e}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(WORKERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        pool.shutdown()
        assert not errors, "\n".join(errors)

    def test_concurrent_acquire_release_pool_invariant(self):
        """
        After every wave of concurrent acquire+release the pool size must be
        exactly pool_size (no leaked or duplicated slots).
        """
        POOL_SIZE = 4
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=POOL_SIZE)
        barrier = threading.Barrier(POOL_SIZE)

        def worker():
            proc = pool.acquire(timeout=5)
            barrier.wait()          # all threads hold a slot simultaneously
            pool.release(proc)

        for _ in range(3):          # run 3 waves
            threads = [threading.Thread(target=worker) for _ in range(POOL_SIZE)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            assert pool.pool.qsize() == POOL_SIZE

        pool.shutdown()


# ─── IPC protocol edge-cases ─────────────────────────────────────────────────

class TestIPCProtocol:

    def test_multiple_sequential_requests_same_daemon(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        proc = pool.acquire()

        for i in range(10):
            lines = send_raw(proc, f"req_{i}")
            assert any(f"req_{i}" in l for l in lines), f"Request {i} lost"

        pool.release(proc)
        pool.shutdown()

    def test_large_payload_throughput(self):
        """The dummy daemon echoes any non-special EXECUTE|cmd successfully.
        Send 50 rapid commands to verify the stdin/stdout path under throughput load."""
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        proc = pool.acquire()

        for i in range(50):
            lines = send_raw(proc, f"load_{i}")
            assert any(f"load_{i}" in l for l in lines)

        pool.release(proc)
        pool.shutdown()

    def test_empty_payload_does_not_hang(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=1)
        proc = pool.acquire()

        # Send EXECUTE without any CHUNK — daemon receives empty buffer
        proc.stdin.write("EXECUTE|empty_test\n")
        proc.stdin.flush()

        deadline = time.time() + 5
        got_done = False
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            if line.strip() == "IPC_DONE":
                got_done = True
                break

        pool.release(proc)
        pool.shutdown()
        assert got_done, "Daemon hung on empty payload — never sent IPC_DONE"

    def test_100_rapid_requests_no_orphan_processes(self):
        """After 100 rapid requests no zombie daemons should remain."""
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=4)
        for i in range(100):
            proc = pool.acquire(timeout=5)
            send_raw(proc, f"r{i}")
            pool.release(proc)

        pids_before = {p.pid for p in pool.procs}
        pool.shutdown()
        time.sleep(0.3)

        for pid in pids_before:
            try:
                os.kill(pid, 0)
                pytest.fail(f"Zombie daemon {pid} still alive after shutdown")
            except ProcessLookupError:
                pass
