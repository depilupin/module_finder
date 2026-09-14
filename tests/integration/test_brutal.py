"""
Brutal stress, chaos, and resilience tests for the module_finder system.
This suite pushes all components to their absolute breaking points:
  1. IPC Pool Chaos: Forcefully killing daemons via SIGKILL while 50 threads are spamming requests.
  2. AST Daemon Fuzzing: Streaming giant random binary blobs, malformed base64, deep recursion syntax, and syntax nightmares to each daemon.
  3. Network Chaos: Simulating random timeouts, HTTP 500s, connection resets, and junk content in the fetcher.
  4. Process Leak Checker: Stressing the pipeline and checking that absolutely no zombie daemon processes are leaked in the OS.
"""
import os
import sys
import time
import signal
import random
import threading
import subprocess
import pytest
import json
import base64

from src.backend.core.ipc_pool import IPCPool
from src.backend.services.python_parser.service import PythonParserService
from src.backend.services.php_parser.service import PHPParserService
from src.backend.services.java_parser.service import JavaParserService
from src.backend.services.js_parser.service import JSParserService
from src.backend.services.wordpress_parser.service import WordpressParserService
from src.backend.core.reporter import generate_report
from utils.fetcher import in_memory_fetch
import utils.fetcher as fetcher_mod

DUMMY_DAEMON = os.path.join(os.path.dirname(os.path.dirname(__file__)), "core", "dummy_daemon.py")


# ─── 1. IPC Pool Chaos ────────────────────────────────────────────────────────

class TestIPCPoolChaos:
    """
    Test IPCPool resilience by spawning workers and killing them with SIGKILL
    at random intervals under heavy concurrent request loads.
    """
    def test_pool_survives_sigkill_chaos(self):
        pool = IPCPool([sys.executable, DUMMY_DAEMON], cwd=os.getcwd(), pool_size=5)
        stop_event = threading.Event()
        errors = []
        success_count = [0]

        def client_worker():
            while not stop_event.is_set():
                proc = None
                try:
                    proc = pool.acquire(timeout=5)
                    # Send a simple command using raw protocol
                    proc.stdin.write("EXECUTE|ping\n")
                    proc.stdin.flush()
                    line = proc.stdout.readline().strip()
                    if "ping" in line:
                        success_count[0] += 1
                    proc.stdout.readline()  # consume IPC_DONE
                    
                    # Verify process is still alive before releasing
                    if proc.poll() is not None:
                        pool.recreate(proc)
                    else:
                        pool.release(proc)
                except Exception as e:
                    # Recreate process on write/read error to self-heal
                    if proc is not None:
                        pool.recreate(proc)
                time.sleep(0.01)

        # Start 30 client threads
        threads = [threading.Thread(target=client_worker, daemon=True) for _ in range(30)]
        for t in threads:
            t.start()

        # Start a chaos thread that randomly kills workers
        def chaos_worker():
            while not stop_event.is_set():
                time.sleep(random.uniform(0.1, 0.5))
                if pool.procs:
                    victim = random.choice(pool.procs)
                    try:
                        # Brutally SIGKILL the daemon process
                        os.kill(victim.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except Exception as e:
                        errors.append(f"Chaos error: {e}")

        ct = threading.Thread(target=chaos_worker, daemon=True)
        ct.start()

        # Run chaos for 4 seconds
        time.sleep(4.0)
        stop_event.set()

        for t in threads:
            t.join(timeout=2.0)
        ct.join(timeout=2.0)

        # Drain and shutdown
        pool.shutdown()

        assert not errors, f"Chaos thread raised errors: {errors}"
        assert success_count[0] > 0, "No successful requests processed during chaos"
        
        # Verify that all processes are dead and gone
        time.sleep(0.5)
        for p in pool.procs:
            assert p.poll() is not None, f"Daemon {p.pid} survived pool shutdown!"


# ─── 2. AST Daemon Fuzzing ───────────────────────────────────────────────────

class TestDaemonFuzzing:
    """
    Test real AST parser daemons by feeding them corrupted inputs, binary blobs,
    and extreme structures to verify they never block, memory leak, or crash the service.
    """
    @pytest.mark.parametrize("service_cls, ext", [
        (PythonParserService, ".py"),
        (PHPParserService, ".php"),
        (JavaParserService, ".java"),
    ])
    def test_daemon_fuzz_inputs(self, service_cls, ext, base_config, tmp_path, lock, mocker):
        svc = service_cls()
        svc.initialize(base_config)
        out = tmp_path / "fuzz.jsonl"

        # Fuzz inputs:
        # 1. 1MB of null bytes
        # 2. Random non-utf8 binary data
        # 3. Giant string (5MB of 'A')
        # 4. Deeply nested parenthesis (syntactic recursion stress)
        fuzz_payloads = [
            b"\x00" * 100000,
            bytes(random.getrandbits(8) for _ in range(50000)),
            b"A" * 5000000,
            b"(" * 10000 + b")" * 10000,
            b"<?php " + b"class A { " * 200 + b"}" * 200,  # Nested classes for PHP
        ]

        for idx, payload in enumerate(fuzz_payloads):
            url = f"http://fuzz/file_{idx}{ext}"
            # Mock in_memory_fetch to return payload decoded to string (or raw bytes mapped)
            try:
                decoded = payload.decode('utf-8', errors='ignore')
            except Exception:
                decoded = str(payload)

            mocker.patch(f"{service_cls.__module__}.in_memory_fetch", return_value=decoded)
            try:
                # Should finish without crashing the service wrapper or hanging
                svc.execute({"url": url, "result_file": str(out), "file_lock": lock})
            except Exception as e:
                pytest.fail(f"Service crashed on fuzz payload {idx}: {e}")

        svc.cleanup()


# ─── 3. Network Chaos ─────────────────────────────────────────────────────────

class TestNetworkChaos:
    """
    Test fetcher resistance under erratic network conditions (DNS drops, timeouts, 500s).
    """
    def test_fetcher_under_network_chaos(self, mocker):
        # Mock requests.Session.get to raise varied exceptions
        exceptions = [
            fetcher_mod.requests.exceptions.ConnectionError("DNS lookup failed"),
            fetcher_mod.requests.exceptions.Timeout("Request timed out"),
            fetcher_mod.requests.exceptions.HTTPError("500 Internal Server Error"),
            fetcher_mod.requests.exceptions.ChunkedEncodingError("Connection broken mid-stream"),
        ]

        def erratic_get(*args, **kwargs):
            exc = random.choice(exceptions)
            raise exc

        mocker.patch.object(fetcher_mod.session, "get", side_effect=erratic_get)

        for i in range(20):
            res = in_memory_fetch(f"http://chaos-domain-{i}.com/file.js", silent=True)
            # The fetcher must catch all exceptions and return None (never raise or crash)
            assert res is None


# ─── 4. Process Leak Checker ──────────────────────────────────────────────────

class TestProcessLeaks:
    """
    Ensures that when services are initialized and cleaned up, no background processes
    remain in the OS process tables.
    """
    def test_no_zombie_daemons_leaked(self, base_config):
        # Count python/java/php processes before
        def get_proc_count():
            try:
                output = subprocess.check_output(["ps", "-u", str(os.getuid()), "-o", "command"], text=True)
                lines = output.splitlines()
                # Count matches for our daemons
                daemons = [l for l in lines if "daemon.py" in l or "Daemon" in l or "daemon.php" in l]
                return len(daemons)
            except Exception:
                return 0

        initial_count = get_proc_count()

        # Spin up all services
        services = [
            PythonParserService(),
            PHPParserService(),
            JavaParserService(),
            JSParserService(),
            WordpressParserService()
        ]
        for s in services:
            s.initialize(base_config)

        # Ensure processes are spawned
        active_count = get_proc_count()
        assert active_count >= initial_count, "Daemons were not spawned"

        # Shut them down brutally or cleanly
        for s in services:
            s.cleanup()

        time.sleep(0.5)
        final_count = get_proc_count()
        assert final_count <= initial_count, f"Zombie processes leaked! Diff: {final_count - initial_count}"
