import os
import threading
from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.services.recon.enumeration import (
    find_alive_subdomains,
    enumerate_paths,
    enumerate_historical_urls,
)
from src.backend.services.recon.checker import find_root_files
from utils import target_guard
from utils.logger import get_logger

log = get_logger()


class ReconService(BaseService):
    def initialize(self, config: dict):
        self.config = config

    def execute(self, payload: dict) -> dict:
        mode = payload.get("mode")
        target = payload.get("target")
        alive_file = payload.get("alive_file")
        paths_file = payload.get("paths_file")
        on_phase = payload.get("on_phase") or (lambda key: None)
        on_count = payload.get("on_count") or (lambda **kwargs: None)
        budget = payload.get("budget")
        on_url = payload.get("on_url")
        run_root_in_parallel = bool(payload.get("parallel_root_files", False))

        write_lock = threading.Lock()

        if mode == "1":
            on_phase("recon")
            target_guard.set_allowed_scope(roots=[target])
            # Create paths_file upfront and launch `gau` at t=0 alongside Phase 1
            # (`gau` only needs the root domain string — no need to wait for subfinder/httpx!).
            os.makedirs(os.path.dirname(paths_file) or ".", exist_ok=True)
            with open(paths_file, "w", encoding="utf-8"):
                pass

            gau_added = [0]
            gau_stop = threading.Event()
            gau_max_sec = int(self.config.get("recon", {}).get("gau_timeout_minutes", 45)) * 60 + 30

            def _run_gau_t0():
                try:
                    gau_added[0] = enumerate_historical_urls(
                        target, paths_file, self.config, on_count=None,
                        budget=budget, write_lock=write_lock, on_url=on_url, stop_event=gau_stop,
                    )
                except Exception as e:
                    log.debug(f"[Phase 1/2] Early gau thread error: {e}")

            gau_thread = threading.Thread(target=_run_gau_t0, name="gau-t0", daemon=True)
            gau_thread.start()

            c1 = find_alive_subdomains(target, alive_file, self.config, on_count=on_count, budget=budget)
            if c1 == 0:
                gau_stop.set()
                gau_thread.join(timeout=10)
                log.error("No subdomains found. WAF blocked or invalid target?")
                return {"success": False}

            on_phase("crawl")
            root_thread = None
            root_stop = threading.Event()
            if run_root_in_parallel and alive_file and os.path.exists(alive_file):
                def _run_root_parallel():
                    try:
                        find_root_files(
                            alive_file, paths_file, self.config,
                            on_count=on_count, write_lock=write_lock, on_url=on_url, stop_event=root_stop,
                        )
                    except Exception as e:
                        log.warning(f"[Phase 3] Parallel root-file discovery error: {e}")

                root_thread = threading.Thread(target=_run_root_parallel, name="root-files-parallel", daemon=True)
                root_thread.start()

            c2 = enumerate_paths(
                alive_file, paths_file, self.config, on_count=on_count, budget=budget,
                domain=target, write_lock=write_lock, on_url=on_url, run_gau=False,
            )
            gau_thread.join(timeout=gau_max_sec)
            if gau_thread.is_alive():
                log.warning(f"[Phase 2] gau exceeded {gau_max_sec}s join cap; signalling termination.")
                gau_stop.set()
                gau_thread.join(timeout=10)
            if root_thread is not None:
                root_max_sec = max(3600, int(float(self.config.get("httpx", {}).get("timeout_hours", 6)) * 3600) + 60)
                root_thread.join(timeout=root_max_sec)
                if root_thread.is_alive():
                    log.warning(f"[Phase 3] Parallel root-file discovery exceeded {root_max_sec}s cap; stopping.")
                    root_stop.set()
                    root_thread.join(timeout=10)

            total_paths = c2 + gau_added[0]
            on_count(files_found=total_paths)
            if total_paths == 0:
                log.warning("No paths found by Katana/gau; continuing with root-file discovery.")
            return {
                "success": True,
                "alive_file": alive_file,
                "paths_file": paths_file,
                "root_files_done": bool(root_thread is not None),
            }

        elif mode == "2":
            on_phase("crawl")
            os.makedirs(os.path.dirname(paths_file) or ".", exist_ok=True)
            with open(paths_file, "w", encoding="utf-8"):
                pass
            root_thread = None
            root_stop = threading.Event()
            if run_root_in_parallel and target and os.path.exists(target):
                def _run_root_m2():
                    try:
                        find_root_files(
                            target, paths_file, self.config,
                            on_count=on_count, write_lock=write_lock, on_url=on_url, stop_event=root_stop,
                        )
                    except Exception as e:
                        log.warning(f"[Phase 3] Parallel root-file discovery error: {e}")

                root_thread = threading.Thread(target=_run_root_m2, name="root-files-parallel", daemon=True)
                root_thread.start()

            c2 = enumerate_paths(
                target, paths_file, self.config, on_count=on_count, budget=budget,
                write_lock=write_lock, on_url=on_url, run_gau=False,
            )
            if root_thread is not None:
                root_max_sec = max(3600, int(float(self.config.get("httpx", {}).get("timeout_hours", 6)) * 3600) + 60)
                root_thread.join(timeout=root_max_sec)
                if root_thread.is_alive():
                    log.warning(f"[Phase 3] Parallel root-file discovery exceeded {root_max_sec}s cap; stopping.")
                    root_stop.set()
                    root_thread.join(timeout=10)
            if c2 == 0:
                log.warning("No paths found by Katana; continuing with root-file discovery.")
            return {
                "success": True,
                "alive_file": target,
                "paths_file": paths_file,
                "root_files_done": bool(root_thread is not None),
            }

        return {"success": False}

    def cleanup(self):
        pass

ServiceRegistry.register("recon", ReconService)
