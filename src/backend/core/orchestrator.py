import os
import threading
import queue
import concurrent.futures
import time
from src.backend.core.registry import ServiceRegistry
from src.backend.services.js_parser.parsers.checker import file_checker
from src.backend.services.js_parser.parsers.json_map_parser import (
    extract_dependencies_from_package_json,
    extract_dependencies_from_package_lock_json
)
from utils.patterns import is_js_file, is_package_json, is_package_lock_json, is_js_map
from utils.logger import get_logger

# Import to trigger registration
import src.backend.services.recon.service
import src.backend.services.js_parser.service

log = get_logger()

def run_pipeline(mode, target_domain, path_to_target_file, ts, result_file, output_dir, config, callbacks=None):
    if callbacks is None:
        callbacks = {}
        
    on_phase = callbacks.get("on_phase", lambda msg: None)
    on_parsing_start = callbacks.get("on_parsing_start", lambda counts: None)
    on_parsing_progress = callbacks.get("on_parsing_progress", lambda task_type, advance: None)
    on_parsing_error = callbacks.get("on_parsing_error", lambda err: None)
    on_interrupt = callbacks.get("on_interrupt", lambda: None)

    recon_service_class = ServiceRegistry.get_service("recon")
    js_parser_class = ServiceRegistry.get_service("js_parser")

    recon = recon_service_class()
    recon.initialize(config)
    
    js_parser = js_parser_class()
    js_parser.initialize(config)

    file_lock = threading.Lock()
    tmp_dir = os.path.join(output_dir, "tmp")
    os.makedirs(tmp_dir, exist_ok=True)
    
    alive_file = os.path.join(tmp_dir, f"alive{ts}.txt")
    paths_file = os.path.join(tmp_dir, f"paths{ts}.txt")

    try:
        if mode == "3":
            if path_to_target_file and os.path.exists(path_to_target_file):
                with open(path_to_target_file, 'r') as p, open(paths_file, 'a') as f:
                    f.write(p.read())
            else:
                log.error("Target URL file not found.")
                return
        else:
            on_phase("Phase 1 & 2: Reconnaissance")
            recon_result = recon.execute({
                "mode": mode,
                "target": target_domain if mode == "1" else path_to_target_file,
                "alive_file": alive_file,
                "paths_file": paths_file
            })

            if not recon_result.get("success"):
                return

            alive_file = recon_result.get("alive_file")
            paths_file = recon_result.get("paths_file")

        if alive_file and os.path.exists(alive_file) and mode != "3":
            on_phase("Phase 3: Root File Discovery")
            def wrap_pkg_json(url, out): extract_dependencies_from_package_json(url, out, None, file_lock)
            def wrap_pkg_lock(url, out): extract_dependencies_from_package_lock_json(url, out, None, file_lock)
            
            file_checker(alive_file, result_file, {
                "package.json": wrap_pkg_json,
                "package-lock.json": wrap_pkg_lock,
            })

        if paths_file and os.path.exists(paths_file):
            on_phase("Phase 4: Parallel AST Parsing")
            _run_parsing_phase(paths_file, result_file, js_parser, file_lock, config, on_parsing_start, on_parsing_progress, on_parsing_error, on_interrupt)
            
    finally:
        recon.cleanup()
        js_parser.cleanup()
        for f in [alive_file, paths_file]:
            if os.path.exists(f):
                try:
                    os.remove(f)
                except OSError as e:
                    log.warning(f"Failed to delete temporary file {f}: {e}")

def _run_parsing_phase(path_file, result_file, js_parser, file_lock, config, on_start, on_progress, on_error, on_interrupt):
    counts = {"lock": 0, "pkg": 0, "map": 0, "js": 0, "src": 0}
    with open(path_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line: continue
            if is_package_lock_json(line): counts["lock"] += 1
            elif is_package_json(line): counts["pkg"] += 1
            elif is_js_map(line): counts["map"] += 1
            elif is_js_file(line): counts["js"] += 1
            else: counts["src"] += 1

    MAX_WORKERS = config.get("extractor", {}).get("max_workers", 50)
    on_start(counts)

    dynamic_tasks_queue = queue.Queue()
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        active_futures = set()
        MAX_QUEUE = MAX_WORKERS * 2
        
        with open(path_file, 'r') as f:
            def line_generator():
                for line in f:
                    l = line.strip()
                    if l: yield l
            
            line_gen = line_generator()
            generator_exhausted = False
            last_interrupt = 0
            
            while not generator_exhausted or active_futures or not dynamic_tasks_queue.empty():
                try:
                    while not dynamic_tasks_queue.empty() and len(active_futures) < MAX_QUEUE:
                        try:
                            map_url = dynamic_tasks_queue.get_nowait()
                        except queue.Empty:
                            break
                        payload = {
                            "type": "map", "url": map_url,
                            "result_file": result_file, "file_lock": file_lock,
                            "dynamic_tasks_queue": dynamic_tasks_queue
                        }
                        future = executor.submit(js_parser.execute, payload)
                        future.cat = "map"
                        active_futures.add(future)
                        on_progress("map_total", 1)

                    while len(active_futures) < MAX_QUEUE and not generator_exhausted:
                        try:
                            line = next(line_gen)
                            cat = ""
                            if is_package_lock_json(line): cat = "lock"
                            elif is_package_json(line): cat = "pkg"
                            elif is_js_map(line): cat = "map"
                            elif is_js_file(line): cat = "js"
                            else: cat = "src"
                            
                            payload = {
                                "type": cat, "url": line,
                                "result_file": result_file, "file_lock": file_lock,
                                "dynamic_tasks_queue": dynamic_tasks_queue
                            }
                            future = executor.submit(js_parser.execute, payload)
                            future.cat = cat
                            active_futures.add(future)
                        except StopIteration:
                            generator_exhausted = True
                            
                    if active_futures:
                        done, active_futures = concurrent.futures.wait(active_futures, return_when=concurrent.futures.FIRST_COMPLETED, timeout=1.0)
                        for future in done:
                            on_progress(future.cat, 1)
                            try:
                                res = future.result()
                                if isinstance(res, dict) and not res.get("success"):
                                    on_error(res.get("error", "Unknown error"))
                            except Exception as e:
                                on_error(f"Error processing file: {e}")
                except KeyboardInterrupt:
                    now = time.time()
                    if now - last_interrupt < 2.0:
                        raise
                    last_interrupt = now
                    on_interrupt()
                    break
