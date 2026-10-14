import os
import threading
import queue
import concurrent.futures
import time
from src.backend.core.registry import ServiceRegistry
from src.backend.core.failure_tracker import FailureTracker
from src.backend.core.reporter import initialize_private_jsonl
from src.backend.services.recon.checker import find_root_files
from utils.patterns import (
    is_js_file, is_package_json, is_package_lock_json, is_js_map, is_har_file,
    is_php_manifest, is_python_manifest,
    is_java_manifest, is_wp_manifest
)
from utils.logger import get_logger

# Import to trigger registration
import src.backend.services.recon.service
import src.backend.services.js_parser.service
import src.backend.services.php_parser.service
import src.backend.services.python_parser.service
import src.backend.services.java_parser.service
import src.backend.services.wordpress_parser.service

log = get_logger()

def run_pipeline(mode, target_domain, path_to_target_file, ts, result_file, output_dir, config, callbacks=None):
    if callbacks is None:
        callbacks = {}

    on_phase = callbacks.get("on_phase", lambda msg: None)
    on_parsing_start = callbacks.get("on_parsing_start", lambda counts: None)
    on_parsing_progress = callbacks.get("on_parsing_progress", lambda task_type, advance: None)
    on_parsing_error = callbacks.get("on_parsing_error", lambda err: None)
    on_interrupt = callbacks.get("on_interrupt", lambda: None)

    recon = ServiceRegistry.get_service("recon")()
    recon.initialize(config)
    failure_tracker = FailureTracker()
    initialize_private_jsonl(output_dir)

    # Determine enabled services from config
    enabled = config.get("extractor", {}).get("enabled_services", ["js", "php", "python", "java", "wp"])
    if isinstance(enabled, str):
        if enabled.lower() == "all":
            enabled = ["js", "php", "python", "java", "wp"]
        else:
            enabled = [s.strip().lower() for s in enabled.split(",") if s.strip()]

    # Initialize only enabled backend parsers
    parsers = {}
    for key in ["js", "php", "python", "java", "wp"]:
        if key in enabled:
            srv_class = ServiceRegistry.get_service(f"{key}_parser")
            if srv_class:
                parsers[key] = srv_class()
                parsers[key].initialize(config)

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
            # Checker appends all found root manifests to paths_file
            find_root_files(alive_file, paths_file, config)

        if paths_file and os.path.exists(paths_file):
            on_phase("Phase 4: Parallel AST Parsing & Manifest Extraction")
            _run_parsing_phase(
                paths_file, result_file, parsers, file_lock, config,
                on_parsing_start, on_parsing_progress, on_parsing_error,
                on_interrupt, failure_tracker,
            )

        # Phase 5: Registry Enrichment — verify isPublic for each dependency
        if os.path.exists(result_file):
            enrichment_enabled = config.get("enrichment", {}).get("enabled", True)
            if enrichment_enabled:
                on_phase("Phase 5: Registry Enrichment (isPublic verification)")
                from src.backend.core.registry_resolver import RegistryResolver
                on_enrichment_progress = callbacks.get("on_enrichment_progress", lambda done, total: None)
                resolver = RegistryResolver(output_dir, config)
                try:
                    resolver.enrich(result_file, on_progress=on_enrichment_progress)
                except KeyboardInterrupt:
                    log.warning("Registry enrichment interrupted — partial results preserved.")
                except Exception as e:
                    log.error(f"Registry enrichment failed: {e}")

    finally:
        failure_path = os.path.join(output_dir, "failures.jsonl")
        try:
            failure_count = failure_tracker.write_jsonl(failure_path)
            if failure_count:
                log.warning(f"Recorded {failure_count} parser failure(s) in {failure_path}")
        except OSError as e:
            log.error(f"Failed to write parser failure log {failure_path}: {e}")
        recon.cleanup()
        for p in parsers.values():
            p.cleanup()
        for f in [alive_file, paths_file]:
            if os.path.exists(f):
                try:
                    os.remove(f)
                except OSError as e:
                    log.warning(f"Failed to delete temporary file {f}: {e}")

def _run_parsing_phase(path_file, result_file, parsers, file_lock, config, on_start, on_progress, on_error, on_interrupt, failure_tracker=None):
    lines_data = []  # list of (url, sub_type, service_key)
    counts = {"lock": 0, "pkg": 0, "map": 0, "js": 0, "src": 0, "php": 0, "python": 0, "java": 0, "wp": 0}
    with open(path_file, 'r') as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
                
            cat, srv = None, None
            if is_package_lock_json(url): cat, srv = "lock", "js"
            elif is_package_json(url):    cat, srv = "pkg", "js"
            elif is_js_map(url):          cat, srv = "map", "js"
            elif is_har_file(url):        cat, srv = "har", "js"
            elif is_js_file(url):         cat, srv = "js", "js"
            elif is_wp_manifest(url):     cat, srv = "wp", "wp"
            elif url.endswith(".py") or is_python_manifest(url): cat, srv = "python", "python"
            elif url.endswith(".php") or is_php_manifest(url): cat, srv = "php", "php"
            elif url.endswith(".java") or is_java_manifest(url): cat, srv = "java", "java"
            else:
                # Discard non-source editorial/content/blog URLs from the source JS pipeline
                path_lower = url.lower().split("?")[0]
                if any(seg in path_lower for seg in ("/blog/", "/article/", "/post/", "/docs/", "/news/", "/author/", "/category/")):
                    continue
                cat, srv = "src", "js"

            
            if srv not in parsers:
                continue

            counts[cat] += 1
            lines_data.append((url, cat, srv))

    MAX_WORKERS = config.get("extractor", {}).get("max_workers", 50)
    on_start(counts)

    dynamic_tasks_queue = queue.Queue()

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)
    try:
        active_futures = set()
        MAX_QUEUE = MAX_WORKERS * 2

        line_iter = iter(lines_data)
        generator_exhausted = False
        last_interrupt = 0

        while not generator_exhausted or active_futures or not dynamic_tasks_queue.empty():
            try:
                # Drain dynamically discovered map URLs first (they go to JS parser)
                while not dynamic_tasks_queue.empty() and len(active_futures) < MAX_QUEUE:
                    try:
                        map_url = dynamic_tasks_queue.get_nowait()
                    except queue.Empty:
                        break
                    if "js" not in parsers:
                        continue
                    payload = {
                        "type": "map", "url": map_url,
                        "result_file": result_file, "file_lock": file_lock,
                        "dynamic_tasks_queue": dynamic_tasks_queue
                    }
                    future = executor.submit(
                        _execute_tracked_parser, parsers["js"], payload, failure_tracker
                    )
                    future.cat = "map"
                    future.url = map_url
                    active_futures.add(future)
                    on_progress("map_total", 1)

                while len(active_futures) < MAX_QUEUE and not generator_exhausted:
                    try:
                        url, cat, srv = next(line_iter)
                        payload = {
                            "type": cat, "url": url,
                            "result_file": result_file, "file_lock": file_lock,
                            "dynamic_tasks_queue": dynamic_tasks_queue
                        }
                        future = executor.submit(
                            _execute_tracked_parser, parsers[srv], payload, failure_tracker
                        )
                        future.cat = cat
                        future.url = url
                        active_futures.add(future)
                    except StopIteration:
                        generator_exhausted = True

                if active_futures:
                    done, active_futures = concurrent.futures.wait(
                        active_futures, return_when=concurrent.futures.FIRST_COMPLETED, timeout=1.0
                    )
                    for future in done:
                        on_progress(future.cat, 1)
                        try:
                            res = future.result()
                            if isinstance(res, dict) and not res.get("success"):
                                on_error(res.get("error", "Unknown error"))
                                log.warning(
                                    f"Parser failed for {future.url}: "
                                    f"{res.get('error', 'Unknown error')}"
                                )
                        except Exception as e:
                            log.error(f"Error processing {future.url}: {e}")
                            on_error(f"Error processing file: {e}")
            except KeyboardInterrupt:
                now = time.time()
                if now - last_interrupt < 2.0:
                    raise
                last_interrupt = now
                on_interrupt()
                break
    finally:
        # BUG-21 FIX: Prevents the ThreadPoolExecutor from blocking the main thread
        # if the user presses Ctrl+C while workers are stuck or waiting for NetGuard.
        executor.shutdown(wait=False, cancel_futures=True)


def _execute_tracked_parser(parser, payload, failure_tracker):
    url = payload.get("url", "unknown")
    if failure_tracker is None:
        return parser.execute(payload)
    with failure_tracker.capture(url):
        try:
            result = parser.execute(payload)
        except Exception as e:
            failure_tracker.record_parse(url, success=False, error=e)
            raise
        success = not isinstance(result, dict) or result.get("success", True)
        error = result.get("error") if isinstance(result, dict) else None
        failure_tracker.record_parse(url, success=success, error=error)
        return result
