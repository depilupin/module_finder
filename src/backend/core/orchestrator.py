import os
import threading
import queue
import concurrent.futures
from src.backend.core.registry import ServiceRegistry
from src.backend.core.failure_tracker import FailureTracker
from src.backend.core.discovery_budget import DiscoveryBudget
from src.backend.core.reporter import initialize_private_jsonl
from src.backend.services.recon.checker import find_root_files
from utils.patterns import (
    is_js_file, is_package_json, is_package_lock_json, is_js_map, is_har_file,
    is_php_manifest, is_python_manifest,
    is_java_manifest, is_wp_manifest,
    is_python_source, is_php_source, is_java_source, is_static_asset, url_path,
)
from utils import target_guard
from utils.logger import get_logger

# Import to trigger registration
import src.backend.services.recon.service
import src.backend.services.js_parser.service
import src.backend.services.php_parser.service
import src.backend.services.python_parser.service
import src.backend.services.java_parser.service
import src.backend.services.wordpress_parser.service

log = get_logger()

# Parser key (as used in config "enabled_services") -> ServiceRegistry name
PARSER_SERVICES = {
    "js": "js_parser",
    "php": "php_parser",
    "python": "python_parser",
    "java": "java_parser",
    "wp": "wordpress_parser",
}

_NON_SOURCE_SEGMENTS = ("/blog/", "/article/", "/post/", "/docs/", "/news/", "/author/", "/category/", "/tag/")

# Fixed phase keys, in pipeline order. "recon" and "crawl" only run in mode "1"
# (domain); "crawl" and "root_files" also run in mode "2" (alive_hosts); mode "3"
# (urls) runs only "parsing", "registry" and "report". Callers (the CLI, the API
# worker) map these keys to their own human-readable labels.
ALL_PHASES = ["recon", "crawl", "root_files", "parsing", "registry", "report"]
PHASE_LABELS = {
    "recon": "Phase 1: Reconnaissance (subdomain enumeration)",
    "crawl": "Phase 2: Crawling for paths",
    "root_files": "Phase 3: Root File Discovery",
    "parsing": "Phase 4: Parallel AST Parsing & Manifest Extraction",
    "registry": "Phase 5: Registry Enrichment (isPublic verification)",
    "report": "Generating report",
}


class ReconFailed(RuntimeError):
    """Reconnaissance produced nothing to work with (no live hosts / no crawled paths)."""


def phases_for_mode(mode: str) -> list[str]:
    """The subset of ALL_PHASES that *mode* ("1"/"2"/"3") actually runs."""
    if mode == "1":
        return list(ALL_PHASES)
    if mode == "2":
        return [p for p in ALL_PHASES if p != "recon"]
    return [p for p in ALL_PHASES if p not in ("recon", "crawl", "root_files")]


def classify_url(url):
    """Return (category, parser_key) for a discovered URL, or (None, None) to skip it."""
    if is_package_lock_json(url): return "lock", "js"
    if is_package_json(url):      return "pkg", "js"
    if is_js_map(url):            return "map", "js"
    if is_har_file(url):          return "har", "js"
    if is_js_file(url):           return "js", "js"
    if is_wp_manifest(url):       return "wp", "wp"
    if is_python_source(url) or is_python_manifest(url): return "python", "python"
    if is_php_source(url) or is_php_manifest(url):       return "php", "php"
    if is_java_source(url) or is_java_manifest(url):     return "java", "java"
    if is_static_asset(url):
        return None, None
    # Discard non-source editorial/content/blog URLs from the inline-script pipeline
    if any(seg in url_path(url).lower() for seg in _NON_SOURCE_SEGMENTS):
        return None, None
    return "src", "js"


def run_pipeline(mode, target_domain, path_to_target_file, ts, result_file, output_dir, config, callbacks=None, budget=None):
    if callbacks is None:
        callbacks = {}
    if budget is None:
        limits = config.get("limits", {})
        budget = DiscoveryBudget(max_hosts=limits.get("max_hosts"), max_files=limits.get("max_files"))

    on_phase = callbacks.get("on_phase", lambda key: None)
    on_count = callbacks.get("on_count", lambda **kwargs: None)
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
    for key, service_name in PARSER_SERVICES.items():
        if key in enabled:
            srv_class = ServiceRegistry.get_service(service_name)
            if srv_class:
                parsers[key] = srv_class()
                parsers[key].initialize(config)
            else:
                log.warning(f"Parser service '{service_name}' is not registered; '{key}' URLs will be skipped.")

    file_lock = threading.Lock()
    tmp_dir = os.path.join(output_dir, "tmp")
    os.makedirs(tmp_dir, exist_ok=True)

    alive_file = os.path.join(tmp_dir, f"alive{ts}.txt")
    paths_file = os.path.join(tmp_dir, f"paths{ts}.txt")
    # Only files the pipeline itself created may be deleted on exit. In mode 2
    # recon hands back the user's own alive-subdomains file, which must survive.
    temp_files = {alive_file, paths_file}

    try:
        if mode == "3":
            if path_to_target_file and os.path.exists(path_to_target_file):
                with open(path_to_target_file, 'r') as p, open(paths_file, 'a') as f:
                    f.write(p.read())
            else:
                log.error("Target URL file not found.")
                return
        else:
            recon_result = recon.execute({
                "mode": mode,
                "target": target_domain if mode == "1" else path_to_target_file,
                "alive_file": alive_file,
                "paths_file": paths_file,
                "on_phase": on_phase,
                "on_count": on_count,
                "budget": budget,
            })

            if not recon_result.get("success"):
                raise ReconFailed("reconnaissance found nothing reachable (no live hosts or no crawled paths)")

            alive_file = recon_result.get("alive_file") or alive_file
            paths_file = recon_result.get("paths_file") or paths_file

        if alive_file and os.path.exists(alive_file) and mode != "3":
            on_phase("root_files")
            # Checker appends all found root manifests to paths_file
            find_root_files(alive_file, paths_file, config, on_count=on_count)

        if paths_file and os.path.exists(paths_file):
            on_phase("parsing")
            _run_parsing_phase(
                paths_file, result_file, parsers, file_lock, config,
                on_parsing_start, on_parsing_progress, on_parsing_error,
                on_interrupt, failure_tracker, budget, on_count,
            )

        # Phase 5: Registry Enrichment — verify isPublic for each dependency
        if os.path.exists(result_file):
            enrichment_enabled = config.get("enrichment", {}).get("enabled", True)
            if enrichment_enabled:
                on_phase("registry")
                from src.backend.core.registry_resolver import RegistryResolver
                on_enrichment_progress = callbacks.get("on_enrichment_progress", lambda done, total: None)
                on_finding = callbacks.get("on_finding", lambda risk, entry_count: None)
                resolver = RegistryResolver(output_dir, config)
                try:
                    resolver.enrich(result_file, on_progress=on_enrichment_progress, on_finding=on_finding)
                except KeyboardInterrupt:
                    log.warning("Registry enrichment interrupted — partial results preserved.")
                except Exception as e:
                    log.error(f"Registry enrichment failed: {e}")

        on_phase("report")

    finally:
        failure_path = os.path.join(output_dir, "failures.jsonl")
        try:
            failure_count = failure_tracker.write_jsonl(failure_path)
            if failure_count:
                log.warning(f"Recorded {failure_count} parser failure(s) in {failure_path}")
        except OSError as e:
            log.error(f"Failed to write parser failure log {failure_path}: {e}")
        for svc in [recon, *parsers.values()]:
            try:
                svc.cleanup()
            except Exception as e:
                log.warning(f"Service cleanup failed: {e}")
        for f in temp_files:
            if f and os.path.exists(f):
                try:
                    os.remove(f)
                except OSError as e:
                    log.warning(f"Failed to delete temporary file {f}: {e}")

def _dedupe_key(url):
    """URL identity for de-duplication: ignore fragments and trailing slashes."""
    return url.split("#", 1)[0].rstrip("/")


def _run_parsing_phase(path_file, result_file, parsers, file_lock, config, on_start, on_progress, on_error,
                       on_interrupt, failure_tracker=None, budget=None, on_count=None):
    on_count = on_count or (lambda **kwargs: None)
    lines_data = []  # list of (url, sub_type, service_key)
    counts = {"lock": 0, "pkg": 0, "map": 0, "har": 0, "js": 0, "src": 0, "php": 0, "python": 0, "java": 0, "wp": 0}
    # Shared across static and dynamically discovered URLs so the same resource
    # (e.g. a vendor .map referenced by many bundles) is downloaded only once.
    seen_urls = set()
    seen_lock = threading.Lock()
    blocked = 0
    with open(path_file, 'r', encoding="utf-8", errors="replace") as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            key = _dedupe_key(url)
            if key in seen_urls:
                continue

            cat, srv = classify_url(url)
            if cat is None or srv not in parsers:
                continue

            if not target_guard.is_allowed(url):
                blocked += 1
                on_count(blocked=blocked)
                continue
            if budget is not None and not budget.allow_file():
                continue  # size/time cap reached — on_count(truncated=...) via budget.snapshot()

            seen_urls.add(key)
            counts[cat] += 1
            lines_data.append((url, cat, srv))

    MAX_WORKERS = config.get("extractor", {}).get("max_workers", 50)
    on_start(counts)
    if budget is not None:
        snap = budget.snapshot()
        if snap["truncated"] or snap["partial"]:
            on_count(**snap)

    dynamic_tasks_queue = queue.Queue()

    def _submit(url, cat, srv, speculative=False):
        payload = {
            "type": cat, "url": url,
            "result_file": result_file, "file_lock": file_lock,
            "dynamic_tasks_queue": dynamic_tasks_queue,
        }
        # Speculative URLs (guessed hidden source maps) are expected to 404 often;
        # keep them out of the failure log so it only lists real problems.
        tracker = None if speculative else failure_tracker
        future = executor.submit(_execute_tracked_parser, parsers[srv], payload, tracker)
        future.cat = cat
        future.url = url
        return future

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)
    interrupted = False
    active_futures = set()
    try:
        MAX_QUEUE = MAX_WORKERS * 2

        line_iter = iter(lines_data)
        generator_exhausted = False

        while not generator_exhausted or active_futures or not dynamic_tasks_queue.empty():
            # Drain dynamically discovered URLs first (source maps and same-origin
            # JS chunks found by the JS parser; both go to the JS parser).
            while not dynamic_tasks_queue.empty() and len(active_futures) < MAX_QUEUE:
                try:
                    item = dynamic_tasks_queue.get_nowait()
                except queue.Empty:
                    break
                if isinstance(item, dict):
                    dyn_url, dyn_cat, speculative = item.get("url"), item.get("cat", "map"), item.get("speculative", False)
                else:
                    dyn_url, dyn_cat, speculative = item, "map", False
                if "js" not in parsers or not dyn_url or dyn_cat not in ("map", "js"):
                    continue
                key = _dedupe_key(dyn_url)
                with seen_lock:
                    if key in seen_urls:
                        continue
                    if not target_guard.is_allowed(dyn_url):
                        blocked += 1
                        on_count(blocked=blocked)
                        continue
                    if budget is not None and not budget.allow_file():
                        continue
                    seen_urls.add(key)
                active_futures.add(_submit(dyn_url, dyn_cat, "js", speculative))
                on_progress(f"{dyn_cat}_total", 1)

            while len(active_futures) < MAX_QUEUE and not generator_exhausted:
                try:
                    url, cat, srv = next(line_iter)
                except StopIteration:
                    generator_exhausted = True
                    break
                active_futures.add(_submit(url, cat, srv))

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
        interrupted = True
        on_interrupt()
    finally:
        # Never block on stuck workers, but drop everything that has not started.
        executor.shutdown(wait=False, cancel_futures=True)

    if budget is not None:
        snap = budget.snapshot()
        if snap["truncated"] or snap["partial"]:
            on_count(**snap)

    if interrupted:
        # Let in-flight workers finish (or hit their own timeouts) before later
        # phases read/rewrite the result file and parser daemons are torn down.
        # A second Ctrl+C aborts the wait immediately.
        try:
            concurrent.futures.wait(active_futures, timeout=_INTERRUPT_GRACE_SECONDS)
        except KeyboardInterrupt:
            log.warning("Second Ctrl+C — abandoning in-flight parser tasks.")
            raise


_INTERRUPT_GRACE_SECONDS = 30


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
