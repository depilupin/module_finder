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
    is_js_file, is_package_json, is_package_lock_json, is_extra_js_manifest,
    is_js_map, is_har_file,
    is_php_manifest, is_python_manifest,
    is_java_manifest, is_wp_manifest, is_ecosystem_manifest,
    is_python_source, is_php_source, is_java_source, is_static_asset, url_path,
    sanitize_discovered_url, content_hashed_chunk_key, route_template_key,
)
from utils.fast_io import fast_mkstemp
from utils import target_guard
from utils.logger import get_logger

# Import to trigger registration
import src.backend.services.recon.service
import src.backend.services.js_parser.service
import src.backend.services.php_parser.service
import src.backend.services.python_parser.service
import src.backend.services.java_parser.service
import src.backend.services.wordpress_parser.service
import src.backend.services.ecosystem_parser.service

log = get_logger()

# Parser key (as used in config "enabled_services") -> ServiceRegistry name
PARSER_SERVICES = {
    "js": "js_parser",
    "php": "php_parser",
    "python": "python_parser",
    "java": "java_parser",
    "wp": "wordpress_parser",
    "ecosystem": "ecosystem_parser",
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
    if is_extra_js_manifest(url): return "js_manifest", "js"
    if is_js_map(url):            return "map", "js"
    if is_har_file(url):          return "har", "js"
    if is_js_file(url):           return "js", "js"
    if is_wp_manifest(url):       return "wp", "wp"
    if is_ecosystem_manifest(url): return "ecosystem", "ecosystem"
    if is_python_source(url) or is_python_manifest(url): return "python", "python"
    if is_php_source(url) or is_php_manifest(url):       return "php", "php"
    if is_java_source(url) or is_java_manifest(url):     return "java", "java"
    if is_static_asset(url):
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
    failure_path = os.path.join(output_dir, "failures.jsonl")
    failure_tracker = FailureTracker(stream_path=failure_path)
    initialize_private_jsonl(output_dir)

    # Determine enabled services from config. Parsers are initialized lazily in
    # Phase 4 only when at least one URL for that language is queued — avoiding
    # spawning idle Node/PHP/Java daemons during Recon or on single-language targets.
    enabled = config.get("extractor", {}).get("enabled_services", ["js", "php", "python", "java", "wp", "ecosystem"])
    if isinstance(enabled, str):
        if enabled.lower() == "all":
            enabled = ["js", "php", "python", "java", "wp", "ecosystem"]
        else:
            enabled = [s.strip().lower() for s in enabled.split(",") if s.strip()]

    enabled_parser_classes = {}
    for key, service_name in PARSER_SERVICES.items():
        if key in enabled:
            srv_class = ServiceRegistry.get_service(service_name)
            if srv_class:
                enabled_parser_classes[key] = srv_class
            else:
                log.warning(f"Parser service '{service_name}' is not registered; '{key}' URLs will be skipped.")

    parsers = {}

    def _get_or_init_parser(key):
        if key in parsers:
            return parsers[key]
        srv_class = enabled_parser_classes.get(key)
        if srv_class is None:
            return None
        log.info(f"[Phase 4] Lazily initializing parser service: '{key}' ({srv_class.__name__})")
        svc = srv_class()
        svc.initialize(config)
        parsers[key] = svc
        return svc

    file_lock = threading.Lock()
    tmp_dir = os.path.join(output_dir, "tmp")
    os.makedirs(tmp_dir, exist_ok=True)

    alive_file = os.path.join(tmp_dir, f"alive{ts}.txt")
    paths_file = os.path.join(tmp_dir, f"paths{ts}.txt")
    # Only files the pipeline itself created may be deleted on exit. In mode 2
    # recon hands back the user's own alive-subdomains file, which must survive.
    temp_files = {alive_file, paths_file}

    try:
        root_files_done = False
        if mode == "3":
            if path_to_target_file and os.path.exists(path_to_target_file):
                with open(path_to_target_file, 'r', encoding="utf-8", errors="replace") as p, \
                        open(paths_file, 'a', encoding="utf-8") as f:
                    for line in p:
                        f.write(line)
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
                "parallel_root_files": True,
            })

            if not recon_result.get("success"):
                raise ReconFailed("reconnaissance found nothing reachable (no live hosts or no crawled paths)")

            alive_file = recon_result.get("alive_file") or alive_file
            paths_file = recon_result.get("paths_file") or paths_file
            root_files_done = bool(recon_result.get("root_files_done", False))

        if alive_file and os.path.exists(alive_file) and mode != "3" and not root_files_done:
            on_phase("root_files")
            # Checker appends all found root manifests to paths_file
            find_root_files(alive_file, paths_file, config, on_count=on_count)

        if paths_file and os.path.exists(paths_file):
            on_phase("parsing")
            _run_parsing_phase(
                paths_file, result_file, enabled_parser_classes, file_lock, config,
                on_parsing_start, on_parsing_progress, on_parsing_error,
                on_interrupt, failure_tracker, budget, on_count,
                parser_getter=_get_or_init_parser,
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
    """URL identity for de-duplication: ignore fragments, trailing slashes, and localized
    duplicates of identical content-hashed Next.js/Webpack static chunks."""
    chunk_key = content_hashed_chunk_key(url)
    if chunk_key:
        return chunk_key
    base = url.split("#", 1)[0].rstrip("/")
    # Strip cache-busting query strings on static JS/map assets
    if is_js_file(base) or is_js_map(base):
        base = base.split("?", 1)[0]
    return base


_MANIFEST_CATS = {"lock", "pkg", "js_manifest", "ecosystem", "php", "python", "java", "wp", "har"}


def _run_parsing_phase(path_file, result_file, parsers, file_lock, config, on_start, on_progress, on_error,
                       on_interrupt, failure_tracker=None, budget=None, on_count=None, parser_getter=None):
    import collections
    import tempfile
    from utils.disk_set import DiskSet

    on_count = on_count or (lambda **kwargs: None)
    counts = {
        "lock": 0, "pkg": 0, "js_manifest": 0, "map": 0, "har": 0, "js": 0, "src": 0,
        "php": 0, "python": 0, "java": 0, "wp": 0, "ecosystem": 0,
    }
    # Disk-backed dedup set + priority-split disk task queues keep RAM O(1) even on 500k+ URLs
    # while ensuring manifests and JS bundles are always parsed BEFORE HTML `src` pages.
    seen_urls = DiskSet()
    seen_lock = threading.Lock()
    blocked = 0
    needed_services = set()
    route_counts = collections.Counter()
    editorial_counts = collections.Counter()
    max_per_route = int(config.get("extractor", {}).get("max_src_per_route_template", 10))
    max_per_editorial = int(config.get("extractor", {}).get("max_src_per_editorial_section", 3))

    tier_paths = []
    tier_files = []
    for tier_idx in range(3):
        fd, tpath = fast_mkstemp(prefix=f"mf_tasks_p{tier_idx}_", suffix=".tsv")
        os.close(fd)
        tier_paths.append(tpath)

    try:
        # First pass (fast, no DNS): collect unique candidate hostnames and pre-warm DNS
        # concurrently across 50 threads so dead external hosts never stall pre-scan sequentially.
        candidate_hosts = set()
        with open(path_file, 'r', encoding="utf-8", errors="replace", buffering=65536) as f:
            for line in f:
                url = sanitize_discovered_url(line)
                if url and "://" in url:
                    host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
                    if host:
                        candidate_hosts.add(host)
        if candidate_hosts:
            target_guard.prewarm_dns(candidate_hosts, max_workers=50)

        tier_files = [open(tp, 'w', encoding="utf-8", buffering=65536) for tp in tier_paths]
        with open(path_file, 'r', encoding="utf-8", errors="replace", buffering=65536) as f:
            for line in f:
                url = sanitize_discovered_url(line)
                if not url:
                    continue
                key = _dedupe_key(url)
                if key in seen_urls:
                    continue

                cat, srv = classify_url(url)
                if cat is None or srv not in parsers:
                    continue

                # Out-of-scope third-party HTML pages (e.g. youtube.com, wikipedia.org)
                # are never crawled as `src`, while external JS bundles/maps are allowed.
                if cat == "src" and not target_guard.is_in_crawl_scope(url):
                    continue

                if cat == "src":
                    low_path = url_path(url).lower()
                    matched_ed = next((seg for seg in _NON_SOURCE_SEGMENTS if seg in low_path), None)
                    if matched_ed is not None:
                        ed_host = url.split("://", 1)[1].split("/", 1)[0].lower() if "://" in url else ""
                        if editorial_counts[(ed_host, matched_ed)] >= max_per_editorial:
                            continue
                        editorial_counts[(ed_host, matched_ed)] += 1
                    tmpl = route_template_key(url)
                    if tmpl is not None:
                        if route_counts[tmpl] >= max_per_route:
                            continue
                        route_counts[tmpl] += 1

                if not target_guard.is_allowed(url):
                    blocked += 1
                    on_count(blocked=blocked)
                    continue
                if budget is not None and not budget.allow_file():
                    continue  # size/time cap reached — on_count(truncated=...) via budget.snapshot()

                seen_urls.add(key)
                counts[cat] += 1
                needed_services.add(srv)
                tier = 0 if cat in _MANIFEST_CATS else (1 if cat in ("js", "map") else 2)
                tier_files[tier].write(f"{cat}\t{srv}\t{url}\n")

        for tf in tier_files:
            tf.close()
        tier_files = []

        total_queued = sum(counts.values())
        active_cats = {k: v for k, v in counts.items() if v > 0}
        log.info(
            f"[Phase 4] Queued {total_queued} URL(s) for parsing: {active_cats} "
            f"(blocked/out-of-scope skipped: {blocked})"
        )

        # Lazily initialize only the parsers that actually have queued URLs.
        resolved_parsers = {}
        if parser_getter is not None:
            for srv in sorted(needed_services):
                instance = parser_getter(srv)
                if instance is not None:
                    resolved_parsers[srv] = instance
        else:
            resolved_parsers = parsers

        MAX_WORKERS = config.get("extractor", {}).get("max_workers", 50)
        on_start(counts)
        if budget is not None:
            snap = budget.snapshot()
            if snap["truncated"] or snap["partial"]:
                on_count(**snap)

        dynamic_tasks_queue = queue.Queue()
        speculative_map_queue = queue.Queue()

        import time as _time
        max_task_seconds = max(float(config.get("extractor", {}).get("max_task_seconds", 300) or 300), 60.0)

        def _submit(url, cat, srv, speculative=False):
            parser_instance = resolved_parsers.get(srv)
            if parser_instance is None and parser_getter is not None:
                parser_instance = parser_getter(srv)
                if parser_instance is not None:
                    resolved_parsers[srv] = parser_instance
            payload = {
                "type": cat, "url": url,
                "result_file": result_file, "file_lock": file_lock,
                "dynamic_tasks_queue": dynamic_tasks_queue,
            }
            # Speculative URLs (guessed hidden source maps) are expected to 404 often;
            # keep them out of the failure log so it only lists real problems.
            tracker = None if speculative else failure_tracker
            exec_state = [None]  # populated when a worker actually begins running this task
            future = executor.submit(_execute_tracked_parser, parser_instance, payload, tracker, exec_state)
            future.cat = cat
            future.url = url
            future.exec_state = exec_state
            return future

        def _iter_queued_tasks():
            for tp in tier_paths:
                with open(tp, 'r', encoding="utf-8", errors="replace") as qf:
                    for raw in qf:
                        parts = raw.rstrip("\n").split("\t", 2)
                        if len(parts) == 3:
                            yield parts[2], parts[0], parts[1]

        def _try_accept_dynamic(item):
            nonlocal blocked, dyn_added
            if isinstance(item, dict):
                dyn_url, dyn_cat, speculative = item.get("url"), item.get("cat", "map"), item.get("speculative", False)
            else:
                dyn_url, dyn_cat, speculative = item, "map", False
            dyn_url = sanitize_discovered_url(dyn_url)
            if "js" not in parsers or not dyn_url or dyn_cat not in ("map", "js"):
                return False
            key = _dedupe_key(dyn_url)
            with seen_lock:
                if key in seen_urls:
                    return False
                if not target_guard.is_allowed(dyn_url):
                    blocked += 1
                    on_count(blocked=blocked)
                    return False
                if budget is not None and not budget.allow_file():
                    return False
                seen_urls.add(key)
            dyn_added += 1
            if not speculative or dyn_added <= 15 or dyn_added % 50 == 0:
                log.debug(
                    f"[Phase 4] Dynamic {dyn_cat} discovery #{dyn_added} "
                    f"({'speculative' if speculative else 'explicit'}): {dyn_url}"
                )
            active_futures.add(_submit(dyn_url, dyn_cat, "js", speculative))
            on_progress(f"{dyn_cat}_total", 1)
            return True

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)
        interrupted = False
        active_futures = set()
        try:
            MAX_QUEUE = MAX_WORKERS * 2

            line_iter = _iter_queued_tasks()
            generator_exhausted = False
            parsed_done = 0
            dyn_added = 0

            while not generator_exhausted or active_futures or not dynamic_tasks_queue.empty() or not speculative_map_queue.empty():
                if budget is not None and budget.stopped():
                    log.warning("[Phase 4] Scan deadline reached — finishing with results parsed so far.")
                    if active_futures:
                        concurrent.futures.wait(active_futures, timeout=15.0)
                    break

                # 1. Drain explicit discoveries (real <script src>, explicit sourceMappingURL,
                #    Next.js/Webpack chunk maps) immediately; defer speculative `.js.map` guesses
                #    to `speculative_map_queue` so they never starve real manifests or JS files.
                while not dynamic_tasks_queue.empty() and len(active_futures) < MAX_QUEUE:
                    try:
                        item = dynamic_tasks_queue.get_nowait()
                    except queue.Empty:
                        break
                    if isinstance(item, dict) and item.get("speculative") and item.get("cat", "map") == "map":
                        speculative_map_queue.put(item)
                        continue
                    _try_accept_dynamic(item)

                # 2. Fill remaining worker slots from priority-sorted queued tasks (manifests -> js/map -> src)
                while len(active_futures) < MAX_QUEUE and not generator_exhausted:
                    try:
                        url, cat, srv = next(line_iter)
                    except StopIteration:
                        generator_exhausted = True
                        break
                    active_futures.add(_submit(url, cat, srv))

                # 3. Drain speculative `.js.map` probes when spare capacity exists or main queue is done
                while not speculative_map_queue.empty() and len(active_futures) < MAX_QUEUE:
                    try:
                        item = speculative_map_queue.get_nowait()
                    except queue.Empty:
                        break
                    _try_accept_dynamic(item)

                if active_futures:
                    done, active_futures = concurrent.futures.wait(
                        active_futures, return_when=concurrent.futures.FIRST_COMPLETED, timeout=1.0
                    )
                    for future in done:
                        parsed_done += 1
                        on_progress(future.cat, 1)
                        total_target = total_queued + dyn_added
                        if parsed_done % 100 == 0 or parsed_done == total_target:
                            log.info(f"[Phase 4] Parsing progress: {parsed_done}/{total_target} files processed")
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

                    # Guard against a single stuck worker blocking Phase 4 indefinitely
                    # (e.g. hung glibc DNS, tarpit, or runaway parse). Only measure time
                    # once a worker thread actually started executing the task (never queue wait).
                    if active_futures:
                        now_mono = _time.monotonic()
                        timed_out = []
                        for f in active_futures:
                            st = getattr(f, "exec_state", None)
                            run_started = st[0] if st else None
                            if run_started is not None and (now_mono - run_started) > max_task_seconds:
                                timed_out.append(f)
                        for stale in timed_out:
                            active_futures.discard(stale)
                            stale.cancel()
                            parsed_done += 1
                            on_progress(stale.cat, 1)
                            on_error(f"Task exceeded {max_task_seconds:.0f}s ceiling: {stale.url}")
                            log.warning(
                                f"[Phase 4] Abandoning hung parser task after {max_task_seconds:.0f}s: {stale.url}"
                            )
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
    finally:
        for tf in tier_files:
            try:
                tf.close()
            except Exception:
                pass
        seen_urls.close()
        for tp in tier_paths:
            if os.path.exists(tp):
                try:
                    os.unlink(tp)
                except OSError:
                    pass


_INTERRUPT_GRACE_SECONDS = 30


def _execute_tracked_parser(parser, payload, failure_tracker, exec_state=None):
    import time as _time
    if exec_state is not None:
        exec_state[0] = _time.monotonic()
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
