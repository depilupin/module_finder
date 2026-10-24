"""
Module Finder v2.5 - Rich CLI Interface
Provides a highly interactive, validated, and visually stunning console interface
with executive KPI dashboards, dependency confusion triage alerts, and OSV correlation tables.
"""
import os
import json
import threading
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.columns import Columns
from rich.rule import Rule
from rich.text import Text
from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from utils.logo import show_logo
from utils.helpers import get_timestring
from utils.net_guard import net_guard
from utils.fetcher import enable_local_files
from src.backend.core.orchestrator import PHASE_LABELS
from src.backend.core.config import load_config
from src.backend.core.orchestrator import run_pipeline
from src.backend.core.reporter import generate_report
from src.backend.core.risk import (
    TAKEOVER_CLASSES, SCOPED_PRIVATE_CLAIMED_ORG, SCOPED_PRIVATE_UNCLAIMED_ORG, UNCLAIMED_PUBLIC,
    is_private_finding,
)

console = Console()

IS_DOCKER = os.path.exists('/.dockerenv')

def prompt_file_path(prompt_text):
    """Prompts for a file path. If inside Docker, prints a hint about volume mounting.
    Validates file existence to prevent downstream runtime crashes.
    """
    while True:
        if IS_DOCKER:
            console.print("\n[yellow][!] Hint: Place the file inside your host 'output/' folder and enter: /app/output/your_filename.txt[/yellow]")
        path = Prompt.ask(prompt_text).strip()
        if os.path.exists(path) and os.path.isfile(path):
            return path
        console.print(f"[bold red][x] File not found or not a valid file: {path}[/bold red]")

def display_report_table(stats):
    """Parses grouped JSON output and displays an executive KPI summary and security dashboard."""
    if not stats or not os.path.exists(stats["path"]):
        return
        
    try:
        with open(stats["path"], "r") as r:
            report_data = json.load(r)

        category_names = {
            "js_files": "JavaScript AST Imports", 
            "js_map_files": "JS Source Map Dependencies",
            "har_files": "HAR Capture Imports",
            "package_json_files": "package.json Manifests",
            "package_lock_files": "package-lock.json Manifests", 
            "source_files": "HTML/Inline JS Script Imports",
            "php_packages": "PHP AST & Composer Packages",
            "python_packages": "Python AST & Requirements",
            "java_packages": "Java AST & Maven Dependencies",
            "wp_core": "WordPress Core Version",
            "wp_plugins": "WordPress Plugins",
            "wp_themes": "WordPress Themes"
        }

        total_public = 0
        total_private = 0
        total_other = 0
        total_claimed_scope = 0
        total_crit_high = 0
        total_vulns = 0
        all_unique_names = set()
        hijack_risks = []
        vuln_items = []

        table = Table(
            title="[bold green]📦 Component & Manifest Dependency Breakdown[/bold green]",
            show_header=True,
            header_style="bold green",
            box=box.ROUNDED,
            border_style="dim green"
        )
        table.add_column("Category", style="cyan", width=30)
        table.add_column("Unique Deps", style="white", justify="right", width=13)
        table.add_column("Public", style="green", justify="right", width=10)
        table.add_column("Private", style="blue", justify="right", width=10)
        table.add_column("Local/Unverified", style="dim", justify="right", width=16)
        table.add_column("Takeover Risk", style="bold magenta", justify="right", width=14)
        table.add_column("Vulnerabilities", style="bold yellow", justify="right", width=16)

        for key, val in report_data.items():
            if val:
                unique_set = {item["dependency"] for item in val if item.get("dependency")}
                all_unique_names.update(unique_set)
                unique_deps = len(unique_set)
                pub = sum(1 for item in val if item.get("isPublic", True) is True)
                priv = sum(1 for item in val if is_private_finding(item))
                other = len(val) - pub - priv
                takeover = [item for item in val
                            if (item.get("classification") or item.get("confusionRisk")) in TAKEOVER_CLASSES]
                crit_high = len(takeover)
                vuln_count = sum(len(item.get("vulnerabilities", [])) for item in val)

                total_public += pub
                total_private += priv
                total_other += other
                total_claimed_scope += sum(
                    1 for item in val
                    if (item.get("classification") or item.get("confusionRisk")) == SCOPED_PRIVATE_CLAIMED_ORG
                )
                total_crit_high += crit_high
                total_vulns += vuln_count

                # Collect takeover vectors for the dedicated alert table
                hijack_risks.extend(takeover)
                for item in val:
                    for v in item.get("vulnerabilities", []):
                        vuln_items.append((item, v))

                crit_high_str = f"[bold red]{crit_high}[/bold red]" if crit_high > 0 else "[dim green]0[/dim green]"
                vuln_str = f"[bold red]{vuln_count}[/bold red]" if vuln_count > 0 else "[dim green]0[/dim green]"

                table.add_row(category_names.get(key, key), str(unique_deps), str(pub), str(priv), str(other), crit_high_str, vuln_str)
                
        table.add_section()
        crit_high_total_str = f"[bold red]{total_crit_high}[/bold red]" if total_crit_high > 0 else "[green]0[/green]"
        vuln_total_str = f"[bold red]{total_vulns}[/bold red]" if total_vulns > 0 else "[green]0[/green]"
        table.add_row(
            "[bold yellow]Total Extracted Entries[/bold yellow]",
            str(len(all_unique_names)),
            f"[bold green]{total_public}[/bold green]",
            f"[bold blue]{total_private}[/bold blue]",
            f"[dim]{total_other}[/dim]",
            crit_high_total_str,
            vuln_total_str,
            style="bold yellow"
        )

        # ── Executive KPI Cards ──────────────────────────────────────────
        total_entries = stats.get("total", len(all_unique_names))
        pub_pct = f"{(total_public / max(total_entries, 1)) * 100:.1f}%"
        priv_pct = f"{(total_private / max(total_entries, 1)) * 100:.1f}%"

        card1 = Panel(f"[bold cyan]{len(all_unique_names)}[/bold cyan]\n[dim]Total Unique[/dim]", title="[bold]Dependencies[/bold]", border_style="cyan")
        card2 = Panel(f"[bold green]{total_public}[/bold green]\n[dim]{pub_pct} of total[/dim]", title="[bold]Public[/bold]", border_style="green")
        card3 = Panel(f"[bold blue]{total_private}[/bold blue]\n[dim]{priv_pct} of total[/dim]", title="[bold]Private / Scoped[/bold]", border_style="blue")
        
        hijack_style = "bold red" if total_crit_high > 0 else "dim green"
        card4 = Panel(f"[{hijack_style}]{total_crit_high}[/{hijack_style}]\n[dim]Takeover Vectors[/dim]", title="[bold]Hijack Risks[/bold]", border_style="red" if total_crit_high > 0 else "dim")

        vuln_style = "bold yellow" if total_vulns > 0 else "dim green"
        card5 = Panel(f"[{vuln_style}]{total_vulns}[/{vuln_style}]\n[dim]OSV Correlated[/dim]", title="[bold]Known CVEs[/bold]", border_style="yellow" if total_vulns > 0 else "dim")

        console.print("\n")
        console.rule("[bold green]Executive Scan Summary[/bold green]", style="green")
        console.print(Columns([card1, card2, card3, card4, card5], equal=True))
        console.print("\n")
        console.print(table)

        # ── Dedicated Dependency Confusion Takeover Alert Table ──────────
        if hijack_risks:
            console.print("\n")
            alert_table = Table(
                title="[bold red]🚨 CRITICAL ALERT: Dependency Confusion Takeover Vectors[/bold red]",
                show_header=True,
                header_style="bold white on red",
                box=box.HEAVY_EDGE,
                border_style="red"
            )
            alert_table.add_column("Package Name", style="bold red", width=30)
            alert_table.add_column("Risk Level", style="bold yellow", width=24)
            alert_table.add_column("Category", style="cyan", width=18)
            alert_table.add_column("Discovered In", style="white", width=42)

            risk_labels = {
                SCOPED_PRIVATE_UNCLAIMED_ORG: "Unclaimed Package + Scope",
                UNCLAIMED_PUBLIC: "Unclaimed Package Name",
            }
            tier_styles = {"CRITICAL": "bold red", "HIGH": "bold magenta"}
            seen_risks = set()
            for item in hijack_risks:
                pkg = item.get("normalizedDependency") or item.get("dependency", "")
                key = (item.get("type"), pkg)
                if key in seen_risks:
                    continue
                seen_risks.add(key)
                risk = item.get("classification") or item.get("confusionRisk", "")
                tier = item.get("riskTier", "HIGH")
                style = tier_styles.get(tier, "yellow")
                risk_label = f"[{style}]{tier}: {risk_labels.get(risk, risk)}[/{style}]"
                alert_table.add_row(pkg, risk_label, item.get("type", "unknown"), item.get("filename", "")[:40])

            console.print(alert_table)
            console.print(
                "[bold red][!] ACTION REQUIRED:[/bold red] The packages above do not exist on the public registry. "
                "Attackers can register these public package names to execute arbitrary code upon installation!\n"
            )
        if total_claimed_scope:
            console.print(
                f"[yellow][!] {total_claimed_scope} private scoped package(s) use a scope that is already claimed on "
                "npm — confirm the scope owner is the target organisation (see private.json).[/yellow]\n"
            )

        # ── Dedicated OSV.dev Correlated Vulnerabilities Table ───────────
        if vuln_items:
            console.print("\n")
            vuln_table = Table(
                title="[bold yellow]🛡️ Known Public Vulnerabilities (OSV.dev Correlation)[/bold yellow]",
                show_header=True,
                header_style="bold black on yellow",
                box=box.ROUNDED,
                border_style="yellow"
            )
            vuln_table.add_column("Package", style="bold cyan", width=25)
            vuln_table.add_column("Version", style="white", width=12)
            vuln_table.add_column("Advisory ID", style="bold yellow", width=20)
            vuln_table.add_column("Summary", style="white", width=55)

            seen_vulns = set()
            for item, v in vuln_items:
                vuln_key = (item.get("dependency"), v.get("id"))
                if vuln_key in seen_vulns:
                    continue
                seen_vulns.add(vuln_key)
                vuln_table.add_row(
                    item.get("dependency", ""),
                    item.get("version", "") or "unspecified",
                    v.get("id", ""),
                    v.get("summary", "")[:53]
                )

            console.print(vuln_table)

        # ── Executive Completion Banner ──────────────────────────────────
        completion_text = (
            f"[bold green]✓ Deliverables Generated Successfully[/bold green]\n"
            f"[white]• Structured JSON Report :[/white] [underline cyan]{stats['path']}[/underline cyan]\n"
            f"[white]• Raw JSONL Stream       :[/white] [underline cyan]{os.path.join(os.path.dirname(stats['path']), 'scan_result.jsonl')}[/underline cyan]\n"
            f"[white]• Private Findings       :[/white] [underline cyan]{stats['private_path']}[/underline cyan]\n"
            f"[white]• Private Interim Stream :[/white] [underline cyan]{stats['private_jsonl_path']}[/underline cyan]\n"
            f"[white]• Recon Assets & Paths   :[/white] [underline cyan]{os.path.dirname(stats['path'])}/[/underline cyan]"
        )
        console.print(Panel(completion_text, title="[bold green]Scan Completed[/bold green]", border_style="green", expand=False))
        console.print("\n")

    except Exception as e:
        console.print(f"[bold red][x][/bold red] Error displaying report summary: {e}")

def main():
    show_logo()
    # Only the interactive CLI may read a local file by "URL" (e.g. a package.json
    # path typed at a prompt). API-driven scans never do — see utils/fetcher.py.
    enable_local_files()
    config = load_config()

    scan_name = Prompt.ask("\n[bold green]▸[/bold green] Enter folder name (e.g. target1) [cyan][Enter for output root][/cyan]", default="").strip()

    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    base_output_dir = os.path.join(project_root, "output")

    if scan_name:
        scan_name = os.path.basename(scan_name.replace("\\", "/").rstrip("/"))
        if not scan_name or scan_name in (".", ".."):
            console.print("[bold red][x][/bold red] Invalid folder name.")
            return
        output_dir = os.path.join(base_output_dir, scan_name)
    else:
        output_dir = base_output_dir

    try:
        os.makedirs(output_dir, exist_ok=True)
    except OSError as e:
        console.print(f"[bold red][x] Error: Cannot create output directory '{output_dir}': {e}[/bold red]")
        console.print("[yellow][!] Hint: If running inside Docker, ensure output folder exists on host: [bold]mkdir -p output[/bold][/yellow]\n")
        return
    result_file = os.path.join(output_dir, "scan_result.jsonl")

    # Mode Selection Panel with rich rounded borders
    mode_table = Table(show_header=True, header_style="bold green", box=box.ROUNDED, border_style="dim green")
    mode_table.add_column("Option", style="bold yellow", justify="center", width=8)
    mode_table.add_column("Workflow Mode", style="bold white", width=22)
    mode_table.add_column("Operational Description", style="dim white")
    
    mode_table.add_row("1", "🌐 Full Domain Scan", "Subfinder enum ──> Alive check (SPA calibrated) ──> Katana crawl ──> AST parsing")
    mode_table.add_row("2", "⚡ Alive Subdomains", "Skip recon: crawl provided alive subdomains file ──> AST parsing")
    mode_table.add_row("3", "🎯 Direct Paths", "Skip recon & crawl: directly parse URLs listed in a text file")
    mode_table.add_row("4", "📁 Domain Batch List", "Sequential full pipeline scans for a list of target root domains")

    console.print(Panel(mode_table, title="[bold green]Operational Workflow Selection[/bold green]", border_style="green", expand=False))
    
    n = Prompt.ask("[bold green]▸[/bold green] Enter operational mode choice", choices=["1", "2", "3", "4"], default="1")

    enabled_input = Prompt.ask(
        "[bold green]▸[/bold green] Enter enabled parsers comma-separated (js,php,python,java,wp) [cyan][Enter for all][/cyan]", 
        default=""
    ).strip()
    if enabled_input:
        config.setdefault("extractor", {})["enabled_services"] = [p.strip().lower() for p in enabled_input.split(",") if p.strip()]

    ts = get_timestring()

    def _on_network_down():
        console.print(
            "\n[bold yellow on black] ⚡ NETWORK SUSPENDED [/bold yellow on black]"
            " [yellow]Internet disconnected — scan safely paused. Waiting for connection...[/yellow]"
        )

    def _on_network_up():
        console.print(
            "\n[bold green on black] ✓ NETWORK RESTORED [/bold green on black]"
            " [green]Connection re-established — resuming pipeline execution.[/green]\n"
        )

    net_guard.start(on_down=_on_network_down, on_up=_on_network_up)

    def on_phase(phase_key):
        label = PHASE_LABELS.get(phase_key, phase_key)
        console.print("\n")
        console.rule(f"[bold green]▶[/bold green] [bold white]{label}[/bold white]", style="green")

    def make_callbacks():
        _progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn()
        )
        _rich_tasks = {}

        def on_parsing_start(counts):
            _progress.start()
            if counts["lock"] > 0: _rich_tasks["lock"] = _progress.add_task("[green]Parsing package-lock.json...", total=counts["lock"])
            if counts["pkg"] > 0:  _rich_tasks["pkg"]  = _progress.add_task("[green]Parsing package.json...",      total=counts["pkg"])
            if counts["map"] > 0:  _rich_tasks["map"]  = _progress.add_task("[magenta]Parsing JS Maps...",         total=counts["map"])
            if counts["js"] > 0:   _rich_tasks["js"]   = _progress.add_task("[cyan]Parsing JS Bundles...",         total=counts["js"])
            if counts["src"] > 0:  _rich_tasks["src"]  = _progress.add_task("[white]Parsing Source Scripts...",    total=counts["src"])
            if counts["php"] > 0:  _rich_tasks["php"]  = _progress.add_task("[blue]Parsing PHP (AST & composer)...",   total=counts["php"])
            if counts["python"] > 0: _rich_tasks["python"] = _progress.add_task("[yellow]Parsing Python (AST & reqs)...", total=counts["python"])
            if counts["java"] > 0: _rich_tasks["java"] = _progress.add_task("[orange3]Parsing Java (AST & maven)...",  total=counts["java"])
            if counts["wp"] > 0:   _rich_tasks["wp"]   = _progress.add_task("[bright_cyan]Parsing WordPress (AST & plugin)...", total=counts["wp"])
            if counts.get("har", 0) > 0: _rich_tasks["har"] = _progress.add_task("[green]Parsing HAR captures...", total=counts["har"])

        def on_parsing_progress(task_type, advance):
            if task_type.endswith("_total"):
                # Dynamically discovered work (source maps, lazily loaded JS chunks)
                cat = task_type[:-len("_total")]
                labels = {"map": "[magenta]Parsing JS Maps...", "js": "[cyan]Parsing JS Bundles..."}
                if cat not in _rich_tasks:
                    _rich_tasks[cat] = _progress.add_task(labels.get(cat, f"Parsing {cat}..."), total=0)
                task = next(t for t in _progress.tasks if t.id == _rich_tasks[cat])
                _progress.update(_rich_tasks[cat], total=(task.total or 0) + advance)
            elif task_type in _rich_tasks:
                _progress.update(_rich_tasks[task_type], advance=advance)

        def on_parsing_error(err):
            _progress.console.print(f"[bold red][x][/bold red] {err}")

        def on_interrupt():
            _progress.console.print(f"\n[bold yellow][!][/bold yellow] [yellow]Ctrl+C detected! Skipping Phase...[/yellow]")

        _enrichment_task = None

        def on_enrichment_progress(done, total):
            nonlocal _enrichment_task
            if total == 0:
                return
            if _enrichment_task is None:
                if not _progress.live.is_started:
                    _progress.start()
                _enrichment_task = _progress.add_task(
                    "[bright_magenta]Verifying packages against registries...", total=total
                )
            else:
                _progress.update(_enrichment_task, completed=done)

        callbacks = {
            "on_phase": on_phase,
            "on_parsing_start": on_parsing_start,
            "on_parsing_progress": on_parsing_progress,
            "on_parsing_error": on_parsing_error,
            "on_interrupt": on_interrupt,
            "on_enrichment_progress": on_enrichment_progress,
        }
        return callbacks, _progress

    active_progress = None
    try:
        if n == "4":
            list_path = prompt_file_path("\n[bold green]▸[/bold green] Enter path to domains list")
            with open(list_path, "r") as f:
                domains = [line.strip() for line in f if line.strip()]
            for d in domains:
                console.print(f"\n[bold yellow]»»»»»»»[/bold yellow] [bold white]Scanning Domain: {d}[/bold white]")
                safe_d = d.replace("://", "_").replace("/", "_")
                domain_dir = os.path.join(output_dir, safe_d)
                os.makedirs(domain_dir, exist_ok=True)
                domain_result_file = os.path.join(domain_dir, "scan_result.jsonl")

                callbacks, progress = make_callbacks()
                active_progress = progress
                run_pipeline("1", d, None, ts, domain_result_file, domain_dir, config, callbacks)
                progress.stop()
                active_progress = None

                stats = generate_report(domain_dir, domain_result_file)
                display_report_table(stats)

        elif n in ["1", "2", "3"]:
            target_domain = None
            path_to_target = None
            if n == "1":
                target_domain = Prompt.ask("\n[bold green]▸[/bold green] Enter target domain")
            elif n == "2":
                path_to_target = prompt_file_path("\n[bold green]▸[/bold green] Enter path of alive subdomains file")
            elif n == "3":
                path_to_target = prompt_file_path("\n[bold green]▸[/bold green] Enter path of target URLs file")

            callbacks, progress = make_callbacks()
            active_progress = progress
            run_pipeline(n, target_domain, path_to_target, ts, result_file, output_dir, config, callbacks)
            progress.stop()
            active_progress = None

            stats = generate_report(output_dir, result_file)
            display_report_table(stats)
        else:
            console.print("[bold red][x] Invalid choice[/bold red]")
    except KeyboardInterrupt:
        console.print("\n[bold red][x] Scan interrupted by user.[/bold red]")
    except Exception as e:
        console.print(f"\n[bold red][x] Fatal error: {e}[/bold red]")
    finally:
        if active_progress is not None:
            active_progress.stop()
        net_guard.stop()

if __name__ == "__main__":
    main()
