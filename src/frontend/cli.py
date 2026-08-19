"""
Module Finder v2 - Rich CLI Interface
Provides a highly interactive, validated, and visually stunning console interface.
"""
import os
import json
import threading
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from utils.logo import show_logo
from utils.helpers import get_timestring
from src.backend.core.config import load_config
from src.backend.core.orchestrator import run_pipeline
from src.backend.core.reporter import generate_report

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
    """Parses grouped JSON output and displays a beautiful Rich summary Table."""
    if not stats or not os.path.exists(stats["path"]):
        return
        
    try:
        with open(stats["path"], "r") as r:
            report_data = json.load(r)
        
        table = Table(title="[bold green]Dependency Scan Report[/bold green]", show_header=True, header_style="bold green")
        table.add_column("Category", style="cyan")
        table.add_column("Unique Dependencies", style="white", justify="right")
        
        category_names = {
            "js_files": "JavaScript AST Imports", 
            "js_map_files": "JS Source Map Dependencies", 
            "package_json_files": "package.json Manifests",
            "package_lock_files": "package-lock.json Manifests", 
            "source_files": "HTML/Junk JS Source Imports",
            "php_packages": "PHP AST & Composer Packages",
            "python_packages": "Python AST & Requirements",
            "java_packages": "Java AST & Maven Dependencies",
            "wp_core": "WordPress Core Version",
            "wp_plugins": "WordPress Plugins",
            "wp_themes": "WordPress Themes"
        }
        
        for key, val in report_data.items():
            if val:
                unique_deps = len({item["dependency"] for item in val if item["dependency"]})
                table.add_row(category_names.get(key, key), str(unique_deps))
                
        table.add_section()
        table.add_row("[bold yellow]Total Extracted Entries[/bold yellow]", str(stats["total"]), style="bold yellow")
        
        console.print("\n")
        console.print(table)
        console.print(f"\n[bold green][✓][/bold green] Results compiled and saved to: [underline]{stats['path']}[/underline]\n")
    except Exception as e:
        console.print(f"[bold red][x][/bold red] Error displaying report summary: {e}")

def main():
    show_logo()
    config = load_config()

    scan_name = Prompt.ask("\n[bold green]▸[/bold green] Enter folder name (e.g. target1) [cyan][Enter for output root][/cyan]", default="").strip()

    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    base_output_dir = os.path.join(project_root, "output")

    if scan_name:
        # Sanitize scan_name: strip path separators and relative path components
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
        console.print("[yellow][!] Hint: If you are running inside Docker, make sure you created the 'output' folder on the host first by running: [bold]mkdir -p output[/bold] on your host machine.[/yellow]\n")
        return
    result_file = os.path.join(output_dir, "scan_result.jsonl")

    # Mode Selection Panel
    mode_table = Table(show_header=True, header_style="bold green", box=None)
    mode_table.add_column("Option", style="bold yellow", justify="center", width=8)
    mode_table.add_column("Mode Name", style="bold white", width=20)
    mode_table.add_column("Description", style="dim white")
    
    mode_table.add_row("1", "Domain Scan", "Enum subdomains -> test alive -> crawl -> parse AST")
    mode_table.add_row("2", "Alive Subdomains", "Crawl alive subdomains file -> parse AST")
    mode_table.add_row("3", "Direct Paths", "Skip recon: directly parse URLs listed in a text file")
    mode_table.add_row("4", "Domain List", "Sequential full scans for a list of target domains")

    console.print(Panel(mode_table, title="[bold green]Operational Mode Selection[/bold green]", expand=False))
    
    n = Prompt.ask("[bold green]▸[/bold green] Enter operational mode choice", choices=["1", "2", "3", "4"], default="1")

    # Prompt for enabled AST/manifest services to support selective scanning
    enabled_input = Prompt.ask(
        "[bold green]▸[/bold green] Enter enabled parsers comma-separated (js,php,python,java,wp) [cyan][Enter for all][/cyan]", 
        default=""
    ).strip()
    if enabled_input:
        config.setdefault("extractor", {})["enabled_services"] = [p.strip().lower() for p in enabled_input.split(",") if p.strip()]

    ts = get_timestring()

    def on_phase(msg):
        # Print phase transitions clearly in a colored border block
        console.print(f"\n[bold green]───[/bold green] [bold white]{msg}[/bold white] " + "─" * (60 - len(msg)))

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
            if counts["src"] > 0:  _rich_tasks["src"]  = _progress.add_task("[white]Parsing Source Files...",      total=counts["src"])
            if counts["php"] > 0:  _rich_tasks["php"]  = _progress.add_task("[blue]Parsing PHP (AST & composer)...",   total=counts["php"])
            if counts["python"] > 0: _rich_tasks["python"] = _progress.add_task("[yellow]Parsing Python (AST & reqs)...", total=counts["python"])
            if counts["java"] > 0: _rich_tasks["java"] = _progress.add_task("[orange3]Parsing Java (AST & maven)...",  total=counts["java"])
            if counts["wp"] > 0:   _rich_tasks["wp"]   = _progress.add_task("[bright_cyan]Parsing WordPress (AST & plugin)...", total=counts["wp"])

        def on_parsing_progress(task_type, advance):
            if task_type == "map_total":
                if "map" not in _rich_tasks:
                    _rich_tasks["map"] = _progress.add_task("[magenta]Parsing JS Maps...", total=0)
                _progress.update(_rich_tasks["map"], total=_progress.tasks[_rich_tasks["map"]].total + advance)
            elif task_type in _rich_tasks:
                _progress.update(_rich_tasks[task_type], advance=advance)

        def on_parsing_error(err):
            _progress.console.print(f"[bold red][x][/bold red] {err}")

        def on_interrupt():
            _progress.console.print(f"\n[bold yellow][!][/bold yellow] [yellow]Ctrl+C detected! Skipping Phase...[/yellow]")

        callbacks = {
            "on_phase": on_phase,
            "on_parsing_start": on_parsing_start,
            "on_parsing_progress": on_parsing_progress,
            "on_parsing_error": on_parsing_error,
            "on_interrupt": on_interrupt,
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

if __name__ == "__main__":
    main()
