import os
from utils.color import Color, error, print_header, print_footer, highlight
from utils.logo import show_logo
from utils.helpers import get_timestring
from src.backend.core.config import load_config
from src.backend.core.orchestrator import run_pipeline
from src.backend.core.reporter import generate_report
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

def main():
    show_logo()
    config = load_config()

    scan_name = input(f"\n {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter folder name (e.g. target1):{Color.RESET} ").strip()
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    base_output_dir = os.path.join(project_root, "output")
    output_dir = os.path.join(base_output_dir, scan_name)
    os.makedirs(output_dir, exist_ok=True)
    result_file = os.path.join(output_dir, "scan_result.jsonl")

    print(print_header("Operational Mode Selection"))
    print(f"  {Color.GRAY}[1]{Color.RESET} {Color.WHITE}Domain{Color.RESET}           {Color.DIM}(Full pipeline scan){Color.RESET}")
    print(f"  {Color.GRAY}[2]{Color.RESET} {Color.WHITE}Alive Subdomains{Color.RESET} {Color.DIM}(Skip subdomain enum){Color.RESET}")
    print(f"  {Color.GRAY}[3]{Color.RESET} {Color.WHITE}Paths{Color.RESET}            {Color.DIM}(Direct file parsing){Color.RESET}")
    print(f"  {Color.GRAY}[4]{Color.RESET} {Color.WHITE}Domain List{Color.RESET}      {Color.DIM}(Sequential full scan){Color.RESET}")
    print(print_footer())
    n = input(f" {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter your choice (1/2/3/4):{Color.RESET} ").strip()

    ts = get_timestring()

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn()
    )
    rich_tasks = {}

    def on_phase(msg):
        print(print_header(msg))

    def on_parsing_start(counts):
        progress.start()
        if counts["lock"] > 0: rich_tasks["lock"] = progress.add_task("[green]Parsing package-lock.json...", total=counts["lock"])
        if counts["pkg"] > 0: rich_tasks["pkg"] = progress.add_task("[green]Parsing package.json...", total=counts["pkg"])
        if counts["map"] > 0: rich_tasks["map"] = progress.add_task("[magenta]Parsing JS Maps...", total=counts["map"])
        if counts["js"] > 0: rich_tasks["js"] = progress.add_task("[cyan]Parsing JS Bundles...", total=counts["js"])
        if counts["src"] > 0: rich_tasks["src"] = progress.add_task("[white]Parsing Source Files...", total=counts["src"])

    def on_parsing_progress(task_type, advance):
        if task_type == "map_total":
            if "map" not in rich_tasks:
                rich_tasks["map"] = progress.add_task("[magenta]Parsing JS Maps...", total=0)
            progress.update(rich_tasks["map"], total=progress.tasks[rich_tasks["map"]].total + advance)
        elif task_type in rich_tasks:
            progress.update(rich_tasks[task_type], advance=advance)

    def on_parsing_error(err):
        progress.console.print(f"[bold red][x][/bold red] {err}")

    def on_interrupt():
        progress.console.print(f"\n[bold yellow][!][/bold yellow] [yellow]Ctrl+C detected! Skipping Phase...[/yellow]")

    callbacks = {
        "on_phase": on_phase,
        "on_parsing_start": on_parsing_start,
        "on_parsing_progress": on_parsing_progress,
        "on_parsing_error": on_parsing_error,
        "on_interrupt": on_interrupt
    }

    try:
        if n == "4":
            list_path = input(f"\n {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter path to domains list:{Color.RESET} ").strip()
            with open(list_path, "r") as f:
                domains = [line.strip() for line in f if line.strip()]
            for d in domains:
                print(print_header(f"Scanning Domain: {d}"))
                safe_d = d.replace("://", "_").replace("/", "_")
                domain_dir = os.path.join(output_dir, safe_d)
                os.makedirs(domain_dir, exist_ok=True)
                domain_result_file = os.path.join(domain_dir, "scan_result.jsonl")
                
                run_pipeline("1", d, None, ts, domain_result_file, domain_dir, config, callbacks)
                progress.stop()
                stats = generate_report(domain_dir, domain_result_file)
                if stats:
                    print(print_header("Scan Complete"))
                    print(f"  {Color.BOLD}Total Extracted : {highlight(str(stats['total']))}{Color.RESET}")
                    print(f"  {Color.BOLD}Saved To        : {highlight(stats['path'])}{Color.RESET}")
                    print(print_footer())
        elif n in ["1", "2", "3"]:
            target_domain = None
            path_to_target = None
            if n == "1":
                target_domain = input(f"\n {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter target domain:{Color.RESET} ").strip()
            elif n == "2":
                path_to_target = input(f"\n {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter path of alive subdomains file:{Color.RESET} ").strip()
            elif n == "3":
                path_to_target = input(f"\n {Color.GREEN}▸{Color.RESET} {Color.BOLD}Enter path of target URLs file:{Color.RESET} ").strip()
            
            run_pipeline(n, target_domain, path_to_target, ts, result_file, output_dir, config, callbacks)
            progress.stop()
            stats = generate_report(output_dir, result_file)
            if stats:
                print(print_header("Scan Complete"))
                print(f"  {Color.BOLD}Total Extracted : {highlight(str(stats['total']))}{Color.RESET}")
                print(f"  {Color.BOLD}Saved To        : {highlight(stats['path'])}{Color.RESET}")
                print(print_footer())
        else:
            print(error("Invalid choice"))
    except KeyboardInterrupt:
        print("\n" + error("Scan interrupted by user."))
    except Exception as e:
        print("\n" + error(f"Fatal error: {e}"))
    finally:
        progress.stop()

if __name__ == "__main__":
    main()
