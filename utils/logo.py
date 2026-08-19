"""
Module Finder v2 - Logo, Version, and Technical Capabilities Dashboard
"""
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

def show_logo():
    """
    Displays a sleek ASCII logo and a complete capabilities matrix for the engine.
    """
    banner_ascii = r"""
[bold green]
  __  __  ___  ___  _   _ _     _____     _____ ___ _   _ ___  _____ ___ 
 |  \/  |/ _ \|   \| | | | |   |  ___|   |  ___|_ _| \ | |   \|  ___| _ \
 | |\/| | (_) | |) | |_| | |___|  __|    |  __| | ||  \| | |) |  ___|   /
 |_|  |_|\___/|___/ \___/|_____|_____|   |_|   |___|_|\__|___/|_____|_|_|[/bold green] [bold yellow]v2.5 (Enterprise Edition)[/bold yellow]
"""

    # Capabilities Table
    cap_table = Table(title="[bold white]Capabilities & Target Matrix[/bold white]", show_header=True, header_style="bold green")
    cap_table.add_column("Language/Target", style="cyan", width=18)
    cap_table.add_column("Native AST Parser (Hot Daemons)", style="yellow", width=32)
    cap_table.add_column("Supported Manifests & File Types", style="white", width=34)

    cap_table.add_row(
        "JavaScript / Node", 
        "Meriyah ES6 parser (node)", 
        "package.json, package-lock.json, .js (ESM/CJS), .js.map, inline HTML script tags"
    )
    cap_table.add_row(
        "PHP", 
        "nikic/php-parser daemon (PHP)", 
        "composer.json, composer.lock, .php (namespaces, use, require, include)"
    )
    cap_table.add_row(
        "Python", 
        "LibCST concrete tree parser (py)", 
        "requirements.txt, pyproject.toml, Pipfile, Pipfile.lock, .py (imports, futures)"
    )
    cap_table.add_row(
        "Java", 
        "javaparser engine daemon (java)", 
        "pom.xml (Maven), build.gradle / .kts, .java (annotations, imports)"
    )
    cap_table.add_row(
        "WordPress", 
        "RegEx & WP-Specific routing", 
        "wp-includes/version.php (Core), plugin readme.txt, theme style.css"
    )

    # Core System Stats Panel
    sys_details = (
        "[bold green]▸ Core Engine[/bold green]    : Asynchronous IPC Process Pool (Python, Node.js, PHP, Java)\n"
        "[bold green]▸ Concurrency[/bold green]    : Multi-Threaded Workers • Zero-Disk Memory Buffering\n"
        "[bold green]▸ Chaos Shield[/bold green]   : Auto-Recovering Daemons • Stack Overflow / Segfault Protection\n"
        "[bold green]▸ Recon Pipeline[/bold green] : subfinder ──> httpx-toolkit ──> katana crawler"
    )

    console.print(banner_ascii)
    console.print(Panel(sys_details, title="[bold green]Engine Architecture & Safety Shell[/bold green]", expand=False))
    console.print(cap_table)
    console.print("[dim]Confidential & Proprietary. Licensed for internal enterprise security audits.[/dim]\n")

# Convenient aliases
print_logo = show_logo
display_banner = show_logo

if __name__ == "__main__":
    show_logo()
