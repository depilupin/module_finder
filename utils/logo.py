"""
Module Finder v2.5 - Logo, Version, and Technical Capabilities Dashboard
"""
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.columns import Columns

console = Console()

def show_logo():
    """
    Displays a sleek, high-visibility ASCII banner and capabilities dashboard.
    """
    banner_ascii = r"""[bold green]
  __  __  ___  ___  _   _ _     _____     _____ ___ _   _ ___  _____ ___ 
 |  \/  |/ _ \|   \| | | | |   |  ___|   |  ___|_ _| \ | |   \|  ___| _ \
 | |\/| | (_) | |) | |_| | |___|  __|    |  __| | ||  \| | |) |  ___|   /
 |_|  |_|\___/|___/ \___/|_____|_____|   |_|   |___|_|\__|___/|_____|_|_|[/bold green] [bold yellow]v2.5 (Enterprise Edition)[/bold yellow]
"""

    console.print(banner_ascii)

    # Architecture Overview Panel
    arch_table = Table.grid(padding=(0, 2))
    arch_table.add_column(style="bold green", width=24)
    arch_table.add_column(style="white")

    arch_table.add_row("⚡ Engine Core", "Zero-Disk I/O • Asynchronous IPC Hot Process Pools (Node, PHP, Java, Python)")
    arch_table.add_row("🛡️ Safety Shell", "Chaos Shield Auto-Recovery • 3-Stage NetGuard Cascade • SPA Calibration")
    arch_table.add_row("🎯 Supply Chain Intelligence", "4-Tier Dependency Confusion Triage • OSV.dev CVE Correlation • 7-Day Disk Cache")
    arch_table.add_row("🧹 Quality Shields", "PEP 508 Attribute Filter • Template & AMD Isolator • Next.js Hydration Bypass")

    console.print(Panel(arch_table, title="[bold green]Engine Architecture & Reliability Matrix[/bold green]", border_style="green", expand=False))

    # Capabilities Table
    cap_table = Table(title="[bold white]Language AST & Target Matrix[/bold white]", show_header=True, header_style="bold green", border_style="dim green")
    cap_table.add_column("Target / Ecosystem", style="bold cyan", width=20)
    cap_table.add_column("Parser Engine", style="bold yellow", width=28)
    cap_table.add_column("Supported Artifacts", style="white", width=34)
    cap_table.add_column("Supply Chain Checks", style="magenta", width=22)

    cap_table.add_row(
        "JavaScript / Node", 
        "Meriyah ES6 Daemon", 
        "package.json, lockfile, .js, .map",
        "npm Registry • Org Scope"
    )
    cap_table.add_row(
        "PHP / Composer", 
        "nikic/php-parser Daemon", 
        "composer.json, lockfile, .php AST",
        "Packagist • Vendor Search"
    )
    cap_table.add_row(
        "Python / PyPI", 
        "LibCST Concrete Tree Daemon", 
        "requirements.txt, pyproject, Pipfile",
        "PyPI Canonical Map"
    )
    cap_table.add_row(
        "Java / Maven", 
        "javaparser Engine Daemon", 
        "pom.xml, build.gradle, .java AST",
        "Maven Central Solr (fc:)"
    )
    cap_table.add_row(
        "WordPress Core", 
        "AST & Manifest Router", 
        "version.php, readme.txt, style.css",
        "SVN Version Normalizer"
    )

    console.print(cap_table)
    console.print("[dim]Developed for Thread Security™. Confidential & proprietary enterprise intelligence framework.[/dim]\n")

print_logo = show_logo
display_banner = show_logo

if __name__ == "__main__":
    show_logo()
