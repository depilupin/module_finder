"""
Module Finder v2 - Logo, Version, and Tool Usage Display
"""

def show_logo():
    """
    Displays a sleek, minimalistic ASCII logo and concise usage summary for Module Finder v2.
    """
    # ANSI Escape Codes
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    

    # Colors
    CYAN = "\033[36m"
    BRIGHT_CYAN = "\033[96m"
    GREEN = "\033[92m"
    DARK_GREEN = "\033[32m"
    BRIGHT_BLUE = "\033[94m"
    GRAY = "\033[90m"
    WHITE = "\033[97m"
    YELLOW = "\033[93m"

    banner = fr"""{GREEN}
  __  __  ___  ___  _   _ _     _____     _____ ___ _   _ ___  _____ ___ 
 |  \/  |/ _ \|   \| | | | |   |  ___|   |  ___|_ _| \ | |   \|  ___| _ \
 | |\/| | (_) | |) | |_| | |___|  __|    |  __| | ||  \| | |) |  ___|   /
 |_|  |_|\___/|___/ \___/|_____|_____|   |_|   |___|_|\__|___/|_____|_|_\{RESET}  {YELLOW}v2.5 (Enterprise Edition){RESET}

{DARK_GREEN} ───[ {GREEN}{BOLD}MODULE FINDER{RESET} {GRAY}|{RESET} {DARK_GREEN}Automated Recon & Dependency Framework{RESET}{DARK_GREEN} ]───────────────────────────────{RESET}
  {BOLD}⚡ Advanced Client-Side Dependency Extraction & Zero-Disk I/O Engine{RESET}
{DARK_GREEN} ────────────────────────────────────────────────────────────────────────────────────────{RESET}
  {GREEN}▸ Core Architecture{RESET} : {WHITE}Python 3.x ↔ Node.js V8 Daemons{RESET} {DIM}(Asynchronous IPC Pipeline){RESET}
  {GREEN}▸ Concurrency Model{RESET} : {WHITE}Thread Pool Execution{RESET} {GRAY}•{RESET} {WHITE}Hot Daemon Pooling{RESET} {GRAY}•{RESET} {WHITE}Thread-Safe Task Queues{RESET}
  {GREEN}▸ Data Processing{RESET}   : {WHITE}Lossless Base64 Chunking{RESET} {GRAY}•{RESET} {WHITE}100% Zero-Disk Temporary Storage{RESET}
  {GREEN}▸ Output Database{RESET}   : {WHITE}Atomic JSONL Writing{RESET} {GRAY}•{RESET} {WHITE}Aggregated Output Matrix{RESET}
  {GREEN}▸ Recon Toolchain{RESET}   : {BRIGHT_BLUE}subfinder{RESET} {GRAY}•{RESET} {BRIGHT_BLUE}httpx-toolkit{RESET} {GRAY}•{RESET} {BRIGHT_BLUE}katana{RESET} {DIM}(Live Dynamic Progress Tracking){RESET}
{DARK_GREEN} ────────────────────────────────────────────────────────────────────────────────────────{RESET}
  {GREEN}▸ Operational Modes:{RESET}
    {GRAY}[1]{RESET} {WHITE}Full Target{RESET}   : {DIM}Domain ──> Subdomains ──> Crawl ──> Parse{RESET}
    {GRAY}[2]{RESET} {WHITE}Live Hosts{RESET}    : {DIM}Alive File ──> Crawl ──> Parse{RESET}
    {GRAY}[3]{RESET} {WHITE}Direct Parse{RESET}  : {DIM}Paths File ──> Parse{RESET}
    {GRAY}[4]{RESET} {WHITE}Domain List{RESET}   : {DIM}Domains List ──> Sequential Scan{RESET}
{DARK_GREEN} ────────────────────────────────────────────────────────────────────────────────────────{RESET}
  {DIM}Proprietary and Confidential. Official Product of {RESET}{BOLD}{WHITE}Thread Security™{RESET}{DIM}.{RESET}
  {DIM}Licensed for internal enterprise usage. Reverse engineering or unauthorized distribution{RESET}
  {DIM}is strictly prohibited under the Intellectual Property Agreement (Section 4).{RESET}
{DARK_GREEN} ────────────────────────────────────────────────────────────────────────────────────────{RESET}
"""
    print(banner)

# Convenient aliases for function calls
print_logo = show_logo
display_banner = show_logo

if __name__ == "__main__":
    show_logo()
