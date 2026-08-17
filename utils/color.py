import shutil

class Color:
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    DARK_GREEN = '\033[32m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    GRAY = '\033[90m'
    WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'

def info(msg):
    return f"{Color.BLUE}{Color.BOLD}[*]{Color.RESET} {msg}"


def warning(msg):
    return f"{Color.YELLOW}{Color.BOLD}[!]{Color.RESET} {msg}"

def error(msg):
    return f"{Color.RED}{Color.BOLD}[x]{Color.RESET} {msg}"

def highlight(msg):
    return f"{Color.GREEN}{msg}{Color.RESET}"

def print_header(title, width=75):
    """Generates a perfectly aligned section header line."""
    term_width = shutil.get_terminal_size((75, 20)).columns
    actual_width = min(width, term_width)
    padding = actual_width - len(title) - 6
    if padding < 2: padding = 2
    return f"\n{Color.DARK_GREEN} ───[ {Color.GREEN}{Color.BOLD}{title}{Color.RESET}{Color.DARK_GREEN} ]{'─' * padding}{Color.RESET}"

def print_footer(width=75):
    """Generates a perfectly aligned footer line."""
    term_width = shutil.get_terminal_size((75, 20)).columns
    actual_width = min(width, term_width)
    return f"{Color.DARK_GREEN} {'─' * (actual_width + 1)}{Color.RESET}\n"
