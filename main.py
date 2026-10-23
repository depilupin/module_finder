from utils.env import load_env

# Load .env before importing the pipeline: some settings are read at import time.
load_env()

from src.frontend.cli import main  # noqa: E402

def main_entry():
    """Entry-point registered in pyproject.toml for `uv run module-finder`."""
    main()

if __name__ == "__main__":
    main()
