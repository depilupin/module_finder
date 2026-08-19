from src.frontend.cli import main

def main_entry():
    """Entry-point registered in pyproject.toml for `uv run module-finder`."""
    main()

if __name__ == "__main__":
    main()
