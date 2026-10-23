# Load .env before any API module reads its settings at import time.
from utils.env import load_env

load_env()
