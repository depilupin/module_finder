import logging
import os
import sys
from utils.color import error, warning, info

_LEVEL_NAME = os.environ.get("MODULE_FINDER_LOG_LEVEL", "INFO").strip().upper()
_LEVEL = getattr(logging, _LEVEL_NAME, logging.INFO)


class ColoredFormatter(logging.Formatter):
    def format(self, record):
        ts = self.formatTime(record, "%H:%M:%S")
        prefix = f"[{ts}] [pid={record.process}] [{record.name}] "
        msg = f"{prefix}{record.getMessage()}"
        if record.exc_info:
            msg = f"{msg}\n{self.formatException(record.exc_info)}"
        if record.levelno >= logging.ERROR:
            return error(msg)
        elif record.levelno == logging.WARNING:
            return warning(msg)
        elif record.levelno == logging.INFO:
            return info(msg)
        return msg


logger = logging.getLogger("module_finder")
logger.setLevel(_LEVEL)
logger.propagate = False
if not logger.handlers:
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(_LEVEL)
    ch.setFormatter(ColoredFormatter())
    logger.addHandler(ch)


def get_logger(name: str = "module_finder"):
    lg = logging.getLogger(name)
    lg.setLevel(_LEVEL)
    return lg
