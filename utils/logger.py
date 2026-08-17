import logging
from utils.color import error, warning, info

class ColoredFormatter(logging.Formatter):
    def format(self, record):
        if record.levelno == logging.ERROR:
            return error(record.getMessage())
        elif record.levelno == logging.WARNING:
            return warning(record.getMessage())
        elif record.levelno == logging.INFO:
            return info(record.getMessage())
        return record.getMessage()

logger = logging.getLogger("module_finder")
logger.setLevel(logging.INFO)
ch = logging.StreamHandler()
ch.setLevel(logging.INFO)
ch.setFormatter(ColoredFormatter())
if not logger.handlers:
    logger.addHandler(ch)

def get_logger():
    return logger
