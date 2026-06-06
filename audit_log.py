import logging
import sys
from functools import wraps
from subprocess import SubprocessError
from typing import Callable, Any

class ColorFormatter(logging.Formatter):
    """Custom formatter to add colors to console logs based on severity."""
    grey = "\x1b[38;20m"
    yellow = "\x1b[33;20m"
    red = "\x1b[31;20m"
    bold_red = "\x1b[31;1m"
    reset = "\x1b[0m"
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    FORMATS = {
        logging.DEBUG: grey + log_format + reset,
        logging.INFO: grey + log_format + reset,
        logging.WARNING: yellow + log_format + reset,
        logging.ERROR: red + log_format + reset,
        logging.CRITICAL: bold_red + log_format + reset
    }

    def format(self, record):
        log_fmt = self.FORMATS.get(record.levelno)
        formatter = logging.Formatter(log_fmt, datefmt="%Y-%m-%d %H:%M:%S")
        return formatter.format(record)

def setup_global_logger(name: str = "KaliDeviceAudit") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.hasHandlers():
        return logger
        
    logger.setLevel(logging.DEBUG)

    # Console Output Handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(ColorFormatter())
    logger.addHandler(console_handler)

    # File Output Handler (Permanent Record)
    file_formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s -> %(message)s")
    file_handler = logging.FileHandler("audit.log", mode="a", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    return logger

logger = setup_global_logger()

def handle_scan_exceptions(scan_type: str = "Device Scan"):
    """Decorator to catch unexpected device disconnections and keep the system stable."""
    def decorator(func: Callable[..., Any]):
        @wraps(func)
        def wrapper(self, *args, **kwargs) -> Any:
            device_id = getattr(self, 'device_id', 'Unknown Target')
            try:
                logger.info(f"Executing [{scan_type}] on target: {device_id}")
                return func(self, *args, **kwargs)
            except SubprocessError as e:
                logger.error(f"CRITICAL DISCONNECTION mid-scan during [{scan_type}] on [{device_id}]. Details: {str(e)}")
                return {"status": "failed", "error": f"Connection lost or command rejected by remote system."}
            except Exception as e:
                logger.critical(f"Internal processing failure in [{scan_type}] on [{device_id}]: {str(e)}", exc_info=True)
                return {"status": "error", "error": f"Internal script error: {str(e)}"}
        return wrapper
    return decorator
