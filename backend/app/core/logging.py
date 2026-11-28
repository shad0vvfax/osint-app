"""Logging setup.

Keeps stdout logging (what uvicorn / `tee` already hook into) and optionally
adds a size-rotated file handler when `LOG_FILE` is configured. Idempotent:
calling `configure_logging()` twice doesn't stack handlers.
"""
from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

from app.core.config import settings

_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_MARKER = "_osint_configured"


def configure_logging() -> None:
    root = logging.getLogger()
    if getattr(root, _MARKER, False):
        return

    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    root.setLevel(level)

    formatter = logging.Formatter(_FORMAT)

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    root.addHandler(stream)

    if settings.log_file:
        path = Path(settings.log_file).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            path,
            maxBytes=settings.log_file_max_bytes,
            backupCount=settings.log_file_backup_count,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
        root.info("file logging enabled: %s (rotate at %d bytes, keep %d)",
                  path, settings.log_file_max_bytes,
                  settings.log_file_backup_count)

    setattr(root, _MARKER, True)
