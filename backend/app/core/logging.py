"""Logging setup.

Keeps stdout logging (what uvicorn / `tee` already hook into) and optionally
adds a size-rotated file handler when `LOG_FILE` is configured. Idempotent:
calling `configure_logging()` twice doesn't stack handlers.
"""
from __future__ import annotations

import collections
import logging
import logging.handlers
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings

_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_MARKER = "_osint_configured"


class MemoryLogHandler(logging.Handler):
    """Ring-buffer handler so the API can expose recent log records to
    callers that don't have shell access to the backend (e.g. the Android
    app showing errors while the user is out and about)."""

    def __init__(self, capacity: int = 500) -> None:
        super().__init__()
        self.records: collections.deque[dict[str, Any]] = collections.deque(maxlen=capacity)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.records.append({
                "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            })
        except Exception:  # noqa: BLE001 — never let logging itself crash the app
            self.handleError(record)


memory_log_handler = MemoryLogHandler()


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

    # In-memory ring buffer — the /logs endpoint reads from this. Pinned at
    # INFO so DEBUG spam from httpx / uvicorn doesn't drown the real signal.
    memory_log_handler.setLevel(logging.INFO)
    root.addHandler(memory_log_handler)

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
