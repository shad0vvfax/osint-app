"""Logging setup.

Keeps stdout logging (what uvicorn / `tee` already hook into) and optionally
adds a size-rotated file handler when `LOG_FILE` is configured. Idempotent:
calling `configure_logging()` twice doesn't stack handlers.
"""
from __future__ import annotations

import collections
import logging
import logging.handlers
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings

_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_MARKER = "_osint_configured"


# Query-param names whose values are secrets we never want on disk, on
# stdout, or in the /logs ring buffer. Matches `?key=…` or `&api_key=…`
# up to the next `&` / whitespace / quote. httpx logs full URLs at INFO
# and several of the scanners' third-party APIs (Shodan, Hunter,
# numverify, Steam Web) pass credentials this way.
_SENSITIVE_PARAM_RE = re.compile(
    r"([?&](?:key|api_key|apikey|access_key|access-token|token|auth"
    r"|password|secret)=)[^&\s\"'`]+",
    re.IGNORECASE,
)


def _redact(text: str) -> str:
    return _SENSITIVE_PARAM_RE.sub(r"\1<redacted>", text)


class _RedactSensitiveFilter(logging.Filter):
    """Installed on the root logger so every handler (stdout, rotated
    file, memory buffer) sees sanitised messages — one place to update
    rather than per-handler scrubbing."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        new_msg, n = _SENSITIVE_PARAM_RE.subn(r"\1<redacted>", msg)
        if n:
            # Replace both the stored message and args so the handler
            # doesn't re-interpolate the original values.
            record.msg = new_msg
            record.args = None
        return True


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
    # Attach to every handler, not the logger: a logger-level filter only
    # runs for records emitted directly on that logger, but we want to
    # scrub records propagating up from httpx, app.scanners.*, uvicorn,
    # etc. too. Shared instance is fine — filter() is stateless.
    redact = _RedactSensitiveFilter()

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    stream.addFilter(redact)
    root.addHandler(stream)

    # In-memory ring buffer — the /logs endpoint reads from this. Pinned at
    # INFO so DEBUG spam from httpx / uvicorn doesn't drown the real signal.
    memory_log_handler.setLevel(logging.INFO)
    memory_log_handler.addFilter(redact)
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
        file_handler.addFilter(redact)
        root.addHandler(file_handler)
        root.info("file logging enabled: %s (rotate at %d bytes, keep %d)",
                  path, settings.log_file_max_bytes,
                  settings.log_file_backup_count)

    setattr(root, _MARKER, True)
