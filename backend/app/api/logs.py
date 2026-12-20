"""Backend log tail endpoint.

Exposes the in-memory ring buffer kept by MemoryLogHandler so the Android
app (or any other client) can read the backend's recent log records
without needing shell or file access to the host. Same bearer-token auth
as the scan endpoints.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.logging import memory_log_handler
from app.core.security import require_token

router = APIRouter(dependencies=[Depends(require_token)])


_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


@router.get("/logs")
async def read_logs(
    level: str = Query("INFO", description="Minimum level to return (DEBUG/INFO/WARNING/ERROR/CRITICAL)."),
    limit: int = Query(200, ge=1, le=1000, description="Max records to return, newest last."),
    since: str | None = Query(None, description="If set, only records with ts > this ISO-8601 string."),
) -> dict:
    level_upper = level.upper()
    if level_upper not in _LEVELS:
        raise HTTPException(400, f"unknown level {level!r}; use one of {sorted(_LEVELS)}")
    threshold = getattr(logging, level_upper)

    # Snapshot the deque so iteration is race-free w.r.t. new log writes.
    snapshot = list(memory_log_handler.records)

    def level_at_least(rec_level: str) -> bool:
        n = getattr(logging, rec_level, logging.NOTSET)
        return isinstance(n, int) and n >= threshold

    filtered = [r for r in snapshot if level_at_least(r["level"])]
    if since:
        filtered = [r for r in filtered if r["ts"] > since]

    return {
        "logs": filtered[-limit:],
        "capacity": memory_log_handler.records.maxlen,
        "stored": len(snapshot),
    }
