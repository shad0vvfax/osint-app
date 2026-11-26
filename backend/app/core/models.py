"""Shared Pydantic schemas used across scanners and the API surface."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    ERROR = "error"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Hit(BaseModel):
    """One piece of evidence from one source."""
    source: str                                   # e.g. "github", "hibp"
    category: str                                 # e.g. "social", "breach"
    title: str
    url: str | None = None
    status: ScanStatus = ScanStatus.FOUND
    severity: Severity = Severity.INFO
    summary: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    discovered_at: datetime = Field(default_factory=datetime.utcnow)


class ScanResult(BaseModel):
    """Aggregated response for one target across all scanners that ran."""
    target: str
    scan_type: str                                # "email" | "username" | ...
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    hits: list[Hit]
    errors: list[str] = Field(default_factory=list)

    @property
    def hit_count(self) -> int:
        return len([h for h in self.hits if h.status == ScanStatus.FOUND])
