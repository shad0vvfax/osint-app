"""Tests for the shared Pydantic models."""
from datetime import datetime, timedelta

from app.core.models import Hit, ScanResult, ScanStatus, Severity


def test_hit_defaults() -> None:
    h = Hit(source="src", category="cat", title="t")
    assert h.status == ScanStatus.FOUND
    assert h.severity == Severity.INFO
    assert h.url is None
    assert isinstance(h.discovered_at, datetime)
    assert h.data == {}


def test_scan_result_hit_count_counts_only_found() -> None:
    now = datetime.utcnow()
    r = ScanResult(
        target="x",
        scan_type="email",
        started_at=now,
        finished_at=now + timedelta(seconds=1),
        duration_ms=1000,
        hits=[
            Hit(source="a", category="c", title="t", status=ScanStatus.FOUND),
            Hit(source="b", category="c", title="t", status=ScanStatus.NOT_FOUND),
            Hit(source="c", category="c", title="t", status=ScanStatus.ERROR),
            Hit(source="d", category="c", title="t", status=ScanStatus.FOUND),
        ],
    )
    assert r.hit_count == 2
