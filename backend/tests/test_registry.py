"""Tests for the scanner registry and safe_run wrapper."""
from __future__ import annotations

import asyncio

import httpx
import pytest

from app.core.models import Hit, ScanStatus
from app.scanners.base import Scanner, _Registry


class _OkScanner(Scanner):
    name = "ok"
    target_type = "email"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        return [Hit(source="ok", category="t", title="hi", status=ScanStatus.FOUND)]


class _BoomScanner(Scanner):
    name = "boom"
    target_type = "email"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        raise RuntimeError("kaboom")


class _SlowScanner(Scanner):
    name = "slow"
    target_type = "email"
    timeout = 0.05

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        await asyncio.sleep(1.0)
        return []


class _GatedScanner(Scanner):
    name = "gated"
    target_type = "email"
    requires_keys = ("definitely_not_a_real_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        return [Hit(source="gated", category="t", title="should not run")]


def test_registry_groups_by_target_type() -> None:
    r = _Registry()
    r.register(_OkScanner)
    r.register(_BoomScanner)
    scanners = r.for_target("email")
    assert {s.name for s in scanners} == {"ok", "boom"}
    assert r.for_target("username") == []
    assert "email" in r.all_types()


def test_registry_rejects_scanner_without_name_or_type() -> None:
    class _Bad(Scanner):
        async def run(self, target, client):  # type: ignore[override]
            return []

    r = _Registry()
    with pytest.raises(ValueError):
        r.register(_Bad)


@pytest.mark.asyncio
async def test_safe_run_returns_hits() -> None:
    async with httpx.AsyncClient() as client:
        hits, err = await _OkScanner().safe_run("x", client)
    assert err is None
    assert len(hits) == 1 and hits[0].source == "ok"


@pytest.mark.asyncio
async def test_safe_run_catches_exceptions() -> None:
    async with httpx.AsyncClient() as client:
        hits, err = await _BoomScanner().safe_run("x", client)
    assert err and "boom" in err
    assert len(hits) == 1 and hits[0].status == ScanStatus.ERROR


@pytest.mark.asyncio
async def test_safe_run_honours_timeout() -> None:
    async with httpx.AsyncClient() as client:
        hits, err = await _SlowScanner().safe_run("x", client)
    assert err == "slow: timeout"
    assert hits == []


@pytest.mark.asyncio
async def test_unavailable_scanner_is_skipped() -> None:
    async with httpx.AsyncClient() as client:
        hits, err = await _GatedScanner().safe_run("x", client)
    assert hits == [] and err is None
