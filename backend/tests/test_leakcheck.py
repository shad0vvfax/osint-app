"""Tests for the LeakCheck scanner's v2 → public fallback."""
from __future__ import annotations

import httpx
import pytest

from app.core.config import settings
from app.core.models import ScanStatus, Severity
from app.scanners.breach_scanners import LeakCheckScanner


def _mock(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def _run(scanner: LeakCheckScanner, target: str, handler) -> list:
    async with _mock(handler) as client:
        return await scanner.run(target, client)


async def test_uses_v2_when_key_set_and_v2_works(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "leakcheck_api_key", "fake-key")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, json={
            "success": True,
            "result": [
                {"source": {"name": "ExampleBreach"}, "fields": ["email", "password"]},
            ],
        })

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert len(seen_urls) == 1 and "api/v2/query" in seen_urls[0]
    assert len(hits) == 1
    assert hits[0].title == "Leaked in ExampleBreach"
    assert hits[0].severity == Severity.HIGH
    assert hits[0].status == ScanStatus.FOUND


async def test_falls_back_to_public_on_v2_403(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "leakcheck_api_key", "wrong-tier-key")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if "api/v2/query" in str(request.url):
            return httpx.Response(403, text="forbidden")
        # Public endpoint
        return httpx.Response(200, json={
            "success": True,
            "found": 2,
            "fields": ["email", "password"],
            "sources": [
                {"name": "Collection1", "date": "2019-01"},
                {"name": "AnotherLeak",  "date": "2021-05"},
            ],
        })

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert any("api/v2/query" in u for u in seen_urls)
    assert any("api/public" in u for u in seen_urls)
    assert [h.title for h in hits] == ["Leaked in Collection1", "Leaked in AnotherLeak"]
    assert all(h.severity == Severity.HIGH for h in hits)


async def test_uses_public_when_no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "leakcheck_api_key", None)
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, json={
            "success": True,
            "found": 1,
            "fields": ["email"],
            "sources": [{"name": "SomeBreach", "date": "2020-06"}],
        })

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert seen_urls and all("api/public" in u for u in seen_urls)
    assert len(hits) == 1
    assert hits[0].title == "Leaked in SomeBreach"
    assert "2020-06" in (hits[0].summary or "")


async def test_public_without_per_source_breakdown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "leakcheck_api_key", None)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "success": True, "found": 4, "fields": ["email", "password"], "sources": [],
        })

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert len(hits) == 1
    assert hits[0].title == "Found in 4 breach(es)"


async def test_no_hits_when_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "leakcheck_api_key", None)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "found": 0})

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert hits == []


async def test_v2_non_auth_error_does_not_fall_back(monkeypatch: pytest.MonkeyPatch) -> None:
    # A 429 (rate limit) or 500 is not an auth problem; don't paper over
    # it by silently running the public endpoint too.
    monkeypatch.setattr(settings, "leakcheck_api_key", "fine-key")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(429, text="slow down")

    hits = await _run(LeakCheckScanner(), "a@b.example", handler)
    assert hits == []
    assert len(seen_urls) == 1 and "api/v2/query" in seen_urls[0]
