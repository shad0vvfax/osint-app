"""Tests for the SSRF guard helpers in _dns.py."""
from __future__ import annotations

import pytest

from app.scanners import _dns


def test_is_public_ip_rejects_rfc1918() -> None:
    assert _dns.is_public_ip("192.168.1.1") is False
    assert _dns.is_public_ip("10.0.0.1") is False
    assert _dns.is_public_ip("172.16.0.1") is False


def test_is_public_ip_rejects_loopback_and_link_local() -> None:
    assert _dns.is_public_ip("127.0.0.1") is False
    assert _dns.is_public_ip("169.254.1.1") is False
    assert _dns.is_public_ip("::1") is False
    assert _dns.is_public_ip("fe80::1") is False


def test_is_public_ip_rejects_multicast_reserved_unspecified() -> None:
    assert _dns.is_public_ip("224.0.0.1") is False
    assert _dns.is_public_ip("0.0.0.0") is False
    # 240.0.0.0/4 is reserved
    assert _dns.is_public_ip("240.0.0.1") is False


def test_is_public_ip_accepts_public_addresses() -> None:
    assert _dns.is_public_ip("8.8.8.8") is True
    assert _dns.is_public_ip("1.1.1.1") is True
    assert _dns.is_public_ip("2606:4700:4700::1111") is True


def test_is_public_ip_rejects_garbage() -> None:
    assert _dns.is_public_ip("not-an-ip") is False
    assert _dns.is_public_ip("") is False


class _FakeRdata:
    def __init__(self, address: str) -> None:
        self.address = address


class _FakeResolver:
    def __init__(self, by_type: dict[str, list[str] | type[Exception]]) -> None:
        self.by_type = by_type

    async def resolve(self, _name: str, rtype: str):
        value = self.by_type.get(rtype)
        if value is None or value == []:
            raise RuntimeError("no records")
        if isinstance(value, list):
            return [_FakeRdata(a) for a in value]
        raise value("boom")


@pytest.mark.asyncio
async def test_resolves_to_public_ip_accepts_public(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_dns, "make_resolver",
                        lambda: _FakeResolver({"A": ["93.184.216.34"], "AAAA": []}))
    ok, bad = await _dns.resolves_to_public_ip("example.com")
    assert ok is True
    assert bad is None


@pytest.mark.asyncio
async def test_resolves_to_public_ip_rejects_private(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_dns, "make_resolver",
                        lambda: _FakeResolver({"A": ["127.0.0.1"], "AAAA": []}))
    ok, bad = await _dns.resolves_to_public_ip("localhost.corp")
    assert ok is False
    assert bad == "127.0.0.1"


@pytest.mark.asyncio
async def test_resolves_to_public_ip_rejects_mixed(monkeypatch: pytest.MonkeyPatch) -> None:
    # One public and one private answer still fails — the conservative choice.
    monkeypatch.setattr(_dns, "make_resolver",
                        lambda: _FakeResolver({"A": ["8.8.8.8", "10.0.0.5"], "AAAA": []}))
    ok, bad = await _dns.resolves_to_public_ip("mixed.example")
    assert ok is False
    assert bad == "10.0.0.5"


@pytest.mark.asyncio
async def test_resolves_to_public_ip_rejects_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_dns, "make_resolver",
                        lambda: _FakeResolver({"A": [], "AAAA": []}))
    ok, bad = await _dns.resolves_to_public_ip("no-such-name.invalid")
    assert ok is False
    assert bad is None


@pytest.mark.asyncio
async def test_resolves_to_public_ip_rejects_ipv6_private(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_dns, "make_resolver",
                        lambda: _FakeResolver({"A": [], "AAAA": ["fc00::1"]}))
    ok, bad = await _dns.resolves_to_public_ip("ula.example")
    assert ok is False
    assert bad == "fc00::1"
