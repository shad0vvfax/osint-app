"""Tests for the shared outbound HTTP client helper."""
from __future__ import annotations

import pytest

from app.core.config import settings
from app.core.http import client_kwargs, make_client


def test_no_proxy_kwarg_when_setting_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "outbound_proxy", None)
    assert "proxy" not in client_kwargs()


def test_no_proxy_kwarg_when_setting_is_blank(monkeypatch: pytest.MonkeyPatch) -> None:
    """A whitespace-only setting must not mis-parse as a proxy URL."""
    monkeypatch.setattr(settings, "outbound_proxy", "   ")
    assert "proxy" not in client_kwargs()


def test_http_proxy_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "outbound_proxy", "http://proxy.local:8080")
    assert client_kwargs()["proxy"] == "http://proxy.local:8080"


def test_socks5_proxy_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "outbound_proxy", "socks5://127.0.0.1:9050")
    assert client_kwargs()["proxy"] == "socks5://127.0.0.1:9050"


def test_socks5h_proxy_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """socks5h resolves DNS at the proxy (what Tor users actually want)."""
    monkeypatch.setattr(settings, "outbound_proxy", "socks5h://127.0.0.1:9050")
    assert client_kwargs()["proxy"] == "socks5h://127.0.0.1:9050"


def test_overrides_take_precedence_over_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "outbound_proxy", None)
    k = client_kwargs(timeout=2.5, follow_redirects=False)
    assert k["timeout"] == 2.5
    assert k["follow_redirects"] is False


def test_socks5_client_constructs_without_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression check: SOCKS requires the socksio extra (httpx[socks]).
    If the extra ever drops out of requirements.txt, httpx.AsyncClient
    with socks5:// will raise at construction time — catching it here
    beats failing in production."""
    monkeypatch.setattr(settings, "outbound_proxy", "socks5://127.0.0.1:9050")
    client = make_client()
    assert client is not None
    import asyncio
    asyncio.get_event_loop().run_until_complete(client.aclose())
