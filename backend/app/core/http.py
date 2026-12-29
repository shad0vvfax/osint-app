"""Shared outbound HTTP client helper.

Every OSINT lookup that leaves the box — breach checks, ip-api, Shodan,
image uploads to catbox/litterbox, etc. — goes through this helper so
one setting (`OUTBOUND_PROXY`) can route all of that traffic through
Tor, a commercial VPN's HTTP/SOCKS endpoint, or any other proxy you
run, without hiding the source IP of the local network scan.

Local-scan traffic (the port sweep in `network_scanner`) deliberately
does NOT use this helper: scanning a LAN through Tor exits doesn't
work (RFC1918 isn't routable out there) and would silently break the
feature. That module builds its own client with no proxy.
"""
from __future__ import annotations

from typing import Any

import httpx

from app.core.config import settings


def client_kwargs(**overrides: Any) -> dict[str, Any]:
    """Return the kwargs `make_client` would pass to httpx.AsyncClient.

    Split out so tests can assert the proxy wiring without having to
    poke at httpx internals.
    """
    kwargs: dict[str, Any] = {
        "timeout": settings.request_timeout,
        "follow_redirects": True,
    }
    kwargs.update(overrides)
    proxy = (settings.outbound_proxy or "").strip()
    if proxy:
        kwargs["proxy"] = proxy
    return kwargs


def make_client(**overrides: Any) -> httpx.AsyncClient:
    """Return an httpx.AsyncClient honoring OUTBOUND_PROXY when set.

    Any kwarg (timeout, headers, follow_redirects, verify, …) overrides
    the default. `proxy` is only set when OUTBOUND_PROXY is non-empty,
    so with no proxy configured httpx behaves as if this helper never
    existed.

    Accepted proxy schemes (SOCKS requires the `socksio` package, which
    is pulled in by httpx[socks] in requirements.txt):
      http://user:pass@host:port
      https://host:port
      socks5://127.0.0.1:9050     # Tor, DNS resolved locally
      socks5h://127.0.0.1:9050    # Tor, DNS resolved by the proxy (safer)
    """
    return httpx.AsyncClient(**client_kwargs(**overrides))
