"""Shared DNS helper.

`dns.asyncresolver.Resolver()` reads `/etc/resolv.conf` by default. That file
does not exist on Android (nor in some minimal containers), where dnspython
raises `NoResolverConfiguration`. We fall back to public resolvers so the
scanner still works rather than surfacing a confusing error hit.
"""
from __future__ import annotations

import ipaddress

import dns.asyncresolver
import dns.resolver

from app.core.config import settings


def _fallback_nameservers() -> list[str]:
    return [s.strip() for s in settings.dns_fallback_nameservers.split(",") if s.strip()]


def make_resolver(timeout: float = 5.0, lifetime: float = 8.0) -> dns.asyncresolver.Resolver:
    try:
        resolver = dns.asyncresolver.Resolver()
    except dns.resolver.NoResolverConfiguration:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = _fallback_nameservers()
    if not resolver.nameservers:
        resolver.nameservers = _fallback_nameservers()
    resolver.timeout = timeout
    resolver.lifetime = lifetime
    return resolver


def is_public_ip(ip: str) -> bool:
    """Returns True if `ip` is a public, routable address on the internet.

    Blocks the usual SSRF targets: RFC 1918 private ranges, loopback,
    link-local, multicast, the 0.0.0.0 unspecified address, documented
    reserved blocks, and the IPv6 equivalents.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


async def resolves_to_public_ip(domain: str) -> tuple[bool, str | None]:
    """Resolve `domain` A/AAAA and check that every answer is public.

    Returns (ok, first_bad_ip). `ok=False` if ANY answer is a private /
    loopback / link-local / multicast / reserved address — that's the
    conservative choice for SSRF protection: a name that has a mix of
    public and internal records is still refused.

    Caveat (TOCTOU): nothing prevents the hostname from re-resolving to
    a different address between this check and the subsequent connect.
    Pinning the resolved IP into the HTTP call would close that gap but
    needs a custom httpx transport; we defer that until it matters.
    """
    resolver = make_resolver()
    saw_any = False
    for rtype in ("A", "AAAA"):
        try:
            ans = await resolver.resolve(domain, rtype)
        except Exception:  # noqa: BLE001 — treat all DNS errors as "no data"
            continue
        for rdata in ans:
            saw_any = True
            ip = rdata.address  # type: ignore[attr-defined]
            if not is_public_ip(ip):
                return False, ip
    if not saw_any:
        return False, None
    return True, None
