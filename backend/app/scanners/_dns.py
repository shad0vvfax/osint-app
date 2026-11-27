"""Shared DNS helper.

`dns.asyncresolver.Resolver()` reads `/etc/resolv.conf` by default. That file
does not exist on Android (nor in some minimal containers), where dnspython
raises `NoResolverConfiguration`. We fall back to public resolvers so the
scanner still works rather than surfacing a confusing error hit.
"""
from __future__ import annotations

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
