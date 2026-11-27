"""Shared DNS helper.

`dns.asyncresolver.Resolver()` reads `/etc/resolv.conf` by default. That file
does not exist on Android (nor in some minimal containers), where dnspython
raises `NoResolverConfiguration`. We fall back to public resolvers so the
scanner still works rather than surfacing a confusing error hit.
"""
from __future__ import annotations

import dns.asyncresolver
import dns.resolver

FALLBACK_NAMESERVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]


def make_resolver(timeout: float = 5.0, lifetime: float = 8.0) -> dns.asyncresolver.Resolver:
    try:
        resolver = dns.asyncresolver.Resolver()
    except dns.resolver.NoResolverConfiguration:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = list(FALLBACK_NAMESERVERS)
    if not resolver.nameservers:
        resolver.nameservers = list(FALLBACK_NAMESERVERS)
    resolver.timeout = timeout
    resolver.lifetime = lifetime
    return resolver
