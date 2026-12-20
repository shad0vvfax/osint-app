"""IP-oriented scanners."""
from __future__ import annotations

import asyncio
import ipaddress
import time

import dns.reversename
import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners._dns import is_public_ip, make_resolver
from app.scanners.base import Scanner, register


def _valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _is_public(s: str) -> bool:
    """Only scanners that query third-party services ABOUT the IP should
    gate on this — public services can't have records for RFC 1918,
    loopback, link-local etc., and querying them leaks the fact of your
    internal network. Local-only scanners (DNSBL lookup, Tor exit list,
    reverse DNS) still run against private IPs."""
    return is_public_ip(s)


@register
class IpApiScanner(Scanner):
    """ip-api.com — free, no key; geolocation + ASN."""
    name = "ip-api"
    target_type = "ip"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target) or not _is_public(target):
            return []
        r = await client.get(
            f"http://ip-api.com/json/{target}",
            params={"fields": "status,message,country,countryCode,region,"
                              "regionName,city,zip,lat,lon,timezone,isp,org,as,query"},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        if data.get("status") != "success":
            return []
        return [Hit(
            source="ip-api", category="geolocation",
            title=f"{data.get('query')} — {data.get('city')}, {data.get('country')}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=f"{data.get('isp')} / {data.get('as')}",
            data=data,
        )]


@register
class IscSansScanner(Scanner):
    """Internet Storm Center (SANS) — attack-reporter counts for an IP.

    Free, no key. Returns the reporter/attack counts the ISC's DShield honeypot
    network has seen for this IP, which is a cheap reputation signal.
    """
    name = "isc_sans"
    target_type = "ip"
    timeout = 15.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target) or not _is_public(target):
            return []
        r = await client.get(
            f"https://isc.sans.edu/api/ip/{target}",
            params={"json": ""},
            headers={"User-Agent": settings.user_agent},
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        ip_block = data.get("ip") or {}
        if not ip_block:
            return []
        attacks = ip_block.get("attacks")
        count = ip_block.get("count")
        maxdate = ip_block.get("maxdate")
        if not (attacks or count):
            # ISC had no activity to report; emit a low-noise info hit so the
            # user sees we actually checked.
            return [Hit(
                source="isc_sans", category="ip_reputation",
                title=f"No ISC/DShield reports for {target}",
                url=f"https://isc.sans.edu/ipinfo.html?ip={target}",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
                summary="Not flagged by the Internet Storm Center honeypot network.",
                data=ip_block,
            )]
        # Any reports → medium; big numbers → high.
        try:
            n_attacks = int(attacks or 0)
        except (TypeError, ValueError):
            n_attacks = 0
        severity = Severity.HIGH if n_attacks >= 1000 else Severity.MEDIUM
        return [Hit(
            source="isc_sans", category="ip_reputation",
            title=f"ISC/DShield reports on {target}",
            url=f"https://isc.sans.edu/ipinfo.html?ip={target}",
            status=ScanStatus.FOUND, severity=severity,
            summary=f"{attacks or 0} attack(s) / {count or 0} report(s); "
                    f"last seen {maxdate or '?'}",
            data=ip_block,
        )]


@register
class ShodanScanner(Scanner):
    name = "shodan"
    target_type = "ip"
    requires_keys = ("shodan_api_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target) or not _is_public(target):
            return []
        r = await client.get(
            f"https://api.shodan.io/shodan/host/{target}",
            params={"key": settings.shodan_api_key},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        return [Hit(
            source="shodan", category="exposed_services",
            title=f"{len(data.get('ports', []))} open ports on {target}",
            url=f"https://www.shodan.io/host/{target}",
            status=ScanStatus.FOUND,
            severity=Severity.MEDIUM if data.get("ports") else Severity.INFO,
            summary=f"Ports: {data.get('ports')}; OS: {data.get('os')}; "
                    f"Hostnames: {data.get('hostnames')}",
            data=data,
        )]


@register
class PtrScanner(Scanner):
    """Reverse DNS (PTR) lookup."""
    name = "ptr"
    target_type = "ip"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target):
            return []
        resolver = make_resolver(timeout=3, lifetime=5)
        try:
            rev = dns.reversename.from_address(target)
            ans = await resolver.resolve(rev, "PTR")
            names = [r.to_text().rstrip(".") for r in ans]
        except Exception:
            return []
        if not names:
            return []
        return [Hit(
            source="ptr", category="dns_reverse",
            title=f"Reverse DNS for {target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=", ".join(names),
            data={"names": names},
        )]


# A compact, well-known blocklist set. Keep IPv4 only — IPv6 DNSBL names
# are different and most lists have poor v6 coverage.
_DNSBL_ZONES = (
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl.sorbs.net",
)


@register
class DnsblScanner(Scanner):
    """DNSBL (Spamhaus et al.) check — is the IP on well-known block lists?"""
    name = "dnsbl"
    target_type = "ip"
    timeout = 12.0

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target):
            return []
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return []
        if ip.version != 4:
            return []
        reversed_ip = ".".join(reversed(target.split(".")))
        resolver = make_resolver(timeout=2, lifetime=4)

        async def _check(zone: str) -> tuple[str, list[str]] | None:
            try:
                ans = await resolver.resolve(f"{reversed_ip}.{zone}", "A")
                return zone, [r.to_text() for r in ans]
            except Exception:
                return None

        results = await asyncio.gather(*[_check(z) for z in _DNSBL_ZONES])
        listed = [r for r in results if r]
        if not listed:
            return [Hit(
                source="dnsbl", category="ip_reputation",
                title=f"{target} not on common DNSBLs",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
                summary=f"Checked: {', '.join(_DNSBL_ZONES)}",
            )]
        return [Hit(
            source="dnsbl", category="ip_reputation",
            title=f"Listed on {len(listed)} DNSBL(s)",
            status=ScanStatus.FOUND, severity=Severity.HIGH,
            summary=", ".join(z for z, _ in listed),
            data={"listings": {z: codes for z, codes in listed}},
        )]


# Cache the TOR exit list in-process. One fetch per hour per worker is plenty;
# the list barely changes faster than that.
_TOR_URL = "https://check.torproject.org/torbulkexitlist"
_TOR_TTL = 3600.0
_tor_cache: dict[str, object] = {"ips": None, "fetched_at": 0.0}


async def _tor_exit_set(client: httpx.AsyncClient) -> set[str]:
    now = time.monotonic()
    cached = _tor_cache.get("ips")
    if cached is not None and now - float(_tor_cache["fetched_at"]) < _TOR_TTL:
        return cached  # type: ignore[return-value]
    try:
        r = await client.get(
            _TOR_URL,
            headers={"User-Agent": settings.user_agent},
            timeout=10.0,
        )
        if r.status_code != 200:
            return cached if cached is not None else set()  # type: ignore[return-value]
        ips = {
            line.strip()
            for line in r.text.splitlines()
            if line.strip() and not line.startswith("#")
        }
    except Exception:
        return cached if cached is not None else set()  # type: ignore[return-value]
    _tor_cache["ips"] = ips
    _tor_cache["fetched_at"] = now
    return ips


@register
class TorExitScanner(Scanner):
    """Is this IP in the current Tor exit-node bulk list?"""
    name = "tor_exit"
    target_type = "ip"
    timeout = 15.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target):
            return []
        exits = await _tor_exit_set(client)
        if not exits:
            return []
        if target not in exits:
            # Keep the negative noise level low — just info.
            return [Hit(
                source="tor_exit", category="ip_reputation",
                title=f"{target} is not a Tor exit",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
            )]
        return [Hit(
            source="tor_exit", category="ip_reputation",
            title=f"{target} is a Tor exit node",
            url=_TOR_URL,
            status=ScanStatus.FOUND, severity=Severity.MEDIUM,
            summary="Traffic from this IP is Tor exit traffic.",
        )]
