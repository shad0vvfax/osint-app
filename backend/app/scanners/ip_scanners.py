"""IP-oriented scanners."""
from __future__ import annotations

import ipaddress

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register


def _valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


@register
class IpApiScanner(Scanner):
    """ip-api.com — free, no key; geolocation + ASN."""
    name = "ip-api"
    target_type = "ip"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid_ip(target):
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
        if not _valid_ip(target):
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
        if not _valid_ip(target):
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
