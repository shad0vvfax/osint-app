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
