"""Domain-oriented scanners: WHOIS, DNS, cert transparency, tech stack hints."""
from __future__ import annotations

import re

import dns.asyncresolver
import httpx
import whois

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register

DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$")


@register
class WhoisScanner(Scanner):
    name = "whois"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        try:
            w = whois.whois(target)
        except Exception as e:  # noqa: BLE001
            return [Hit(source="whois", category="whois",
                        title="WHOIS lookup failed",
                        status=ScanStatus.ERROR, severity=Severity.INFO,
                        summary=str(e)[:200])]
        return [Hit(
            source="whois", category="whois",
            title=f"WHOIS for {target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=f"Registrar: {w.registrar}; "
                    f"created {w.creation_date}; expires {w.expiration_date}",
            data={
                "registrar": str(w.registrar),
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "name_servers": list(w.name_servers) if w.name_servers else [],
                "status": w.status if isinstance(w.status, list) else [str(w.status)],
                "emails": w.emails if isinstance(w.emails, list) else [str(w.emails)] if w.emails else [],
            },
        )]


@register
class DnsRecordsScanner(Scanner):
    name = "dns_records"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 8

        hits: list[Hit] = []
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
            try:
                ans = await resolver.resolve(target, rtype)
                records = [r.to_text() for r in ans]
            except Exception:
                records = []
            if records:
                hits.append(Hit(
                    source="dns", category="dns_record",
                    title=f"{rtype} records",
                    status=ScanStatus.FOUND, severity=Severity.INFO,
                    summary=f"{len(records)} record(s)",
                    data={"type": rtype, "records": records},
                ))
        return hits


@register
class CertTransparencyScanner(Scanner):
    """crt.sh — all issued TLS certs for the domain; reveals subdomains."""
    name = "cert_transparency"
    target_type = "domain"
    timeout = 25.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        r = await client.get(
            "https://crt.sh/",
            params={"q": f"%.{target}", "output": "json"},
            headers={"User-Agent": settings.user_agent},
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        subdomains: set[str] = set()
        for row in data:
            name = (row.get("name_value") or "").lower()
            for part in name.splitlines():
                part = part.strip()
                if part and part.endswith(target) and "*" not in part:
                    subdomains.add(part)
        return [Hit(
            source="crt.sh", category="subdomains",
            title=f"{len(subdomains)} subdomains in CT logs",
            url=f"https://crt.sh/?q=%25.{target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=", ".join(sorted(subdomains)[:10]) +
                    (f" (+{len(subdomains)-10} more)" if len(subdomains) > 10 else ""),
            data={"subdomains": sorted(subdomains)},
        )]
