"""Password / breach scanners (target type `password_hash` and `email`)."""
from __future__ import annotations

import hashlib

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register


@register
class HibpPwnedPasswords(Scanner):
    """HIBP's free k-anonymity Pwned Passwords API.
    Sends only the first 5 chars of the SHA-1; the cleartext never leaves us.
    Input is a *cleartext password*, which we hash locally.
    """
    name = "hibp_pwned_passwords"
    target_type = "password"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not target:
            return []
        sha1 = hashlib.sha1(target.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        r = await client.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": settings.user_agent,
                     "Add-Padding": "true"},
        )
        if r.status_code != 200:
            return []
        for line in r.text.splitlines():
            h, _, count = line.partition(":")
            if h.strip().upper() == suffix:
                try:
                    n = int(count.strip())
                except ValueError:
                    n = 0
                return [Hit(
                    source="haveibeenpwned", category="breach_password",
                    title=f"Password seen {n:,} times in breaches",
                    status=ScanStatus.FOUND, severity=Severity.CRITICAL,
                    summary="Do not use this password anywhere.",
                    data={"appearances": n},
                )]
        return [Hit(
            source="haveibeenpwned", category="breach_password",
            title="Password not found in known breaches",
            status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
            summary="This is not a guarantee of strength.",
        )]


@register
class LeakCheckScanner(Scanner):
    name = "leakcheck"
    target_type = "email"
    requires_keys = ("leakcheck_api_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        r = await client.get(
            "https://leakcheck.io/api/v2/query/" + target,
            headers={"X-API-Key": settings.leakcheck_api_key},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        if not data.get("success"):
            return []
        hits = []
        for src in data.get("result", []):
            hits.append(Hit(
                source="leakcheck", category="breach",
                title=f"Leaked in {src.get('source', {}).get('name', '?')}",
                status=ScanStatus.FOUND, severity=Severity.HIGH,
                summary=f"Fields: {', '.join(src.get('fields', []))}",
                data=src,
            ))
        return hits
