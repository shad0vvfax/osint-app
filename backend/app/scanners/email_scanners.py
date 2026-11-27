"""Email-oriented scanners.

The flagship here is `holehe`, which probes ~120 sites for password-reset
behavior that reveals whether an email is registered. We also do:
  - Gravatar lookup (free, no key)
  - MX/SPF/DMARC via DNS (deliverability + security posture)
  - Hunter.io (if key supplied)
  - HaveIBeenPwned breach lookup (if key supplied)
"""
from __future__ import annotations

import asyncio
import hashlib
import re

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners._dns import make_resolver
from app.scanners.base import Scanner, register

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _valid(email: str) -> bool:
    return bool(EMAIL_RE.match(email))


# Small built-in list of widely-used disposable/temp mail providers. Not
# exhaustive (no list ever is) but catches the common ones with no network
# round-trip. Users can extend via the DISPOSABLE_DOMAINS env override if
# we add one later.
_DISPOSABLE_DOMAINS: frozenset[str] = frozenset({
    "10minutemail.com", "guerrillamail.com", "mailinator.com", "yopmail.com",
    "tempmail.com", "temp-mail.org", "temp-mail.io", "throwawaymail.com",
    "trashmail.com", "sharklasers.com", "getnada.com", "getairmail.com",
    "mohmal.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
    "emailondeck.com", "mintemail.com", "mytemp.email", "spambog.com",
    "mailnesia.com", "mailcatch.com", "inboxbear.com", "moakt.com",
    "tempail.com", "mail-temp.com", "fakemailgenerator.com", "trbvm.com",
    "mail.tm", "spamgourmet.com",
})


@register
class HoleheScanner(Scanner):
    """Wraps the holehe library to find sites where the email is registered."""
    name = "holehe"
    target_type = "email"
    timeout = 45.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        # holehe exposes its site modules dynamically; we call them concurrently.
        try:
            import holehe.core as hcore
        except ImportError:
            return []

        modules = hcore.import_submodules("holehe.modules")
        websites = hcore.get_functions(modules)

        async def _probe(fn):
            out: list[dict] = []
            try:
                await fn(target, client, out)
            except Exception:
                return None
            return out[0] if out else None

        results = await asyncio.gather(*[_probe(fn) for fn in websites],
                                       return_exceptions=True)

        hits: list[Hit] = []
        for r in results:
            if not r or isinstance(r, Exception):
                continue
            if not r.get("exists"):
                continue
            hits.append(Hit(
                source=r.get("name", "unknown"),
                category="email_registration",
                title=f"Registered on {r.get('name')}",
                url=r.get("domain"),
                status=ScanStatus.FOUND,
                severity=Severity.LOW,
                summary="Email is registered on this service",
                data={k: v for k, v in r.items() if k not in ("name",)},
            ))
        return hits


@register
class GravatarScanner(Scanner):
    name = "gravatar"
    target_type = "email"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        digest = hashlib.md5(target.strip().lower().encode()).hexdigest()
        url = f"https://www.gravatar.com/{digest}.json"
        r = await client.get(url, headers={"User-Agent": settings.user_agent})
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        entry = (data.get("entry") or [{}])[0]
        return [Hit(
            source="gravatar",
            category="profile",
            title="Gravatar profile",
            url=entry.get("profileUrl"),
            status=ScanStatus.FOUND,
            severity=Severity.INFO,
            summary=entry.get("aboutMe") or "Public Gravatar profile",
            data={
                "display_name": entry.get("displayName"),
                "location": entry.get("currentLocation"),
                "accounts": entry.get("accounts", []),
                "photos": entry.get("photos", []),
            },
        )]


@register
class DnsScanner(Scanner):
    """Pulls MX, SPF and DMARC — tells you whether the domain even takes mail
    and how well it's defended against spoofing."""
    name = "dns"
    target_type = "email"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        domain = target.split("@", 1)[1]
        resolver = make_resolver()

        hits: list[Hit] = []

        async def _lookup(name: str, rtype: str) -> list[str]:
            try:
                ans = await resolver.resolve(name, rtype)
                return [r.to_text() for r in ans]
            except Exception:
                return []

        mx = await _lookup(domain, "MX")
        if mx:
            hits.append(Hit(
                source="dns", category="mail", title=f"MX records for {domain}",
                status=ScanStatus.FOUND, severity=Severity.INFO,
                summary=f"{len(mx)} MX record(s)",
                data={"records": mx},
            ))

        spf = [t for t in await _lookup(domain, "TXT") if "v=spf1" in t]
        hits.append(Hit(
            source="dns", category="mail_security",
            title="SPF record" if spf else "No SPF record",
            status=ScanStatus.FOUND if spf else ScanStatus.NOT_FOUND,
            severity=Severity.INFO if spf else Severity.MEDIUM,
            summary=spf[0] if spf else "Domain can be spoofed (no SPF)",
            data={"records": spf},
        ))

        dmarc = await _lookup(f"_dmarc.{domain}", "TXT")
        dmarc = [t for t in dmarc if "v=DMARC1" in t]
        hits.append(Hit(
            source="dns", category="mail_security",
            title="DMARC record" if dmarc else "No DMARC record",
            status=ScanStatus.FOUND if dmarc else ScanStatus.NOT_FOUND,
            severity=Severity.INFO if dmarc else Severity.MEDIUM,
            summary=dmarc[0] if dmarc else "Weak spoofing protection",
            data={"records": dmarc},
        ))
        return hits


@register
class HunterScanner(Scanner):
    name = "hunter.io"
    target_type = "email"
    requires_keys = ("hunter_api_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        r = await client.get(
            "https://api.hunter.io/v2/email-verifier",
            params={"email": target, "api_key": settings.hunter_api_key},
        )
        if r.status_code != 200:
            return []
        data = r.json().get("data", {})
        return [Hit(
            source="hunter.io", category="email_verification",
            title=f"Hunter verification: {data.get('status', 'unknown')}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=f"Deliverable score {data.get('score')}; "
                    f"disposable={data.get('disposable')}, "
                    f"webmail={data.get('webmail')}",
            data=data,
        )]


@register
class HibpEmailScanner(Scanner):
    name = "haveibeenpwned"
    target_type = "email"
    requires_keys = ("hibp_api_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        r = await client.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{target}",
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": settings.hibp_api_key,
                "User-Agent": settings.user_agent,
            },
        )
        if r.status_code == 404:
            return [Hit(
                source="haveibeenpwned", category="breach",
                title="No known breaches",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
            )]
        if r.status_code != 200:
            return []
        hits = []
        for b in r.json():
            sev = Severity.HIGH
            classes = b.get("DataClasses", [])
            if "Passwords" in classes or "Password hashes" in classes:
                sev = Severity.CRITICAL
            hits.append(Hit(
                source="haveibeenpwned", category="breach",
                title=f"Breach: {b['Title']}",
                url=f"https://haveibeenpwned.com/PwnedWebsites#{b['Name']}",
                status=ScanStatus.FOUND, severity=sev,
                summary=f"{b.get('BreachDate')}: " + ", ".join(classes[:6]),
                data=b,
            ))
        return hits


@register
class XposedOrNotScanner(Scanner):
    """XposedOrNot breach aggregator — free, no key required.

    Independent second opinion alongside HIBP, which needs a paid key.
    """
    name = "xposedornot"
    target_type = "email"
    timeout = 20.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        r = await client.get(
            "https://api.xposedornot.com/v1/breach-analytics",
            params={"email": target},
            headers={"User-Agent": settings.user_agent},
        )
        if r.status_code == 404:
            return [Hit(
                source="xposedornot", category="breach",
                title="No breaches on XposedOrNot",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
            )]
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        breaches = (data.get("ExposedBreaches") or {}).get("breaches_details") or []
        if not breaches:
            return [Hit(
                source="xposedornot", category="breach",
                title="No breaches on XposedOrNot",
                status=ScanStatus.NOT_FOUND, severity=Severity.INFO,
            )]
        hits: list[Hit] = []
        for b in breaches:
            classes = (b.get("xposed_data") or "").split(";")
            sev = Severity.HIGH
            if any("password" in c.lower() for c in classes):
                sev = Severity.CRITICAL
            name = b.get("breach") or "?"
            hits.append(Hit(
                source="xposedornot", category="breach",
                title=f"Breach: {name}",
                url=f"https://xposedornot.com/xposed/#{name.lower()}",
                status=ScanStatus.FOUND, severity=sev,
                summary=f"{b.get('xposed_date','?')}: "
                        f"{(b.get('details') or '')[:150]}",
                data=b,
            ))
        return hits


@register
class DisposableEmailScanner(Scanner):
    """Flag the domain as a known disposable / throwaway mail provider."""
    name = "disposable_email"
    target_type = "email"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        domain = target.split("@", 1)[1].strip().lower()
        if domain not in _DISPOSABLE_DOMAINS:
            return []
        return [Hit(
            source="disposable_email", category="email_quality",
            title=f"{domain} is a disposable mail provider",
            status=ScanStatus.FOUND, severity=Severity.MEDIUM,
            summary="This address is probably throwaway; treat sign-ups and "
                    "attribution with care.",
            data={"domain": domain},
        )]
