"""Password / breach scanners (target type `password_hash` and `email`)."""
from __future__ import annotations

import hashlib

import httpx
import zxcvbn as _zxcvbn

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
class ZxcvbnScanner(Scanner):
    """Local strength estimate via Dropbox's zxcvbn.

    Complements HIBP: HIBP says *has it leaked*, zxcvbn says *how guessable*.
    All analysis is local; nothing is sent to any API.
    """
    name = "zxcvbn"
    target_type = "password"

    _SEVERITY_BY_SCORE = {
        0: Severity.CRITICAL,
        1: Severity.HIGH,
        2: Severity.MEDIUM,
        3: Severity.LOW,
        4: Severity.INFO,
    }

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not target:
            return []
        r = _zxcvbn.zxcvbn(target)
        score = int(r.get("score", 0))
        crack = r.get("crack_times_display", {}).get(
            "offline_slow_hashing_1e4_per_second", "?"
        )
        feedback = r.get("feedback", {}) or {}
        warning = feedback.get("warning") or ""
        suggestions = feedback.get("suggestions") or []
        summary = f"Score {score}/4 — offline-hash crack time ≈ {crack}"
        if warning:
            summary += f"; {warning}"
        return [Hit(
            source="zxcvbn", category="password_strength",
            title=f"Strength score {score}/4",
            status=ScanStatus.FOUND,
            severity=self._SEVERITY_BY_SCORE.get(score, Severity.MEDIUM),
            summary=summary,
            data={
                "score": score,
                "crack_times_display": r.get("crack_times_display", {}),
                "warning": warning,
                "suggestions": suggestions,
            },
        )]


@register
class LeakCheckScanner(Scanner):
    """LeakCheck breach lookup.

    Tries the authed v2 endpoint first when LEAKCHECK_API_KEY is set
    (richer per-breach metadata). Falls back to the keyless public
    endpoint — https://leakcheck.io/api/public?check=… — whenever v2
    isn't available: no key configured, or v2 refused with 401/403
    (common when the key is on a plan tier without v2 access). The
    public endpoint returns breach-source names + aggregate field
    names and is rate-limited by LeakCheck to ~3 req/min, so we only
    hit it when v2 is unavailable.
    """
    name = "leakcheck"
    target_type = "email"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if settings.leakcheck_api_key:
            hits = await self._v2(target, client)
            if hits is not None:
                return hits
        return await self._public(target, client)

    async def _v2(
        self, target: str, client: httpx.AsyncClient,
    ) -> list[Hit] | None:
        """Returns None when v2 is unavailable (caller falls back)."""
        r = await client.get(
            "https://leakcheck.io/api/v2/query/" + target,
            headers={"X-API-Key": settings.leakcheck_api_key},
        )
        if r.status_code in (401, 403):
            return None
        if r.status_code != 200:
            return []
        data = r.json()
        if not data.get("success"):
            return []
        return [
            Hit(
                source="leakcheck", category="breach",
                title=f"Leaked in {src.get('source', {}).get('name', '?')}",
                status=ScanStatus.FOUND, severity=Severity.HIGH,
                summary=f"Fields: {', '.join(src.get('fields', []))}",
                data=src,
            )
            for src in data.get("result", [])
        ]

    async def _public(
        self, target: str, client: httpx.AsyncClient,
    ) -> list[Hit]:
        r = await client.get(
            "https://leakcheck.io/api/public",
            params={"check": target},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        if not data.get("success") or not data.get("found"):
            return []
        fields = ", ".join(data.get("fields") or []) or "unspecified"
        sources = data.get("sources") or []
        if not sources:
            # No per-source breakdown on this tier; emit a single aggregate hit.
            return [Hit(
                source="leakcheck", category="breach",
                title=f"Found in {data['found']} breach(es)",
                status=ScanStatus.FOUND, severity=Severity.HIGH,
                summary=f"Fields seen: {fields}",
                data={"found": data["found"], "fields": data.get("fields", [])},
            )]
        return [
            Hit(
                source="leakcheck", category="breach",
                title=f"Leaked in {src.get('name', '?')}",
                url=None,
                status=ScanStatus.FOUND, severity=Severity.HIGH,
                summary=(
                    f"Breach date {src['date']}. Fields seen: {fields}"
                    if src.get("date") else f"Fields seen: {fields}"
                ),
                data=src,
            )
            for src in sources
        ]
