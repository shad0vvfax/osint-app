"""Real-name scanners.

These search open, keyless databases that let you look someone up by
their actual name. Each scanner caps itself to ~10 hits because
name-matching is inherently noisy — a dossier isn't the goal here, a
starting list of candidate profiles is.

Covered today:
  - GitHub users search (`in:fullname` qualifier)
  - ORCID public search (researchers / academics)
  - Keybase user search (names declared on crypto-signed profiles)

Nothing in here requires an API key.
"""
from __future__ import annotations

import re
from urllib.parse import quote_plus

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register

# Permissive — names span many scripts. Just reject obvious junk / overflow.
NAME_RE = re.compile(r"^[^\x00-\x1f]{2,100}$")


def _valid(name: str) -> bool:
    return bool(NAME_RE.match(name.strip()))


@register
class GitHubNameScanner(Scanner):
    """GitHub users whose declared full name matches."""
    name = "github_name"
    target_type = "name"
    timeout = 15.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        q = f'"{target.strip()}" in:fullname'
        r = await client.get(
            "https://api.github.com/search/users",
            params={"q": q, "per_page": 10},
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": settings.user_agent,
            },
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        items = data.get("items") or []
        if not items:
            return []
        hits: list[Hit] = []
        for it in items[:10]:
            login = it.get("login")
            if not login:
                continue
            kind = it.get("type", "User")
            hits.append(Hit(
                source="github_name", category="profile_match",
                title=f"GitHub: {login}" + (f" ({kind})" if kind != "User" else ""),
                url=it.get("html_url"),
                status=ScanStatus.FOUND, severity=Severity.LOW,
                summary=f"Declared full name matches {target!r}.",
                data={
                    "login": login,
                    "type": kind,
                    "avatar_url": it.get("avatar_url"),
                    "score": it.get("score"),
                },
            ))
        return hits


@register
class OrcidNameScanner(Scanner):
    """ORCID researcher IDs matching the name."""
    name = "orcid"
    target_type = "name"
    timeout = 15.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        parts = target.strip().split()
        if len(parts) >= 2:
            given = quote_plus(" ".join(parts[:-1]))
            family = quote_plus(parts[-1])
            q = f"given-names:{given}+AND+family-name:{family}"
        else:
            q = f"family-name:{quote_plus(parts[0])}"
        r = await client.get(
            f"https://pub.orcid.org/v3.0/search/?q={q}&rows=10",
            headers={
                "Accept": "application/json",
                "User-Agent": settings.user_agent,
            },
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        results = data.get("result") or []
        if not results:
            return []
        hits: list[Hit] = []
        for row in results[:10]:
            ident = (row.get("orcid-identifier") or {})
            path = ident.get("path")
            if not path:
                continue
            hits.append(Hit(
                source="orcid", category="profile_match",
                title=f"ORCID: {path}",
                url=ident.get("uri") or f"https://orcid.org/{path}",
                status=ScanStatus.FOUND, severity=Severity.LOW,
                summary=f"Researcher record matching {target!r}.",
                data={"orcid": path},
            ))
        return hits


@register
class KeybaseNameScanner(Scanner):
    """Keybase users whose declared full name matches."""
    name = "keybase_name"
    target_type = "name"
    timeout = 15.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _valid(target):
            return []
        r = await client.get(
            "https://keybase.io/_/api/1.0/user/user_search.json",
            params={"q": target.strip(), "num_wanted": 10},
            headers={"User-Agent": settings.user_agent},
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        entries = data.get("list") or []
        if not entries:
            return []
        hits: list[Hit] = []
        for entry in entries[:10]:
            kb = entry.get("keybase") or {}
            username = kb.get("username")
            if not username:
                continue
            services = {
                svc: (meta or {}).get("username")
                for svc, meta in (entry.get("services") or {}).items()
            }
            service_summary = (
                ", ".join(f"{s}:{u}" for s, u in services.items() if u)
                or "no linked services"
            )
            hits.append(Hit(
                source="keybase_name", category="profile_match",
                title=f"Keybase: {username}" + (
                    f" — {kb['full_name']}" if kb.get("full_name") else ""
                ),
                url=f"https://keybase.io/{username}",
                status=ScanStatus.FOUND, severity=Severity.LOW,
                summary=f"Linked: {service_summary}",
                data={
                    "username": username,
                    "full_name": kb.get("full_name"),
                    "picture_url": kb.get("picture_url"),
                    "services": services,
                },
            ))
        return hits
