"""Username scanners: find profiles across social sites.

The heavy lifter is a bundled list of sites in Sherlock-style — we hit them
ourselves rather than shelling out, so we can run them inside FastAPI.

A `maigret`-backed deep-scan scanner is also registered when the optional
`maigret` package is installed (see requirements-deep.txt).
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register

log = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,32}$")

# The canonical site list lives in `sites.json` next to this file. Users
# can edit it without touching Python. `_DEFAULT_SITES` is only a last-ditch
# fallback (if the JSON is missing or wholly invalid) so the scanner still
# returns *something*. Each entry describes how to tell if a username exists
# on that site — the same shape Sherlock / maigret use.
SITES_FILE = Path(__file__).parent / "sites.json"

_VALID_CHECKS = {"status", "body_absent", "body_present"}


def _validate_site(entry: object) -> dict | None:
    """Return the entry if it's a well-formed site spec, else None."""
    if not isinstance(entry, dict):
        return None
    for key in ("name", "url", "check", "value"):
        if key not in entry:
            return None
    if not isinstance(entry["name"], str) or not entry["name"]:
        return None
    if not isinstance(entry["url"], str) or "{u}" not in entry["url"]:
        return None
    if entry["check"] not in _VALID_CHECKS:
        return None
    if entry["check"] == "status" and not isinstance(entry["value"], int):
        return None
    if entry["check"] in ("body_absent", "body_present") and not isinstance(entry["value"], str):
        return None
    return entry


def _load_sites(path: Path | None = None) -> list[dict]:
    """Load site specs from `path` (or SITES_FILE), falling back to defaults.

    Malformed JSON or entries are logged and skipped. If the file exists but
    yields zero valid entries, the defaults are used.
    """
    site_path = path or SITES_FILE
    if not site_path.exists():
        return list(_DEFAULT_SITES)
    try:
        raw = json.loads(site_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        log.warning("sites.json unreadable (%s); using built-in defaults", e)
        return list(_DEFAULT_SITES)
    if not isinstance(raw, list):
        log.warning("sites.json must be a JSON array; using built-in defaults")
        return list(_DEFAULT_SITES)
    valid: list[dict] = []
    for idx, entry in enumerate(raw):
        v = _validate_site(entry)
        if v is None:
            log.warning("sites.json entry #%d rejected (bad shape)", idx)
            continue
        valid.append(v)
    if not valid:
        log.warning("sites.json had no valid entries; using built-in defaults")
        return list(_DEFAULT_SITES)
    log.info("loaded %d sites from %s", len(valid), site_path)
    return valid


# Last-ditch fallback: the five biggest consumer social-media sites.
# The real list is in sites.json and is loaded at scan time; this is only
# what runs when a deployment has lost its sites.json.
_DEFAULT_SITES = [
    {"name": "Instagram", "url": "https://www.instagram.com/{u}/",             "check": "status", "value": 200},
    {"name": "Twitter/X", "url": "https://x.com/{u}",                          "check": "status", "value": 200},
    {"name": "Reddit",    "url": "https://www.reddit.com/user/{u}/about.json", "check": "status", "value": 200},
    {"name": "TikTok",    "url": "https://www.tiktok.com/@{u}",                "check": "status", "value": 200},
    {"name": "YouTube",   "url": "https://www.youtube.com/@{u}",               "check": "status", "value": 200},
]


@register
class ProfileSearchScanner(Scanner):
    name = "profile_search"
    target_type = "username"
    timeout = 60.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not USERNAME_RE.match(target):
            return []

        sites = _load_sites()
        semaphore = asyncio.Semaphore(settings.max_concurrent_scans)

        async def _check(site: dict) -> Hit | None:
            url = site["url"].format(u=target)
            async with semaphore:
                try:
                    r = await client.get(
                        url,
                        headers={"User-Agent": settings.user_agent},
                        follow_redirects=False,
                        timeout=10.0,
                    )
                except Exception:
                    return None
            check = site["check"]
            exists = False
            if check == "status":
                exists = r.status_code == site["value"]
            elif check == "body_absent":
                exists = site["value"] not in r.text
            elif check == "body_present":
                exists = site["value"] in r.text
            if not exists:
                return None
            return Hit(
                source=site["name"], category="social_profile",
                title=f"Profile on {site['name']}",
                url=url,
                status=ScanStatus.FOUND, severity=Severity.LOW,
                summary=f"Username {target!r} is present on {site['name']}",
            )

        results = await asyncio.gather(*[_check(s) for s in sites])
        return [h for h in results if h]


@register
class SteamWebApiScanner(Scanner):
    """Steam Web API — rich profile + ban data for a vanity URL.

    Upgrades the basic HTTP existence check by resolving the vanity URL to
    a Steam64 ID and pulling public profile data and ban status.
    """
    name = "steam_web_api"
    target_type = "username"
    requires_keys = ("steam_api_key",)
    timeout = 20.0

    _VISIBILITY = {1: "private", 2: "friends-only", 3: "public"}

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not USERNAME_RE.match(target):
            return []
        key = settings.steam_api_key

        r = await client.get(
            "https://api.steampowered.com/ISteamUser/ResolveVanityURL/v1/",
            params={"key": key, "vanityurl": target},
        )
        if r.status_code != 200:
            return []
        resolve = (r.json() or {}).get("response") or {}
        if resolve.get("success") != 1 or not resolve.get("steamid"):
            return []
        steam_id = resolve["steamid"]

        sr, br = await asyncio.gather(
            client.get(
                "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/",
                params={"key": key, "steamids": steam_id},
            ),
            client.get(
                "https://api.steampowered.com/ISteamUser/GetPlayerBans/v1/",
                params={"key": key, "steamids": steam_id},
            ),
        )

        hits: list[Hit] = []
        profile_url = f"https://steamcommunity.com/profiles/{steam_id}"

        if sr.status_code == 200:
            players = ((sr.json() or {}).get("response") or {}).get("players") or []
            if players:
                p = players[0]
                visibility = self._VISIBILITY.get(
                    p.get("communityvisibilitystate"), "?"
                )
                summary_bits = [
                    f"Steam64 {steam_id}",
                    f"profile {visibility}",
                ]
                if p.get("realname"):
                    summary_bits.append(f"realname {p['realname']}")
                if p.get("loccountrycode"):
                    summary_bits.append(f"country {p['loccountrycode']}")
                hits.append(Hit(
                    source="steam_web_api", category="social_profile",
                    title=f"Steam: {p.get('personaname', target)}",
                    url=p.get("profileurl") or profile_url,
                    status=ScanStatus.FOUND, severity=Severity.LOW,
                    summary="; ".join(summary_bits),
                    data={
                        "steamid": steam_id,
                        "persona": p.get("personaname"),
                        "realname": p.get("realname"),
                        "avatar": p.get("avatarfull"),
                        "country": p.get("loccountrycode"),
                        "profile_state": p.get("communityvisibilitystate"),
                        "last_logoff": p.get("lastlogoff"),
                        "time_created": p.get("timecreated"),
                    },
                ))

        if br.status_code == 200:
            players = (br.json() or {}).get("players") or []
            if players:
                b = players[0]
                vac = int(b.get("NumberOfVACBans") or 0)
                game_bans = int(b.get("NumberOfGameBans") or 0)
                community = bool(b.get("CommunityBanned"))
                trade = b.get("EconomyBan") or "none"
                if vac or game_bans or community or trade not in ("none", ""):
                    bits: list[str] = []
                    if vac:
                        bits.append(f"{vac} VAC ban(s)")
                    if game_bans:
                        bits.append(f"{game_bans} game ban(s)")
                    if community:
                        bits.append("community banned")
                    if trade and trade != "none":
                        bits.append(f"trade ban: {trade}")
                    days = b.get("DaysSinceLastBan")
                    if days:
                        bits.append(f"last ban {days}d ago")
                    hits.append(Hit(
                        source="steam_web_api", category="ban_status",
                        title="Steam bans on record",
                        url=profile_url,
                        status=ScanStatus.FOUND, severity=Severity.HIGH,
                        summary="; ".join(bits),
                        data=b,
                    ))

        return hits


# ---------------------------------------------------------------------------
# Maigret — deep scan (optional)
#
# Maigret extends Sherlock with ~3000 sites. It is heavy (pulls lxml, networkx,
# curl-cffi, Flask, etc.), so we install it separately via
# `pip install -r requirements-deep.txt` and skip the scanner at import time
# when it isn't there. Marked deep_only so a normal scan stays fast.
# ---------------------------------------------------------------------------

try:
    import maigret as _maigret
    from maigret.sites import MaigretDatabase as _MaigretDatabase
    _MAIGRET_AVAILABLE = True
except ImportError:
    _MAIGRET_AVAILABLE = False


_MAIGRET_DB = None


def _maigret_db():
    global _MAIGRET_DB
    if _MAIGRET_DB is None:
        data_path = Path(_maigret.__file__).parent / "resources" / "data.json"
        _MAIGRET_DB = _MaigretDatabase().load_from_file(str(data_path))
    return _MAIGRET_DB


if _MAIGRET_AVAILABLE:

    @register
    class MaigretScanner(Scanner):
        """Maigret — thousands of sites. Opt-in via deep scan."""
        name = "maigret"
        target_type = "username"
        timeout = 180.0
        deep_only = True

        async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
            if not USERNAME_RE.match(target):
                return []
            try:
                db = _maigret_db()
            except Exception as e:  # noqa: BLE001
                log.warning("maigret db load failed: %s", e)
                return []
            # Cap the site list so the scan finishes in reasonable time on
            # Termux/Pi hardware. Configurable via MAIGRET_TOP_SITES in .env.
            sites = db.ranked_sites_dict(
                top=settings.maigret_top_sites, disabled=False,
            )

            results = await _maigret.search(
                username=target,
                site_dict=sites,
                logger=log,
                timeout=10,
                no_progressbar=True,
                max_connections=30,
                # aiodns (maigret's default 'async' resolver) reads
                # /etc/resolv.conf directly and fails on Termux/Android,
                # firing a "Could not contact DNS servers" warning for
                # every site. 'threaded' routes through getaddrinfo,
                # which uses Android's bionic resolver and works there.
                dns_resolver="threaded",
            )

            hits: list[Hit] = []
            for site_name, sr in results.items():
                status = sr.get("status") if isinstance(sr, dict) else None
                if status is None or not status.is_found():
                    continue
                url = sr.get("url_user") if isinstance(sr, dict) else None
                site = sr.get("site") if isinstance(sr, dict) else None
                tags = list(getattr(site, "tags", []) or [])
                hits.append(Hit(
                    source=f"maigret:{site_name}",
                    category="social_profile",
                    title=f"Profile on {site_name}",
                    url=url,
                    status=ScanStatus.FOUND,
                    severity=Severity.LOW,
                    summary=f"Username {target!r} present (via maigret)",
                    data={"tags": tags},
                ))
            return hits
