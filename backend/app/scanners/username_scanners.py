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

# A curated set of high-signal sites. Each entry describes how to tell if a
# username exists on that site. This is the same pattern Sherlock uses and
# the same pattern maigret extends. Ship as JSON so non-dev users can edit it.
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


_DEFAULT_SITES = [
    # name, url template, detection method, detection value
    {"name": "GitHub",      "url": "https://github.com/{u}",                     "check": "status", "value": 200},
    {"name": "GitLab",      "url": "https://gitlab.com/{u}",                     "check": "status", "value": 200},
    {"name": "Reddit",      "url": "https://www.reddit.com/user/{u}/about.json", "check": "status", "value": 200},
    {"name": "Instagram",   "url": "https://www.instagram.com/{u}/",             "check": "status", "value": 200},
    {"name": "Twitter/X",   "url": "https://x.com/{u}",                          "check": "status", "value": 200},
    {"name": "TikTok",      "url": "https://www.tiktok.com/@{u}",                "check": "status", "value": 200},
    {"name": "YouTube",     "url": "https://www.youtube.com/@{u}",               "check": "status", "value": 200},
    {"name": "Twitch",      "url": "https://www.twitch.tv/{u}",                  "check": "status", "value": 200},
    {"name": "Steam",       "url": "https://steamcommunity.com/id/{u}",          "check": "body_absent", "value": "The specified profile could not be found"},
    {"name": "Medium",      "url": "https://medium.com/@{u}",                    "check": "status", "value": 200},
    {"name": "DevTo",       "url": "https://dev.to/{u}",                         "check": "status", "value": 200},
    {"name": "StackOverflow","url": "https://stackoverflow.com/users/{u}",       "check": "status", "value": 200},
    {"name": "Keybase",     "url": "https://keybase.io/{u}",                     "check": "status", "value": 200},
    {"name": "Pinterest",   "url": "https://www.pinterest.com/{u}/",             "check": "status", "value": 200},
    {"name": "Vimeo",       "url": "https://vimeo.com/{u}",                      "check": "status", "value": 200},
    {"name": "SoundCloud",  "url": "https://soundcloud.com/{u}",                 "check": "status", "value": 200},
    {"name": "Spotify",     "url": "https://open.spotify.com/user/{u}",          "check": "status", "value": 200},
    {"name": "HackerNews",  "url": "https://news.ycombinator.com/user?id={u}",   "check": "body_absent", "value": "No such user."},
    {"name": "Lobsters",    "url": "https://lobste.rs/u/{u}",                    "check": "status", "value": 200},
    {"name": "Codeberg",    "url": "https://codeberg.org/{u}",                   "check": "status", "value": 200},
    {"name": "Bitbucket",   "url": "https://bitbucket.org/{u}/",                 "check": "status", "value": 200},
    {"name": "Replit",      "url": "https://replit.com/@{u}",                    "check": "status", "value": 200},
    {"name": "Kaggle",      "url": "https://www.kaggle.com/{u}",                 "check": "status", "value": 200},
    {"name": "AboutMe",     "url": "https://about.me/{u}",                       "check": "status", "value": 200},
    {"name": "Flickr",      "url": "https://www.flickr.com/people/{u}",          "check": "status", "value": 200},
    {"name": "Mastodon.social","url":"https://mastodon.social/@{u}",             "check": "status", "value": 200},
    {"name": "Bluesky",     "url": "https://bsky.app/profile/{u}.bsky.social",   "check": "status", "value": 200},
    {"name": "Telegram",    "url": "https://t.me/{u}",                           "check": "body_absent", "value": "If you have Telegram"},
    {"name": "Buymeacoffee","url": "https://www.buymeacoffee.com/{u}",           "check": "status", "value": 200},
    {"name": "Patreon",     "url": "https://www.patreon.com/{u}",                "check": "status", "value": 200},
    {"name": "Trello",      "url": "https://trello.com/{u}",                     "check": "status", "value": 200},
    {"name": "Behance",     "url": "https://www.behance.net/{u}",                "check": "status", "value": 200},
    {"name": "Dribbble",    "url": "https://dribbble.com/{u}",                   "check": "status", "value": 200},
    {"name": "Fiverr",      "url": "https://www.fiverr.com/{u}",                 "check": "status", "value": 200},
    {"name": "Wikipedia",   "url": "https://en.wikipedia.org/wiki/User:{u}",     "check": "status", "value": 200},
    {"name": "ProductHunt", "url": "https://www.producthunt.com/@{u}",           "check": "status", "value": 200},
    {"name": "AngelList",   "url": "https://angel.co/u/{u}",                     "check": "status", "value": 200},
    {"name": "Chess.com",   "url": "https://www.chess.com/member/{u}",           "check": "status", "value": 200},
    {"name": "Lichess",     "url": "https://lichess.org/@/{u}",                  "check": "status", "value": 200},
    {"name": "Last.fm",     "url": "https://www.last.fm/user/{u}",               "check": "status", "value": 200},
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
            # a Termux/Pi backend. Users wanting the full ~3000 can bump this.
            sites = db.ranked_sites_dict(top=500, disabled=False)

            results = await _maigret.search(
                username=target,
                site_dict=sites,
                logger=log,
                timeout=10,
                no_progressbar=True,
                max_connections=30,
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
