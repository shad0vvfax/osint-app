"""IntelX (intelx.io) scanners — email, domain, phone, IP.

IntelX indexes breach data, pastebins, dark-web pages, leaked documents
and more. One shared helper runs the two-step search (POST to start a
search, poll GET until it settles) and per-target scanners wrap it.

All skipped silently when INTELX_API_KEY is unset. Free developer keys
work against https://free.intelx.io; the paid tier uses 2.intelx.io.
Both are driven by the same API — override INTELX_API_URL in .env if
you upgrade.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$")

# Rough mapping from IntelX bucket → severity. Private leaks (credential
# dumps IntelX hosts behind access) are the loudest; dark-web mentions and
# public leaks are HIGH; pastes MEDIUM; everything else LOW.
_BUCKET_SEVERITY: dict[str, Severity] = {
    "leaks.public": Severity.HIGH,
    "leaks.private": Severity.CRITICAL,
    "pastes": Severity.MEDIUM,
    "darknet.tor": Severity.HIGH,
    "darknet.i2p": Severity.HIGH,
    "whois": Severity.INFO,
    "usenet": Severity.LOW,
    "web.public": Severity.LOW,
}


async def _intelx_search(
    client: httpx.AsyncClient,
    term: str,
    *,
    max_results: int = 10,
    poll_attempts: int = 6,
    poll_delay: float = 1.0,
) -> list[dict[str, Any]]:
    """Run an IntelX search and return at most `max_results` records.

    Returns [] on any failure (missing key, bad status, parse error),
    so each scanner can call this blindly and emit nothing when the
    key isn't set or the API refuses the term.
    """
    key = settings.intelx_api_key
    if not key:
        return []
    base = settings.intelx_api_url.rstrip("/")
    headers = {"x-key": key, "User-Agent": settings.user_agent}
    body = {
        "term": term,
        "buckets": [],
        "lookuplevel": 0,
        "maxresults": max_results,
        "timeout": 5,
        "datefrom": "",
        "dateto": "",
        "sort": 4,
        "media": 0,
        "terminate": [],
    }
    try:
        r = await client.post(
            f"{base}/intelligent/search", json=body, headers=headers,
        )
    except Exception:
        return []
    if r.status_code != 200:
        return []
    try:
        search_id = (r.json() or {}).get("id")
    except Exception:
        return []
    if not search_id:
        return []

    records: list[dict[str, Any]] = []
    for _ in range(poll_attempts):
        try:
            rr = await client.get(
                f"{base}/intelligent/search/result",
                params={"id": search_id, "limit": max_results},
                headers=headers,
            )
        except Exception:
            break
        if rr.status_code != 200:
            break
        try:
            data = rr.json() or {}
        except Exception:
            break
        batch = data.get("records") or []
        records.extend(batch)
        # status: 0 success-with-more, 1 done, 2 still running, 3 not found
        if data.get("status") != 2:
            break
        await asyncio.sleep(poll_delay)

    # Best-effort release of the search slot on the server.
    try:
        await client.get(
            f"{base}/intelligent/search/terminate",
            params={"id": search_id},
            headers=headers,
        )
    except Exception:
        pass

    return records[:max_results]


def _hits_from_records(source: str, records: list[dict[str, Any]]) -> list[Hit]:
    hits: list[Hit] = []
    for rec in records:
        bucket = rec.get("bucket", "") or ""
        severity = _BUCKET_SEVERITY.get(bucket, Severity.LOW)
        name = rec.get("name") or "(untitled)"
        sysid = rec.get("systemid")
        url = f"https://intelx.io/?did={sysid}" if sysid else None
        hits.append(Hit(
            source=source, category="leak_mention",
            title=f"{bucket}: {name}" if bucket else name,
            url=url,
            status=ScanStatus.FOUND, severity=severity,
            summary=(
                f"date {rec.get('date') or '?'}; "
                f"added {rec.get('added') or '?'}; "
                f"size {rec.get('size') or 0} bytes"
            ),
            data={
                "bucket": bucket,
                "name": name,
                "date": rec.get("date"),
                "added": rec.get("added"),
                "systemid": sysid,
                "storageid": rec.get("storageid"),
                "media": rec.get("media"),
            },
        ))
    return hits


@register
class IntelxEmailScanner(Scanner):
    name = "intelx"
    target_type = "email"
    requires_keys = ("intelx_api_key",)
    timeout = 45.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _EMAIL_RE.match(target):
            return []
        return _hits_from_records(self.name, await _intelx_search(client, target))


@register
class IntelxDomainScanner(Scanner):
    name = "intelx"
    target_type = "domain"
    requires_keys = ("intelx_api_key",)
    timeout = 45.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not _DOMAIN_RE.match(target):
            return []
        return _hits_from_records(self.name, await _intelx_search(client, target))


@register
class IntelxPhoneScanner(Scanner):
    name = "intelx"
    target_type = "phone"
    requires_keys = ("intelx_api_key",)
    timeout = 45.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        # IntelX wants the raw number; normalisation here would mask
        # how the original data was stored. Pass through.
        return _hits_from_records(self.name, await _intelx_search(client, target))


@register
class IntelxIpScanner(Scanner):
    name = "intelx"
    target_type = "ip"
    requires_keys = ("intelx_api_key",)
    timeout = 45.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            return []
        # IntelX indexes public breach leaks; private/loopback/link-local
        # addresses have nothing there and querying leaks the private IP
        # to a third-party API.
        if addr.is_private or addr.is_loopback or addr.is_link_local \
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            return []
        return _hits_from_records(self.name, await _intelx_search(client, target))
