"""Image scan type.

Unlike the other target types, "image" doesn't go through the Scanner
registry. The pipeline is:

1. Optionally upload the bytes to a keyless public image host (catbox.moe
   with 0x0.st as a fallback) so the big reverse-image engines can fetch
   them.
2. Parse local EXIF with `exifread` — the only step that actually produces
   evidence rather than a launcher.
3. Build deep-link URLs into Google Lens, Yandex, TinEye and Bing Visual
   Search against the hosted URL, each returned as a FOUND Hit so the
   existing Android "tap a row to open source" wiring works unchanged.

The registry's uniform (target: str) → list[Hit] contract doesn't fit a
byte payload cleanly, so this module exposes one entry point —
`run_image_scan` — that the dedicated /scan/image endpoint calls directly.
"""
from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanResult, ScanStatus, Severity

log = logging.getLogger(__name__)

async def _upload_catbox(client: httpx.AsyncClient, data: bytes, filename: str) -> str:
    r = await client.post(
        "https://catbox.moe/user/api.php",
        data={"reqtype": "fileupload"},
        files={"fileToUpload": (filename, data)},
        timeout=30.0,
    )
    r.raise_for_status()
    url = r.text.strip()
    if not url.startswith("http"):
        raise RuntimeError(f"catbox returned non-URL body: {url[:80]!r}")
    return url


async def _upload_0x0(client: httpx.AsyncClient, data: bytes, filename: str) -> str:
    # 0x0.st actively blocks User-Agents that look like bots or scanners, so
    # the default settings.user_agent (which contains "security-research")
    # gets a 403. A curl-style UA is explicitly accepted.
    r = await client.post(
        "https://0x0.st",
        files={"file": (filename, data)},
        headers={"User-Agent": "curl/8.4.0"},
        timeout=30.0,
    )
    if r.status_code != 200:
        snippet = r.text.strip()[:200] if r.text else ""
        raise RuntimeError(f"0x0.st HTTP {r.status_code}: {snippet!r}")
    url = r.text.strip()
    if not url.startswith("http"):
        raise RuntimeError(f"0x0.st returned non-URL body: {url[:80]!r}")
    return url


async def _upload_litterbox(client: httpx.AsyncClient, data: bytes, filename: str) -> str:
    # Litterbox — catbox's temporary sibling. Same org and infra as catbox,
    # so it's as reliable, but uploads get a fresh unique URL every time
    # (no content-addressing), which sidesteps the "cached URL has no
    # extension" trap you hit when a stale catbox URL resurfaces. Hosted
    # at litter.catbox.moe with 1h / 12h / 24h / 72h retention tiers.
    r = await client.post(
        "https://litterbox.catbox.moe/resources/internals/api.php",
        data={"reqtype": "fileupload", "time": "72h"},
        files={"fileToUpload": (filename, data)},
        timeout=30.0,
    )
    r.raise_for_status()
    url = r.text.strip()
    if not url.startswith("http"):
        raise RuntimeError(f"litterbox returned non-URL body: {url[:80]!r}")
    return url


async def _upload_uguu(client: httpx.AsyncClient, data: bytes, filename: str) -> str:
    # uguu.se expects the file under the `files[]` form field (array name)
    # and returns a JSON envelope. 48h retention.
    r = await client.post(
        "https://uguu.se/upload",
        files={"files[]": (filename, data)},
        headers={"User-Agent": "curl/8.4.0"},
        timeout=30.0,
    )
    if r.status_code != 200:
        snippet = r.text.strip()[:200] if r.text else ""
        raise RuntimeError(f"uguu.se HTTP {r.status_code}: {snippet!r}")
    try:
        body = r.json()
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"uguu.se non-JSON response: {r.text[:200]!r}") from e
    files = body.get("files") or []
    if not body.get("success", True) and not files:
        raise RuntimeError(f"uguu.se error: {body!r}")
    if not files or not files[0].get("url"):
        raise RuntimeError(f"uguu.se missing files[0].url: {body!r}")
    url = files[0]["url"]
    if not url.startswith("http"):
        raise RuntimeError(f"uguu.se returned non-URL: {url!r}")
    return url


UPLOAD_HOSTS = ("catbox", "litterbox", "uguu", "0x0")


# Insertion order is the fallback order: when the preferred host (`host`
# in _host_image) refuses, the chain walks the rest in this sequence.
# Ordering rationale:
# - catbox: most reliable host we've seen; content-addressed, so same
#   bytes always resolve to the same URL (even one minted without an
#   extension, which is why we pin extensions at upload time).
# - litterbox: same org/infra as catbox, but every upload gets a fresh
#   URL — a good second-line fallback that avoids catbox's cache
#   returning a stale extensionless URL.
# - uguu: independent host, 48h retention. Historically has DNS
#   resolution flakiness on some networks (e.g. Termux on cellular).
# - 0x0.st: currently refuses all uploads ("disabled because of AI
#   botnet spam, no ETA"); kept in the list in case service returns.
_UPLOADERS = {
    "catbox": _upload_catbox,
    "litterbox": _upload_litterbox,
    "uguu": _upload_uguu,
    "0x0": _upload_0x0,
}


def _detect_image_extension(data: bytes, content_type: str | None = None) -> str:
    """Return the file extension that matches the actual image bytes.

    catbox/uguu preserve the filename's extension in the returned URL,
    and a few reverse-image engines (TinEye especially) key off the
    trailing .jpg/.png to even try fetching, so we always want *some*
    plausible extension on the hosted URL. Magic bytes are checked
    first since the client's MediaStore filename is usually the row id
    with no extension, and the declared content-type can be wrong on
    Android (HEIC photos reported as image/jpeg).
    """
    if len(data) >= 12:
        if data[:3] == b"\xff\xd8\xff":
            return ".jpg"
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            return ".png"
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return ".webp"
        if data[:6] in (b"GIF87a", b"GIF89a"):
            return ".gif"
        # HEIC/HEIF: 'ftyp' box at offset 4, brand at offset 8.
        if data[4:8] == b"ftyp" and data[8:12] in (
            b"heic", b"heix", b"hevc", b"heim", b"heis", b"hevm", b"hevs", b"mif1",
        ):
            return ".heic"
        if data[:4] == b"BM":
            return ".bmp"
    by_ct = {
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
        "image/gif": ".gif",
        "image/heic": ".heic",
        "image/heif": ".heic",
        "image/bmp": ".bmp",
    }
    return by_ct.get((content_type or "").lower(), ".jpg")


def _ensure_extension(filename: str, data: bytes, content_type: str | None = None) -> str:
    """Append a magic-byte-derived extension to filename if it lacks one."""
    base = filename.rsplit("/", 1)[-1]
    if "." in base and not base.endswith("."):
        return filename
    return filename.rstrip(".") + _detect_image_extension(data, content_type)


async def _host_image(
    client: httpx.AsyncClient, data: bytes, filename: str,
) -> tuple[str | None, str | None, list[str]]:
    """Returns (hosted_url, host_name, errors_from_failed_attempts).

    Tries the preferred host first and falls back to the other once if it
    fails. Every failed attempt is included in the error list even when a
    later attempt succeeds, so the user can see why the preferred host
    was skipped.
    """
    host = settings.image_host.lower()
    if host == "none":
        return None, None, []
    if host not in _UPLOADERS:
        supported = " | ".join(_UPLOADERS.keys())
        return None, None, [
            f"unknown IMAGE_HOST {settings.image_host!r}; supported: {supported} | none",
        ]

    # Preferred host first, then the rest of the keyless hosts in registration
    # order. Every host is tried once before giving up.
    order = [host] + [h for h in _UPLOADERS if h != host]
    errors: list[str] = []
    for name in order:
        try:
            url = await _UPLOADERS[name](client, data, filename)
            log.info("image uploaded via %s: %s", name, url)
            return url, name, errors
        except Exception as e:  # noqa: BLE001
            log.warning("image upload via %s failed: %s", name, e)
            errors.append(f"upload via {name} failed: {e!s}")
    return None, None, errors


def _exif_hits(data: bytes) -> list[Hit]:
    """Parse EXIF locally and return structured Hits — notably GPS."""
    try:
        import exifread  # soft import so a missing dep doesn't break the rest
    except ImportError:
        return []

    try:
        tags = exifread.process_file(io.BytesIO(data), details=False)
    except Exception as e:  # noqa: BLE001
        log.warning("exifread failed: %s", e)
        return []

    if not tags:
        return []

    hits: list[Hit] = []

    gps_lat = tags.get("GPS GPSLatitude")
    gps_lat_ref = tags.get("GPS GPSLatitudeRef")
    gps_lon = tags.get("GPS GPSLongitude")
    gps_lon_ref = tags.get("GPS GPSLongitudeRef")
    if gps_lat and gps_lon:
        lat = _dms_to_decimal(gps_lat, str(gps_lat_ref) if gps_lat_ref else "N")
        lon = _dms_to_decimal(gps_lon, str(gps_lon_ref) if gps_lon_ref else "E")
        if lat is not None and lon is not None:
            maps = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}"
            hits.append(Hit(
                source="exif", category="geolocation",
                title=f"GPS coordinates in EXIF: {lat:.6f}, {lon:.6f}",
                url=maps,
                severity=Severity.HIGH,
                summary="The photo embeds its capture location — a privacy leak if this was shared publicly.",
                data={"lat": lat, "lon": lon},
            ))

    make = tags.get("Image Make")
    model = tags.get("Image Model")
    if make or model:
        label = " ".join(str(x) for x in (make, model) if x).strip()
        hits.append(Hit(
            source="exif", category="camera",
            title=f"Camera: {label}",
            severity=Severity.INFO,
            data={"make": str(make) if make else None, "model": str(model) if model else None},
        ))

    dt = tags.get("EXIF DateTimeOriginal") or tags.get("Image DateTime")
    if dt:
        hits.append(Hit(
            source="exif", category="timestamp",
            title=f"Captured: {dt}",
            severity=Severity.LOW,
            data={"datetime": str(dt)},
        ))

    software = tags.get("Image Software")
    if software:
        hits.append(Hit(
            source="exif", category="software",
            title=f"Processed with: {software}",
            severity=Severity.INFO,
            data={"software": str(software)},
        ))

    return hits


def _dms_to_decimal(dms_tag, ref: str) -> float | None:
    """Convert exifread's DMS (degrees, minutes, seconds) ratio tuple to a signed decimal."""
    try:
        parts = dms_tag.values
        if len(parts) != 3:
            return None
        d = float(parts[0].num) / float(parts[0].den)
        m = float(parts[1].num) / float(parts[1].den)
        s = float(parts[2].num) / float(parts[2].den)
        value = d + m / 60.0 + s / 3600.0
        if ref.upper() in ("S", "W"):
            value = -value
        return value
    except Exception:  # noqa: BLE001
        return None


def _launcher_hits(hosted_url: str) -> list[Hit]:
    u = quote(hosted_url, safe="")
    return [
        Hit(
            source="google_lens", category="reverse_image",
            title="Search this image on Google Lens",
            url=f"https://lens.google.com/uploadbyurl?url={u}",
            severity=Severity.INFO,
            summary="Google's reverse-image search — usually the strongest for general web matches.",
        ),
        Hit(
            source="yandex", category="reverse_image",
            title="Search this image on Yandex",
            url=f"https://yandex.com/images/search/?rpt=imageview&url={u}",
            severity=Severity.INFO,
            summary="Yandex reverse-image — generally the best for faces and Eastern-European sources.",
        ),
        Hit(
            source="tineye", category="reverse_image",
            title="Search this image on TinEye",
            url=f"https://www.tineye.com/search/?url={u}",
            severity=Severity.INFO,
            summary="TinEye — good at finding the original source and modified copies.",
        ),
        Hit(
            source="bing", category="reverse_image",
            title="Search this image on Bing Visual Search",
            url=f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}",
            severity=Severity.INFO,
        ),
    ]


async def run_image_scan(
    data: bytes,
    filename: str = "image.jpg",
    content_type: str | None = None,
) -> ScanResult:
    """Full image pipeline: upload + EXIF + reverse-search launchers.

    `target` in the response is set to the hosted URL (so history / CSV
    export work the same way as for any other scan). When IMAGE_HOST is
    `none`, target is the filename and no launcher Hits are produced.
    """
    started = datetime.now(timezone.utc)
    hits: list[Hit] = _exif_hits(data)
    errors: list[str] = []
    hosted_url: str | None = None
    host_name: str | None = None

    # Pin a real extension on the filename so the hosted URL ends in e.g.
    # .jpg — reverse-image engines need it. Android's MediaStore URIs
    # usually give us a numeric row-id with no extension.
    filename = _ensure_extension(filename, data, content_type)

    async with httpx.AsyncClient(timeout=settings.request_timeout, follow_redirects=True) as client:
        hosted_url, host_name, upload_errors = await _host_image(client, data, filename)
        errors.extend(upload_errors)

    if hosted_url and host_name:
        preferred = settings.image_host.lower()
        summary = (
            f"Hosted on {host_name}. The reverse-image engines below fetch the "
            f"image from this URL. Delete it on the host when you're done if "
            f"you want it gone."
        )
        if host_name != preferred and preferred in _UPLOADERS:
            summary = (
                f"Hosted on {host_name} (fallback — the preferred host "
                f"{preferred!r} rejected the upload; see errors). "
                + summary.split(". ", 1)[1]
            )
        hits.append(Hit(
            source="image_host", category="hosted_copy",
            title=f"Hosted copy of your image ({host_name})",
            url=hosted_url,
            severity=Severity.INFO,
            summary=summary,
        ))
        hits.extend(_launcher_hits(hosted_url))
    elif settings.image_host.lower() != "none":
        errors.append("upload failed on all hosts — reverse-image launchers skipped")

    target = hosted_url or filename
    finished = datetime.now(timezone.utc)
    return ScanResult(
        target=target,
        scan_type="image",
        started_at=started,
        finished_at=finished,
        duration_ms=int((finished - started).total_seconds() * 1000),
        hits=hits,
        errors=errors,
    )


def image_scanner_info() -> list[dict]:
    """Static entry for GET /scan/types — image doesn't use the registry."""
    host_enabled = settings.image_host.lower() != "none"
    return [
        {"name": "exif", "available": True, "requires_keys": [], "deep_only": False},
        {"name": "image_host", "available": host_enabled, "requires_keys": [], "deep_only": False},
        {"name": "google_lens", "available": host_enabled, "requires_keys": [], "deep_only": False},
        {"name": "yandex", "available": host_enabled, "requires_keys": [], "deep_only": False},
        {"name": "tineye", "available": host_enabled, "requires_keys": [], "deep_only": False},
        {"name": "bing", "available": host_enabled, "requires_keys": [], "deep_only": False},
    ]
