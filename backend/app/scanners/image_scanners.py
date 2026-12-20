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

UPLOAD_HOSTS = ("catbox", "0x0", "none")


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
    r = await client.post(
        "https://0x0.st",
        files={"file": (filename, data)},
        data={"expires": "72"},
        headers={"User-Agent": settings.user_agent},
        timeout=30.0,
    )
    r.raise_for_status()
    url = r.text.strip()
    if not url.startswith("http"):
        raise RuntimeError(f"0x0.st returned non-URL body: {url[:80]!r}")
    return url


async def _host_image(client: httpx.AsyncClient, data: bytes, filename: str) -> tuple[str | None, str | None]:
    """Returns (hosted_url, error). Falls back from catbox to 0x0.st once."""
    host = settings.image_host.lower()
    if host == "none":
        return None, None

    attempts: list[tuple[str, callable]] = []
    if host == "catbox":
        attempts = [("catbox", _upload_catbox), ("0x0", _upload_0x0)]
    elif host == "0x0":
        attempts = [("0x0", _upload_0x0), ("catbox", _upload_catbox)]
    else:
        return None, f"unknown IMAGE_HOST {settings.image_host!r}"

    last_err = None
    for name, fn in attempts:
        try:
            url = await fn(client, data, filename)
            log.info("image uploaded via %s: %s", name, url)
            return url, None
        except Exception as e:  # noqa: BLE001
            log.warning("image upload via %s failed: %s", name, e)
            last_err = f"{name}: {e!s}"
    return None, last_err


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


async def run_image_scan(data: bytes, filename: str = "image.jpg") -> ScanResult:
    """Full image pipeline: upload + EXIF + reverse-search launchers.

    `target` in the response is set to the hosted URL (so history / CSV
    export work the same way as for any other scan). When IMAGE_HOST is
    `none`, target is the filename and no launcher Hits are produced.
    """
    started = datetime.now(timezone.utc)
    hits: list[Hit] = _exif_hits(data)
    errors: list[str] = []
    hosted_url: str | None = None

    async with httpx.AsyncClient(timeout=settings.request_timeout, follow_redirects=True) as client:
        hosted_url, err = await _host_image(client, data, filename)
        if err:
            errors.append(f"upload: {err}")

    if hosted_url:
        hits.append(Hit(
            source="image_host", category="hosted_copy",
            title="Hosted copy of your image",
            url=hosted_url,
            severity=Severity.INFO,
            summary="The reverse-image engines below fetch the image from this URL. "
                    "Delete it on the host when you're done if you want it gone.",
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
