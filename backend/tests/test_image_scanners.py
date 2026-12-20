"""Tests for the image scan pipeline."""
from __future__ import annotations

import io
from urllib.parse import quote

import pytest

from app.core.config import settings
from app.core.models import ScanStatus, Severity
from app.scanners import image_scanners


# A 1x1 JPEG with an embedded GPS EXIF block (lat 37.774929 N, lon -122.419418 W).
# Regenerated with piexif in a scratchpad; stored hex-encoded to keep this
# file text-only and deterministic.
def _tiny_jpeg_with_gps() -> bytes:
    # Rather than hand-crafting raw EXIF, we synthesize one with the
    # standard library at test time. Falls back to a plain JPEG if PIL
    # isn't available in the test env.
    try:
        from PIL import Image
        import piexif
    except ImportError:
        pytest.skip("Pillow/piexif not available; skipping EXIF-fixture test")

    img = Image.new("RGB", (1, 1), color=(255, 0, 0))
    def dms(v: float):
        v = abs(v)
        d = int(v)
        m = int((v - d) * 60)
        s = int(((v - d) * 60 - m) * 60 * 10000)
        return ((d, 1), (m, 1), (s, 10000))
    exif = {
        "GPS": {
            piexif.GPSIFD.GPSLatitudeRef: b"N",
            piexif.GPSIFD.GPSLatitude: dms(37.774929),
            piexif.GPSIFD.GPSLongitudeRef: b"W",
            piexif.GPSIFD.GPSLongitude: dms(122.419418),
        },
        "0th": {
            piexif.ImageIFD.Make: b"TestCamera",
            piexif.ImageIFD.Model: b"UnitTest Model X",
        },
        "Exif": {},
        "1st": {},
        "thumbnail": None,
    }
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=piexif.dump(exif))
    return buf.getvalue()


def test_exif_hits_detects_gps_and_camera() -> None:
    data = _tiny_jpeg_with_gps()
    hits = image_scanners._exif_hits(data)

    sources = {h.source + ":" + h.category for h in hits}
    assert "exif:geolocation" in sources
    assert "exif:camera" in sources

    gps = next(h for h in hits if h.category == "geolocation")
    assert gps.severity == Severity.HIGH
    assert abs(gps.data["lat"] - 37.774929) < 0.01
    assert abs(gps.data["lon"] - (-122.419418)) < 0.01
    assert gps.url and "openstreetmap.org" in gps.url


def test_exif_hits_empty_for_non_image_bytes() -> None:
    assert image_scanners._exif_hits(b"not an image") == []


def test_launcher_hits_build_correct_urls() -> None:
    hosted = "https://files.example.com/a b.jpg"
    hits = image_scanners._launcher_hits(hosted)

    sources = [h.source for h in hits]
    assert sources == ["google_lens", "yandex", "tineye", "bing"]

    encoded = quote(hosted, safe="")
    assert all(h.url and encoded in h.url for h in hits)
    assert all(h.status == ScanStatus.FOUND for h in hits)
    assert all(h.category == "reverse_image" for h in hits)


def test_image_scanner_info_reflects_host_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "image_host", "none")
    info = image_scanners.image_scanner_info()
    launchers = {i["name"]: i["available"] for i in info if i["name"] != "exif"}
    assert all(v is False for v in launchers.values())
    exif = next(i for i in info if i["name"] == "exif")
    assert exif["available"] is True

    monkeypatch.setattr(settings, "image_host", "catbox")
    info = image_scanners.image_scanner_info()
    assert all(i["available"] for i in info)


def test_detect_image_extension_reads_magic_bytes() -> None:
    detect = image_scanners._detect_image_extension
    assert detect(b"\xff\xd8\xff\xe0" + b"\x00" * 20) == ".jpg"
    assert detect(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20) == ".png"
    assert detect(b"RIFF\x00\x00\x00\x00WEBPVP8 ") == ".webp"
    assert detect(b"GIF89a" + b"\x00" * 10) == ".gif"
    heic = b"\x00\x00\x00\x20ftypheic" + b"\x00" * 10
    assert detect(heic) == ".heic"


def test_detect_image_extension_falls_back_to_content_type() -> None:
    assert image_scanners._detect_image_extension(b"xx", "image/png") == ".png"
    assert image_scanners._detect_image_extension(b"xx", "IMAGE/JPEG") == ".jpg"
    # Unknown content-type and unrecognizable bytes default to .jpg.
    assert image_scanners._detect_image_extension(b"xx", None) == ".jpg"


def test_ensure_extension_leaves_well_formed_names_alone() -> None:
    assert image_scanners._ensure_extension("photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 10) \
        == "photo.png"


def test_ensure_extension_appends_when_missing() -> None:
    assert image_scanners._ensure_extension("12345", b"\xff\xd8\xff\xe0" + b"\x00" * 20) \
        == "12345.jpg"
    assert image_scanners._ensure_extension("noext.", b"\x89PNG\r\n\x1a\n" + b"\x00" * 10) \
        == "noext.png"


async def test_run_image_scan_with_host_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "image_host", "none")
    data = _tiny_jpeg_with_gps()
    result = await image_scanners.run_image_scan(data, "fixture.jpg")

    assert result.scan_type == "image"
    assert result.target == "fixture.jpg"
    assert result.errors == []
    # No launcher hits and no hosted-copy hit when upload is off.
    categories = {h.category for h in result.hits}
    assert "reverse_image" not in categories
    assert "hosted_copy" not in categories
    # EXIF still runs locally.
    assert "geolocation" in categories
