"""Tests for the network (port + camera) scan pipeline."""
from __future__ import annotations

import asyncio
import ipaddress

import pytest

from app.core.config import settings
from app.core.models import ScanStatus, Severity
from app.scanners import network_scanner as ns


@pytest.fixture(autouse=True)
def _mdns_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests from reaching for real multicast — individual tests
    that exercise the mDNS branch opt in by stubbing `discover_mdns`
    and flipping the setting back on."""
    monkeypatch.setattr(settings, "network_scan_mdns_enabled", False)


# --------------------------------------------------------------------------- #
# Target parsing + privacy guard
# --------------------------------------------------------------------------- #

def test_resolve_target_single_ip() -> None:
    net = ns._resolve_target("192.168.0.22")
    assert isinstance(net, ipaddress.IPv4Network)
    assert str(net) == "192.168.0.22/32"


def test_resolve_target_cidr() -> None:
    net = ns._resolve_target("10.0.0.0/30")
    assert str(net) == "10.0.0.0/30"


def test_resolve_target_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        ns._resolve_target("not-a-host-and-no-tld")


def test_is_private_network_true_for_rfc1918() -> None:
    assert ns._is_private_network(ipaddress.ip_network("192.168.1.0/24"))
    assert ns._is_private_network(ipaddress.ip_network("10.0.0.0/8"))
    assert ns._is_private_network(ipaddress.ip_network("172.16.0.0/16"))
    assert ns._is_private_network(ipaddress.ip_network("127.0.0.1/32"))


def test_is_private_network_false_for_public() -> None:
    assert not ns._is_private_network(ipaddress.ip_network("8.8.8.8/32"))
    assert not ns._is_private_network(ipaddress.ip_network("1.1.1.0/24"))


def test_hosts_single_32() -> None:
    assert ns._hosts(ipaddress.ip_network("192.168.1.5/32")) == ["192.168.1.5"]


def test_hosts_small_cidr() -> None:
    hosts = ns._hosts(ipaddress.ip_network("192.168.1.0/30"))
    # /30 => .0 network, .1, .2, .3 broadcast; .hosts() gives .1, .2
    assert hosts == ["192.168.1.1", "192.168.1.2"]


# --------------------------------------------------------------------------- #
# Vendor match
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "blob, expected",
    [
        ("Server: App-webs/", "Hikvision"),
        ("Server: webs - DVR", "Dahua"),
        ("WWW-Authenticate: Digest realm=\"AXIS M3045\"", "Axis"),
        ("<title>Foscam Login</title>", "Foscam"),
        ("Server: Amcrest IP Camera v1", "Amcrest"),
        ("Server: Linux, HTTP/1.1, DIR-865L Ver 1.08", "D-Link"),
        ("User-Agent: airos-cam", "Ubiquiti"),
        ("<title>Reolink NVR</title>", "Reolink"),
        ("Server: XiongMai uc-httpd 1.0.0", "Xiongmai / XMEye"),
        ("<title>IP Camera</title>", "generic IP camera"),
    ],
)
def test_vendor_match_hits(blob: str, expected: str) -> None:
    assert ns._vendor_match([blob]) == expected


def test_vendor_match_no_match() -> None:
    assert ns._vendor_match(["Server: nginx/1.25", "<title>Welcome</title>"]) is None


def test_vendor_match_handles_none_entries() -> None:
    assert ns._vendor_match([None, None, "Dahua DVR"]) == "Dahua"


# --------------------------------------------------------------------------- #
# Integration: the guard rails short-circuit without touching the network
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_run_network_scan_refuses_public_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "allow_public_network_scan", False)
    r = await ns.run_network_scan("8.8.8.8")
    assert r.scan_type == "network"
    assert len(r.hits) == 1
    hit = r.hits[0]
    assert hit.status == ScanStatus.ERROR
    assert hit.severity == Severity.HIGH
    assert "private" in hit.title.lower()


@pytest.mark.asyncio
async def test_run_network_scan_rejects_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "network_scan_max_hosts", 4)
    r = await ns.run_network_scan("192.168.0.0/24")
    assert len(r.hits) == 1
    assert r.hits[0].status == ScanStatus.ERROR
    assert "too large" in r.hits[0].title.lower()


@pytest.mark.asyncio
async def test_run_network_scan_invalid_target_returns_error_hit() -> None:
    r = await ns.run_network_scan("   ")
    assert len(r.hits) == 1
    assert r.hits[0].status == ScanStatus.ERROR
    assert r.hits[0].category == "input"


@pytest.mark.asyncio
async def test_run_network_scan_sweeps_private_when_all_ports_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A /32 against a stub that returns 'closed' should produce one
    summary Hit saying 0 responsive hosts."""
    async def _closed(*_a, **_kw) -> bool:
        return False
    monkeypatch.setattr(ns, "_tcp_probe", _closed)
    r = await ns.run_network_scan("10.0.0.1")
    assert r.scan_type == "network"
    assert len(r.hits) == 1
    summary = r.hits[0]
    assert summary.category == "summary"
    assert summary.data["responsive_hosts"] == 0
    assert summary.data["camera_hosts"] == 0


@pytest.mark.asyncio
async def test_run_network_scan_mdns_only_camera(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Ring doorbell keeps every TCP port closed on the LAN but
    advertises itself over mDNS. The scan should still identify it."""
    async def _all_closed(*_a, **_kw) -> bool:
        return False

    async def _fake_mdns(_duration: float) -> list[dict]:
        return [{
            "service_type": "_hap._tcp.local.",
            "name": "Ring Doorbell Pro 1234._hap._tcp.local.",
            "server": "Ring-1234.local.",
            "port": 8080,
            "addresses": ["192.168.1.42"],
        }]

    monkeypatch.setattr(settings, "network_scan_mdns_enabled", True)
    monkeypatch.setattr(ns, "_tcp_probe", _all_closed)
    monkeypatch.setattr(ns, "discover_mdns", _fake_mdns)

    r = await ns.run_network_scan("192.168.1.42")
    kinds = [h.category for h in r.hits]
    assert "summary" in kinds
    assert "camera" in kinds
    cam = next(h for h in r.hits if h.category == "camera")
    assert "Ring" in (cam.summary or "")
    assert cam.severity == Severity.MEDIUM  # mDNS-only is medium, TCP is high


@pytest.mark.asyncio
async def test_run_network_scan_mdns_outside_range_is_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Chromecast at 192.168.0.5 should NOT contaminate a scan of
    192.168.1.0/30."""
    async def _all_closed(*_a, **_kw) -> bool:
        return False

    async def _fake_mdns(_duration: float) -> list[dict]:
        return [{
            "service_type": "_googlecast._tcp.local.",
            "name": "Living Room._googlecast._tcp.local.",
            "server": "living-room.local.",
            "port": 8009,
            "addresses": ["192.168.0.5"],  # outside the /30 we'll scan
        }]

    monkeypatch.setattr(settings, "network_scan_mdns_enabled", True)
    monkeypatch.setattr(ns, "_tcp_probe", _all_closed)
    monkeypatch.setattr(ns, "discover_mdns", _fake_mdns)

    r = await ns.run_network_scan("192.168.1.0/30")
    # No camera hits; just the summary.
    categories = [h.category for h in r.hits]
    assert "camera" not in categories
    summary = next(h for h in r.hits if h.category == "summary")
    assert summary.data["camera_hosts"] == 0


@pytest.mark.asyncio
async def test_run_network_scan_mdns_promotes_tcp_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Hikvision at 192.168.1.10 answers port 80 AND advertises via
    mDNS. Both detection paths agree; we get one camera Hit, not two."""
    async def _one_port_open(_host: str, port: int, _timeout: float) -> bool:
        return port == 80

    async def _fake_http_fp(_client, _scheme, host, port) -> dict:
        return {"status": 200, "server": "nginx", "title": "Login", "url": f"http://{host}:{port}/"}

    async def _fake_mdns(_duration: float) -> list[dict]:
        return [{
            "service_type": "_hikvision._tcp.local.",
            "name": "DS-2CD2342WD._hikvision._tcp.local.",
            "server": "ds2cd.local.",
            "port": 80,
            "addresses": ["192.168.1.10"],
        }]

    monkeypatch.setattr(settings, "network_scan_mdns_enabled", True)
    monkeypatch.setattr(ns, "_tcp_probe", _one_port_open)
    monkeypatch.setattr(ns, "_http_fingerprint", _fake_http_fp)
    monkeypatch.setattr(ns, "discover_mdns", _fake_mdns)

    r = await ns.run_network_scan("192.168.1.10")
    cams = [h for h in r.hits if h.category == "camera"]
    assert len(cams) == 1
    # TCP-visible promotion keeps severity HIGH (admin panel reachable)
    assert cams[0].severity == Severity.HIGH


# --------------------------------------------------------------------------- #
# New port coverage + banner grabs
# --------------------------------------------------------------------------- #

def test_all_ports_covers_the_extended_set() -> None:
    """Regression check so the port list doesn't silently shrink again."""
    expected_subset = {
        21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 554,
        3389, 5555, 5900, 7547, 8000, 8080, 8443, 9100, 32400, 37777, 34567,
    }
    assert expected_subset.issubset(set(ns._ALL_PORTS))


def test_http_ports_includes_cwmp_and_plex() -> None:
    assert 7547 in ns.HTTP_PORTS
    assert 32400 in ns.HTTP_PORTS


def test_passive_banner_ports_speak_first_only() -> None:
    """HTTP/RTSP have their own fingerprint; passive set stays passive."""
    expected = {21, 22, 23, 25, 110, 143, 5900}
    assert ns.PASSIVE_BANNER_PORTS == expected
    assert ns.PASSIVE_BANNER_PORTS.isdisjoint(ns.HTTP_PORTS)
    assert ns.PASSIVE_BANNER_PORTS.isdisjoint(ns.HTTPS_PORTS)
    assert ns.PASSIVE_BANNER_PORTS.isdisjoint(ns.RTSP_PORTS)


@pytest.mark.asyncio
async def test_passive_banner_grabbed_on_ssh_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _only_22(_host: str, port: int, _timeout: float) -> bool:
        return port == 22

    async def _fake_banner(host: str, port: int, timeout: float = 3.0) -> dict:
        return {"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4", "error": None}

    monkeypatch.setattr(ns, "_tcp_probe", _only_22)
    monkeypatch.setattr(ns, "_passive_banner", _fake_banner)
    r = await ns.run_network_scan("192.168.1.30")
    host_hit = next(h for h in r.hits if h.category == "host")
    assert "SSH-2.0-OpenSSH_9.6p1" in (host_hit.summary or "")
    # Still not flagged as a camera (no camera indicator was present).
    assert not any(h.category == "camera" for h in r.hits)


@pytest.mark.asyncio
async def test_plex_port_fingerprinted_via_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _only_32400(_host: str, port: int, _timeout: float) -> bool:
        return port == 32400

    async def _fake_http(_client, _scheme, host, port) -> dict:
        return {"status": 401, "server": "Plex/1.40.4.8679",
                "www_authenticate": None, "title": None,
                "url": f"http://{host}:{port}/"}

    monkeypatch.setattr(ns, "_tcp_probe", _only_32400)
    monkeypatch.setattr(ns, "_http_fingerprint", _fake_http)
    r = await ns.run_network_scan("192.168.1.40")
    host_hit = next(h for h in r.hits if h.category == "host")
    assert "Plex/1.40.4.8679" in (host_hit.summary or "")
    assert not any(h.category == "camera" for h in r.hits)


# --------------------------------------------------------------------------- #
# False-positive guard: port 8000 alone must not mark a host as a camera
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_port_8000_alone_is_not_a_camera(monkeypatch: pytest.MonkeyPatch) -> None:
    """Our own backend runs on port 8000; a plain uvicorn response must
    not get flagged as a camera. Only a vendor banner match should do that."""
    async def _only_8000(_host: str, port: int, _timeout: float) -> bool:
        return port == 8000

    async def _fake_http_fp(_client, _scheme, host, port) -> dict:
        return {
            "status": 401,
            "server": "uvicorn",
            "www_authenticate": "Bearer",
            "title": None,
            "url": f"http://{host}:{port}/",
        }

    monkeypatch.setattr(ns, "_tcp_probe", _only_8000)
    monkeypatch.setattr(ns, "_http_fingerprint", _fake_http_fp)
    r = await ns.run_network_scan("192.168.1.50")
    kinds = [h.category for h in r.hits]
    assert "camera" not in kinds, f"port 8000 alone falsely flagged as camera: {r.hits}"
    summary = next(h for h in r.hits if h.category == "summary")
    assert summary.data["camera_hosts"] == 0


# --------------------------------------------------------------------------- #
# RTSP path discovery
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_discover_rtsp_path_prefers_vendor_specific(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    async def _fake_describe(_host: str, _port: int, path: str, timeout: float = 3.0):
        calls.append(path)
        # Hikvision default main stream
        if path == "/Streaming/Channels/101":
            return 200
        return 404

    monkeypatch.setattr(ns, "_rtsp_describe", _fake_describe)
    stream = await ns._discover_rtsp_path("192.168.1.10", 554, "Hikvision")
    assert stream is not None
    assert stream["path"] == "/Streaming/Channels/101"
    assert stream["status"] == 200
    assert stream["auth_required"] is False
    assert stream["url"] == "rtsp://192.168.1.10:554/Streaming/Channels/101"
    # Should have tried the vendor-specific one first.
    assert calls[0] == "/Streaming/Channels/101"


@pytest.mark.asyncio
async def test_discover_rtsp_path_401_counts_as_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_describe(_host, _port, path, timeout=3.0):
        return 401 if path == "/cam/realmonitor?channel=1&subtype=0" else 404

    monkeypatch.setattr(ns, "_rtsp_describe", _fake_describe)
    stream = await ns._discover_rtsp_path("192.168.1.11", 554, "Dahua")
    assert stream is not None
    assert stream["auth_required"] is True
    assert stream["status"] == 401


@pytest.mark.asyncio
async def test_discover_rtsp_path_returns_none_on_all_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_describe(*_a, **_kw):
        return 404
    monkeypatch.setattr(ns, "_rtsp_describe", _fake_describe)
    assert await ns._discover_rtsp_path("192.168.1.12", 554, None) is None


@pytest.mark.asyncio
async def test_discover_rtsp_path_falls_back_to_generics_when_vendor_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried: list[str] = []

    async def _fake_describe(_host, _port, path, timeout=3.0):
        tried.append(path)
        return 200 if path == "/live" else 404

    monkeypatch.setattr(ns, "_rtsp_describe", _fake_describe)
    stream = await ns._discover_rtsp_path("192.168.1.13", 554, None)
    assert stream and stream["path"] == "/live"
    # /live is in the generic list.
    assert "/live" in tried


@pytest.mark.asyncio
async def test_camera_hit_carries_discovered_stream_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _one_port_open(_host: str, port: int, _timeout: float) -> bool:
        return port == 554  # only RTSP open — classic headless cam

    async def _fake_rtsp_fp(host, port, timeout=4.0) -> dict:
        return {
            "banner": "RTSP/1.0 200 OK",
            "server": "Hikvision-Webs",
            "public": "OPTIONS, DESCRIBE, SETUP, PLAY",
            "error": None,
            "url": f"rtsp://{host}:{port}/",
        }

    async def _fake_describe(_host, _port, path, timeout=3.0):
        return 401 if path == "/Streaming/Channels/101" else 404

    monkeypatch.setattr(ns, "_tcp_probe", _one_port_open)
    monkeypatch.setattr(ns, "_rtsp_fingerprint", _fake_rtsp_fp)
    monkeypatch.setattr(ns, "_rtsp_describe", _fake_describe)

    r = await ns.run_network_scan("192.168.1.20")
    cam = next(h for h in r.hits if h.category == "camera")
    assert "rtsp://192.168.1.20:554/Streaming/Channels/101" in (cam.summary or "")
    assert "auth required" in (cam.summary or "")
    assert cam.url == "rtsp://192.168.1.20:554/Streaming/Channels/101"
    assert 554 in cam.data["rtsp_streams"]


# --------------------------------------------------------------------------- #
# mDNS classifier
# --------------------------------------------------------------------------- #

from app.scanners import mdns_scanner as mds


@pytest.mark.parametrize(
    "rec, expected",
    [
        ({"service_type": "_hap._tcp.local.", "name": "Ring Doorbell._hap._tcp.local.", "server": "ring-1234.local."},
         "Ring"),
        ({"service_type": "_wyze._tcp.local.", "name": "WyzeCam v3._wyze._tcp.local.", "server": "wyzecam.local."},
         "Wyze"),
        ({"service_type": "_eufy._tcp.local.", "name": "HomeBase 3._eufy._tcp.local.", "server": "homebase3.local."},
         "Eufy"),
        ({"service_type": "_hap._tcp.local.", "name": "Arlo Pro 4._hap._tcp.local.", "server": "arlopro.local."},
         "Arlo"),
        ({"service_type": "_nest-cam._tcp.local.", "name": "Front Door._nest-cam._tcp.local.", "server": "nest.local."},
         "Nest"),
        ({"service_type": "_rtsp._tcp.local.", "name": "Living room._rtsp._tcp.local.", "server": "reolink-rlc.local."},
         "Reolink"),
        ({"service_type": "_axis-video._tcp.local.", "name": "AXIS M3045._axis-video._tcp.local.", "server": "axis.local."},
         "Axis"),
    ],
)
def test_mdns_classify_consumer_cams(rec: dict, expected: str) -> None:
    assert mds.classify_mdns_record(rec) == expected


def test_mdns_classify_ignores_non_cameras() -> None:
    rec = {
        "service_type": "_googlecast._tcp.local.",
        "name": "Living Room TV._googlecast._tcp.local.",
        "server": "chromecast-1234.local.",
    }
    assert mds.classify_mdns_record(rec) is None


@pytest.mark.asyncio
async def test_run_network_scan_detects_hikvision(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stub that reports port 80 open and returns a Hikvision banner
    should produce a camera hit."""
    async def _one_port_open(_host: str, port: int, _timeout: float) -> bool:
        return port == 80

    async def _fake_http_fp(_client, _scheme, host, port) -> dict:
        return {
            "status": 401,
            "server": "App-webs/",
            "www_authenticate": 'Digest realm="Hikvision"',
            "title": "Hikvision DVR Login",
            "url": f"http://{host}:{port}/",
        }

    monkeypatch.setattr(ns, "_tcp_probe", _one_port_open)
    monkeypatch.setattr(ns, "_http_fingerprint", _fake_http_fp)
    r = await ns.run_network_scan("192.168.1.10")

    kinds = [h.category for h in r.hits]
    assert "summary" in kinds
    assert "host" in kinds
    assert "camera" in kinds
    camera = next(h for h in r.hits if h.category == "camera")
    assert camera.severity == Severity.HIGH
    assert camera.url == "http://192.168.1.10:80/"
    assert "Hikvision" in (camera.summary or "")
