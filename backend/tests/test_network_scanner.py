"""Tests for the network (port + camera) scan pipeline."""
from __future__ import annotations

import asyncio
import ipaddress

import pytest

from app.core.config import settings
from app.core.models import ScanStatus, Severity
from app.scanners import network_scanner as ns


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
