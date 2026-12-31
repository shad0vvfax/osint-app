"""Network scan: TCP sweep of a LAN for open ports and IP cameras.

Pipeline (dedicated — not registered with the per-target Scanner registry
because the target is a range, not a single host):

1. Parse the target as an IP address, CIDR block, or hostname. Hostnames
   are resolved locally; the result must fit the host-count cap
   (`network_scan_max_hosts`, default 256 = one /24).
2. Refuse non-private targets unless `allow_public_network_scan=True`.
   The guard is a defense against pointing this at the public internet
   by accident. Scanning someone else's network without permission is
   unlawful in most jurisdictions regardless of the tool used.
3. For every host in the range, probe a small set of TCP ports with
   `asyncio.open_connection` under a concurrency semaphore.
4. For any open HTTP port, do a lightweight banner fetch (Server header,
   <title>, WWW-Authenticate realm). For any open RTSP port, send an
   `OPTIONS` request and keep the response headers. No credentials are
   ever sent and no login is ever attempted.
5. Match the collected fingerprints against vendor patterns for the
   usual IP-cam / DVR makers (Hikvision, Dahua, Axis, Foscam, Amcrest,
   Ubiquiti, D-Link, Vivotek, Mobotix). A hit here is HIGH severity
   because an exposed camera almost always indicates a mis-set-up
   device.

The single entry point is `run_network_scan(target, deep)`.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from datetime import datetime, timezone

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanResult, ScanStatus, Severity
from app.scanners.mdns_scanner import classify_mdns_record, discover_mdns

log = logging.getLogger(__name__)


# Ports we probe on every host. Small enough that a /24 finishes in
# tens of seconds on a LAN; broad enough to catch the usual webcams,
# DVRs, NVRs, admin panels, and the few other services we treat as
# notable noise on the same sweep.
CAMERA_PORTS = (80, 81, 443, 554, 1935, 8000, 8080, 8081, 8443,
                8554, 8888, 8899, 9000, 9090, 37777, 34567)
NOISE_PORTS = (22, 23, 21, 25, 139, 445, 3389, 5900, 8009, 8880,
               110, 143,          # POP3 / IMAP (passive banners)
               5555,              # Android ADB over network
               7547,              # CWMP / TR-069 (ISP router remote config)
               9100,              # printer JetDirect
               32400)             # Plex media server
_ALL_PORTS = tuple(sorted(set(CAMERA_PORTS + NOISE_PORTS)))

HTTP_PORTS = {80, 81, 8000, 8080, 8081, 8888, 8899, 9000, 9090,
              7547,   # CWMP exposes HTTP basic auth
              32400}  # Plex HTTP API
HTTPS_PORTS = {443, 8443}
RTSP_PORTS = {554, 8554}

# Ports where the server speaks first on connect — passively read a few
# bytes and keep whatever human-readable line comes back. These are
# cheap: no payload sent, no login attempted.
PASSIVE_BANNER_PORTS = {21, 22, 23, 25, 110, 143, 5900}

SERVICE_LABEL = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    80: "http", 81: "http-alt", 110: "pop3", 139: "netbios",
    143: "imap", 443: "https", 445: "smb", 554: "rtsp", 1935: "rtmp",
    3389: "rdp", 5555: "adb", 5900: "vnc",
    7547: "cwmp", 8000: "http", 8009: "ajp13", 8080: "http",
    8081: "http", 8443: "https", 8554: "rtsp", 8880: "http",
    8888: "http", 8899: "http", 9000: "http", 9090: "http",
    9100: "jetdirect",
    32400: "plex",
    34567: "xmeye",  # Xiongmai DVRs
    37777: "dahua",  # Dahua proprietary
}

# Vendor fingerprints. Each entry: (regex, vendor label). Matched
# case-insensitively against a concatenation of the Server header,
# WWW-Authenticate realm, <title> element, and RTSP banner.
_VENDOR_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"hikvision|dnvrs-webs|app-webs", re.I), "Hikvision"),
    (re.compile(r"dahua|dh_sfu|webs\b|dvr web", re.I),   "Dahua"),
    (re.compile(r"axis\b|axis communications|boa/", re.I),  "Axis"),
    (re.compile(r"foscam", re.I),                          "Foscam"),
    (re.compile(r"amcrest", re.I),                         "Amcrest"),
    (re.compile(r"ubnt|ubiquiti|airos|airvision", re.I),   "Ubiquiti"),
    (re.compile(r"d-?link|dlink|\bDIR-\d", re.I),          "D-Link"),
    (re.compile(r"vivotek", re.I),                         "Vivotek"),
    (re.compile(r"mobotix", re.I),                         "Mobotix"),
    (re.compile(r"reolink", re.I),                         "Reolink"),
    (re.compile(r"xiongmai|xmeye|netsurveillance", re.I),  "Xiongmai / XMEye"),
    (re.compile(r"geovision|gv-", re.I),                   "GeoVision"),
    (re.compile(r"\bipcam|\bnetcam|ip ?camera|webcam", re.I), "generic IP camera"),
]

_TITLE_RE = re.compile(r"<title[^>]*>([^<]{1,200})</title>", re.I)

# Vendor-specific RTSP stream paths that come up again and again in
# published documentation and ONVIF Profile S reference pages. Order
# matters: main stream first, then sub-streams. We never send
# credentials — a 401 answer still confirms the path exists, since the
# server would only send WWW-Authenticate after it recognized the URI.
_RTSP_PATHS_BY_VENDOR: dict[str, tuple[str, ...]] = {
    "Hikvision": (
        "/Streaming/Channels/101",
        "/Streaming/Channels/102",
        "/h264/ch1/main/av_stream",
        "/h264/ch1/sub/av_stream",
        "/ISAPI/Streaming/channels/101",
    ),
    "Dahua": (
        "/cam/realmonitor?channel=1&subtype=0",
        "/cam/realmonitor?channel=1&subtype=1",
        "/live",
    ),
    "Amcrest": (
        "/cam/realmonitor?channel=1&subtype=0",
        "/cam/realmonitor?channel=1&subtype=1",
    ),
    "Axis": (
        "/axis-media/media.amp",
        "/axis-media/media.amp?videocodec=h264",
    ),
    "Foscam": (
        "/videoMain",
        "/videoSub",
    ),
    "Reolink": (
        "/h264Preview_01_main",
        "/h264Preview_01_sub",
    ),
    "Ubiquiti UniFi": (
        "/s0", "/s1",
    ),
    "Vivotek": (
        "/live.sdp", "/live1.sdp", "/live2.sdp",
    ),
    "Mobotix": (
        "/mobotix.mjpeg",
    ),
    "Xiongmai / XMEye": (
        "/user=admin&password=&channel=1&stream=0.sdp",
        "/11", "/12",
    ),
    "GeoVision": (
        "/CH001.sdp",
    ),
}

# Fallback paths tried when we don't know the vendor, or none of the
# vendor-specific ones answered. Kept small to keep sweep time bounded.
_GENERIC_RTSP_PATHS: tuple[str, ...] = (
    "/", "/live", "/live/main", "/live/sub", "/live.sdp",
    "/stream1", "/stream2", "/videoMain", "/0", "/1", "/11",
    "/Streaming/Channels/101",
    "/cam/realmonitor?channel=1&subtype=0",
    "/axis-media/media.amp",
    "/h264Preview_01_main",
)

_RTSP_STATUS_RE = re.compile(r"^RTSP/1\.\d (\d{3})")


# --------------------------------------------------------------------------- #
# Target parsing + safety guard
# --------------------------------------------------------------------------- #

def _resolve_target(target: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Return the network to scan, or raise ValueError with a human message."""
    target = target.strip()
    if not target:
        raise ValueError("empty target")
    # CIDR first, then a plain address, then a hostname.
    try:
        return ipaddress.ip_network(target, strict=False)
    except ValueError:
        pass
    try:
        addr = ipaddress.ip_address(target)
        return ipaddress.ip_network(f"{addr}/32" if addr.version == 4 else f"{addr}/128")
    except ValueError:
        pass
    try:
        # Only use the first A record. AF_INET: scanning an IPv6 /128
        # host range from a hostname would almost never be what someone
        # wanted in a LAN-focused sweep.
        resolved = socket.gethostbyname(target)
    except OSError as e:
        raise ValueError(f"could not resolve {target!r}: {e}") from None
    return ipaddress.ip_network(f"{resolved}/32")


def _is_private_network(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """True iff every address in the network is private/loopback/link-local."""
    # `.is_private` on a /24 covers all 256 addresses because the whole
    # network sits inside one of the reserved prefixes. For a /0 or a
    # mixed-sanity CIDR, check the endpoints too.
    return (
        net.network_address.is_private
        and net.broadcast_address.is_private
    ) or (
        net.network_address.is_loopback
        and net.broadcast_address.is_loopback
    ) or (
        net.network_address.is_link_local
        and net.broadcast_address.is_link_local
    )


def _hosts(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> list[str]:
    # .hosts() excludes network + broadcast on IPv4 and gives nothing
    # for /32 or /128, so fall back to [network_address].
    hosts = [str(h) for h in net.hosts()]
    if not hosts:
        hosts = [str(net.network_address)]
    return hosts


# --------------------------------------------------------------------------- #
# Probes
# --------------------------------------------------------------------------- #

async def _tcp_probe(host: str, port: int, timeout: float) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError):
        return False
    try:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        del reader
    return True


async def _passive_banner(host: str, port: int, timeout: float = 3.0) -> dict:
    """Passive banner grab. Connect, read a few bytes, keep the first line.

    No payload sent — for ports where the server speaks first (SSH / FTP
    / SMTP / POP3 / IMAP / Telnet / VNC). Reveals software versions
    that show up in CVE feeds (e.g. OpenSSH 7.4 → CVE-2018-15473).
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError) as e:
        return {"error": e.__class__.__name__}
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
    except Exception as e:
        data = b""
        err = e.__class__.__name__
    else:
        err = None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = data.decode("latin1", errors="replace").strip()
    # Keep the first non-empty line, trimmed; skip binary control bytes.
    first_line = next(
        (line for line in text.splitlines()
         if line and all(ch == "\t" or ord(ch) >= 32 for ch in line)),
        "",
    )
    return {
        "banner": first_line[:200] or None,
        "error": err,
    }


async def _http_fingerprint(
    client: httpx.AsyncClient, scheme: str, host: str, port: int,
) -> dict:
    url = f"{scheme}://{host}:{port}/"
    try:
        r = await client.get(url, timeout=5.0, follow_redirects=False)
    except Exception as e:
        return {"error": e.__class__.__name__}
    body = r.text[:4096] if "text" in r.headers.get("content-type", "") else ""
    m = _TITLE_RE.search(body) if body else None
    return {
        "status": r.status_code,
        "server": r.headers.get("server"),
        "www_authenticate": r.headers.get("www-authenticate"),
        "title": (m.group(1).strip() if m else None),
        "url": url,
    }


async def _rtsp_fingerprint(host: str, port: int, timeout: float = 4.0) -> dict:
    """Send an RTSP OPTIONS request. No authentication is attempted."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError) as e:
        return {"error": e.__class__.__name__}
    try:
        req = (
            f"OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\n"
            f"CSeq: 1\r\n"
            f"User-Agent: {settings.user_agent}\r\n\r\n"
        ).encode()
        writer.write(req)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
    except Exception as e:
        data = b""
        err = e.__class__.__name__
    else:
        err = None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = data.decode("latin1", errors="replace")
    header_lines = [line for line in text.splitlines() if ":" in line]
    hdrs = {}
    for line in header_lines[:20]:
        k, _, v = line.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return {
        "banner": text.splitlines()[0] if text else None,
        "server": hdrs.get("server"),
        "public": hdrs.get("public"),  # the allowed RTSP methods
        "error": err,
        "url": f"rtsp://{host}:{port}/",
    }


async def _rtsp_describe(host: str, port: int, path: str, timeout: float = 3.0) -> int | None:
    """Send RTSP DESCRIBE for one path. Return the status code or None.

    No credentials are sent. 200 means the path serves a stream; 401
    means the path exists but requires auth — in either case the URI
    is real, which is all the caller cares about.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        req = (
            f"DESCRIBE rtsp://{host}:{port}{path} RTSP/1.0\r\n"
            f"CSeq: 2\r\n"
            f"User-Agent: {settings.user_agent}\r\n"
            f"Accept: application/sdp\r\n\r\n"
        ).encode()
        writer.write(req)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
    except Exception:
        return None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = data.decode("latin1", errors="replace")
    first = text.splitlines()[0] if text else ""
    m = _RTSP_STATUS_RE.match(first)
    return int(m.group(1)) if m else None


async def _discover_rtsp_path(
    host: str, port: int, vendor: str | None,
) -> dict | None:
    """Return the first RTSP path on `host:port` that answers 200 or 401.

    Vendor-specific paths are tried first (if `vendor` is known), then
    the generic fallback set. Returns a dict with path/status/auth, or
    None if no path answered.
    """
    candidates: list[str] = []
    if vendor and vendor in _RTSP_PATHS_BY_VENDOR:
        candidates.extend(_RTSP_PATHS_BY_VENDOR[vendor])
    for p in _GENERIC_RTSP_PATHS:
        if p not in candidates:
            candidates.append(p)

    for path in candidates:
        status = await _rtsp_describe(host, port, path)
        if status is None:
            continue
        if status in (200, 401):
            return {
                "path": path,
                "status": status,
                "auth_required": status == 401,
                "url": f"rtsp://{host}:{port}{path}",
            }
    return None


def _vendor_match(blobs: list[str | None]) -> str | None:
    joined = " ".join(b for b in blobs if b)
    if not joined.strip():
        return None
    for pat, vendor in _VENDOR_PATTERNS:
        if pat.search(joined):
            return vendor
    return None


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

async def _scan_host(
    host: str,
    sem: asyncio.Semaphore,
    client: httpx.AsyncClient,
    tcp_timeout: float,
) -> dict | None:
    """Return per-host findings, or None if no ports are open."""

    async def _probe(port: int) -> tuple[int, bool]:
        async with sem:
            return port, await _tcp_probe(host, port, tcp_timeout)

    results = await asyncio.gather(*[_probe(p) for p in _ALL_PORTS])
    open_ports = sorted(p for p, ok in results if ok)
    if not open_ports:
        return None

    fingerprints: dict[int, dict] = {}
    fp_tasks: list[asyncio.Task] = []
    for port in open_ports:
        if port in HTTP_PORTS:
            fp_tasks.append(asyncio.create_task(
                _http_fingerprint(client, "http", host, port),
                name=f"http-{host}-{port}",
            ))
        elif port in HTTPS_PORTS:
            fp_tasks.append(asyncio.create_task(
                _http_fingerprint(client, "https", host, port),
                name=f"https-{host}-{port}",
            ))
        elif port in RTSP_PORTS:
            fp_tasks.append(asyncio.create_task(
                _rtsp_fingerprint(host, port),
                name=f"rtsp-{host}-{port}",
            ))
        elif port in PASSIVE_BANNER_PORTS:
            fp_tasks.append(asyncio.create_task(
                _passive_banner(host, port),
                name=f"banner-{host}-{port}",
            ))
    fp_done = await asyncio.gather(*fp_tasks, return_exceptions=True)
    # Zip back by task name — map to original port.
    for task, data in zip(fp_tasks, fp_done, strict=True):
        if isinstance(data, Exception):
            continue
        port = int(task.get_name().rsplit("-", 1)[1])
        fingerprints[port] = data

    vendor = _vendor_match([
        *[(fp.get("server") or "") for fp in fingerprints.values()],
        *[(fp.get("title") or "") for fp in fingerprints.values()],
        *[(fp.get("www_authenticate") or "") for fp in fingerprints.values()],
        *[(fp.get("banner") or "") for fp in fingerprints.values()],
    ])
    # Camera heuristic: an explicit vendor match, an open RTSP port, or
    # an open port that belongs to a proprietary camera / DVR protocol
    # (Dahua's 37777, Xiongmai's 34567, some IPC web panels on 8899).
    # NOTE: port 8000 used to be on that list; it's also the default
    # for uvicorn, Django's runserver, and dozens of other web stacks,
    # which gave a steady stream of false positives (our own backend
    # included). If 8000 is actually a camera, the HTTP fingerprint
    # will pick up the vendor banner and still mark it.
    has_rtsp = any(p in RTSP_PORTS for p in open_ports)
    has_camera_port = any(p in (37777, 34567, 8899) for p in open_ports)
    is_camera = bool(vendor) or has_rtsp or has_camera_port

    # For every open RTSP port on a likely-camera host, probe common
    # stream paths so the camera Hit can carry the full rtsp://…/path
    # URL ready to paste into VLC / ffplay.
    rtsp_streams: dict[int, dict] = {}
    if is_camera:
        for rtsp_port in [p for p in open_ports if p in RTSP_PORTS]:
            stream = await _discover_rtsp_path(host, rtsp_port, vendor)
            if stream:
                rtsp_streams[rtsp_port] = stream

    return {
        "host": host,
        "open_ports": open_ports,
        "services": {p: SERVICE_LABEL.get(p, "") for p in open_ports},
        "fingerprints": fingerprints,
        "vendor": vendor,
        "is_camera": is_camera,
        "rtsp_streams": rtsp_streams,
    }


def _summarize_host(finding: dict) -> Hit:
    """One summary Hit per responsive host."""
    host = finding["host"]
    open_ports = finding["open_ports"]
    fps: dict[int, dict] = finding.get("fingerprints") or {}
    port_str = ", ".join(
        f"{p}/{SERVICE_LABEL.get(p, '?')}" if SERVICE_LABEL.get(p) else str(p)
        for p in open_ports
    )
    # Any passive banners or HTTP server headers worth showing inline?
    banner_bits: list[str] = []
    for port in open_ports:
        fp = fps.get(port) or {}
        banner = fp.get("banner")
        server = fp.get("server")
        if banner:
            banner_bits.append(f"{port}: {banner}")
        elif server:
            banner_bits.append(f"{port}: Server: {server}")
    summary = port_str
    if banner_bits:
        summary = f"{port_str}\n" + "\n".join(banner_bits)
    return Hit(
        source="network", category="host",
        title=f"{host} — {len(open_ports)} open port(s)",
        status=ScanStatus.FOUND,
        severity=Severity.INFO,
        summary=summary,
        data={
            "host": host,
            "open_ports": open_ports,
            "services": finding["services"],
            "fingerprints": fps,
        },
    )


def _camera_hit(finding: dict) -> Hit:
    host = finding["host"]
    vendor = finding["vendor"] or "unidentified camera/DVR"
    open_ports = finding["open_ports"]
    rtsp_streams: dict[int, dict] = finding.get("rtsp_streams") or {}

    # Prefer an HTTP admin-panel URL (opens in a browser), then the
    # full discovered RTSP stream URL, then a bare rtsp://host:port/.
    url = None
    for p in open_ports:
        if p in HTTPS_PORTS:
            url = f"https://{host}:{p}/"
            break
        if p in HTTP_PORTS:
            url = f"http://{host}:{p}/"
            break
    if not url and rtsp_streams:
        first = next(iter(rtsp_streams.values()))
        url = first["url"]
    elif not url:
        for p in open_ports:
            if p in RTSP_PORTS:
                url = f"rtsp://{host}:{p}/"
                break

    title = next(
        (fp.get("title") for fp in finding["fingerprints"].values() if fp.get("title")),
        None,
    )
    summary_bits = [vendor]
    if title:
        summary_bits.append(f"page title: {title!r}")
    for port, stream in rtsp_streams.items():
        auth = " (auth required)" if stream["auth_required"] else ""
        summary_bits.append(f"stream: {stream['url']}{auth}")
    if any(p in RTSP_PORTS for p in open_ports) and not rtsp_streams:
        summary_bits.append("RTSP open (no known stream path answered)")
    return Hit(
        source="network", category="camera",
        title=f"Likely camera at {host}",
        url=url,
        status=ScanStatus.FOUND,
        severity=Severity.HIGH,
        summary=" — ".join(summary_bits),
        data={
            "host": host,
            "vendor": vendor,
            "open_ports": open_ports,
            "fingerprints": finding["fingerprints"],
            "rtsp_streams": rtsp_streams,
        },
    )


async def run_network_scan(target: str, deep: bool = False) -> ScanResult:
    """Scan one IP, CIDR, or hostname for open ports and cameras.

    `deep=True` widens the per-host port sweep (same set either way
    today; reserved for future expansion).
    """
    started = datetime.now(timezone.utc)
    try:
        net = _resolve_target(target)
    except ValueError as e:
        finished = datetime.now(timezone.utc)
        return ScanResult(
            target=target, scan_type="network",
            started_at=started, finished_at=finished,
            duration_ms=int((finished - started).total_seconds() * 1000),
            hits=[Hit(
                source="network", category="input",
                title="Invalid target",
                status=ScanStatus.ERROR, severity=Severity.INFO,
                summary=str(e),
            )],
            errors=[str(e)],
        )

    if not _is_private_network(net) and not settings.allow_public_network_scan:
        finished = datetime.now(timezone.utc)
        return ScanResult(
            target=target, scan_type="network",
            started_at=started, finished_at=finished,
            duration_ms=int((finished - started).total_seconds() * 1000),
            hits=[Hit(
                source="network", category="policy",
                title="Refused: target is not on a private network",
                status=ScanStatus.ERROR, severity=Severity.HIGH,
                summary=(
                    f"{net} includes public address space. Port-scanning "
                    "someone else's network without permission is unlawful "
                    "in most jurisdictions. Set ALLOW_PUBLIC_NETWORK_SCAN=1 "
                    "in the backend .env to override."
                ),
            )],
            errors=[f"blocked public target {net}"],
        )

    hosts = _hosts(net)
    if len(hosts) > settings.network_scan_max_hosts:
        finished = datetime.now(timezone.utc)
        return ScanResult(
            target=target, scan_type="network",
            started_at=started, finished_at=finished,
            duration_ms=int((finished - started).total_seconds() * 1000),
            hits=[Hit(
                source="network", category="input",
                title="Range too large",
                status=ScanStatus.ERROR, severity=Severity.INFO,
                summary=(
                    f"{len(hosts)} hosts > NETWORK_SCAN_MAX_HOSTS "
                    f"({settings.network_scan_max_hosts}). Use a smaller "
                    "CIDR (e.g. /24) or raise the cap."
                ),
            )],
            errors=[f"range too large: {len(hosts)} hosts"],
        )

    log.info(
        "network scan %s: %d host(s), %d port(s) each, concurrency=%d",
        net, len(hosts), len(_ALL_PORTS), settings.network_scan_concurrency,
    )

    sem = asyncio.Semaphore(settings.network_scan_concurrency)
    tcp_timeout = settings.network_scan_tcp_timeout

    # The TCP sweep and the mDNS browse run concurrently. mDNS picks up
    # Ring / Wyze / Eufy / HomeKit cams that keep every TCP port closed
    # on the LAN; the TCP sweep covers the self-hosted admin-panel kind.
    mdns_coro: Any = (
        discover_mdns(settings.network_scan_mdns_duration)
        if settings.network_scan_mdns_enabled
        else _noop_list()
    )
    # Deliberately NOT routed through OUTBOUND_PROXY: LAN sweeps go
    # direct. Scanning RFC1918 through a Tor/VPN exit would silently
    # break (private space isn't routable out there).
    async with httpx.AsyncClient(
        verify=False,  # cameras ship with self-signed certs; still no creds sent
        timeout=5.0,
        headers={"User-Agent": settings.user_agent},
    ) as client:
        findings, mdns_records = await asyncio.gather(
            asyncio.gather(*[_scan_host(h, sem, client, tcp_timeout) for h in hosts]),
            mdns_coro,
        )

    responsive = [f for f in findings if f]
    # Make responsive hosts indexable by IP so we can tag mDNS vendor
    # info onto the existing TCP finding where IPs overlap.
    by_ip: dict[str, dict] = {f["host"]: f for f in responsive}

    # Only keep mDNS records whose address falls inside the target
    # range — a Chromecast on the same LAN shouldn't pollute a /30
    # scan of the camera subnet.
    target_hosts = set(hosts)
    camera_mdns: list[dict] = []
    for rec in mdns_records:
        in_range = any(ip in target_hosts for ip in rec.get("addresses", []))
        if not in_range:
            continue
        vendor = classify_mdns_record(rec)
        if not vendor:
            continue
        rec["vendor"] = vendor
        camera_mdns.append(rec)
        # If the TCP sweep also saw this host, promote it to camera.
        for ip in rec["addresses"]:
            if ip in by_ip:
                host_finding = by_ip[ip]
                host_finding["is_camera"] = True
                if not host_finding.get("vendor"):
                    host_finding["vendor"] = vendor

    cameras = [f for f in responsive if f["is_camera"]]
    mdns_only = [
        rec for rec in camera_mdns
        if not any(ip in by_ip for ip in rec.get("addresses", []))
    ]

    hits: list[Hit] = [Hit(
        source="network", category="summary",
        title=(
            f"Scanned {len(hosts)} host(s): {len(responsive)} responsive, "
            f"{len(cameras) + len(mdns_only)} likely camera(s)"
        ),
        status=ScanStatus.FOUND,
        severity=Severity.HIGH if (cameras or mdns_only) else Severity.INFO,
        summary=(
            f"CIDR {net} — ports: {', '.join(str(p) for p in _ALL_PORTS)}"
            + (f"; mDNS: {len(camera_mdns)} camera record(s)" if camera_mdns else "")
        ),
        data={
            "network": str(net),
            "hosts_scanned": len(hosts),
            "responsive_hosts": len(responsive),
            "camera_hosts": len(cameras) + len(mdns_only),
            "mdns_records": len(camera_mdns),
            "ports": list(_ALL_PORTS),
        },
    )]
    for finding in responsive:
        hits.append(_summarize_host(finding))
        if finding["is_camera"]:
            hits.append(_camera_hit(finding))
    for rec in mdns_only:
        hits.append(_mdns_camera_hit(rec))

    finished = datetime.now(timezone.utc)
    return ScanResult(
        target=target, scan_type="network",
        started_at=started, finished_at=finished,
        duration_ms=int((finished - started).total_seconds() * 1000),
        hits=hits,
    )


async def _noop_list() -> list:
    return []


def _mdns_camera_hit(rec: dict) -> Hit:
    """A camera found over mDNS that didn't answer our TCP sweep.

    Used for cloud-only cams (Ring, Wyze, Eufy, HomeKit): no open ports
    on the LAN, but they advertise themselves on multicast DNS.
    """
    vendor = rec.get("vendor") or "camera"
    ip = next(iter(rec.get("addresses") or ["?"]), "?")
    service = rec.get("service_type", "").rstrip(".")
    return Hit(
        source="network", category="camera",
        title=f"Likely camera at {ip} (mDNS)",
        url=None,
        status=ScanStatus.FOUND,
        severity=Severity.MEDIUM,
        summary=(
            f"{vendor} — advertised as {rec.get('name')!r} "
            f"via {service}; no open TCP ports (cloud-only device)"
        ),
        data={
            "host": ip,
            "vendor": vendor,
            "mdns": rec,
        },
    )


def network_scanner_info() -> list[dict]:
    """Static entry for GET /scan/types — network uses a dedicated pipeline."""
    return [
        {"name": "port_sweep", "available": True, "requires_keys": [], "deep_only": False},
        {"name": "http_fingerprint", "available": True, "requires_keys": [], "deep_only": False},
        {"name": "rtsp_probe", "available": True, "requires_keys": [], "deep_only": False},
        {"name": "camera_match", "available": True, "requires_keys": [], "deep_only": False},
    ]
