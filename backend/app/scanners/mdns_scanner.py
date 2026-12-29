"""mDNS / Bonjour discovery pass for the network scan.

Consumer cameras from Ring, Wyze and Eufy don't open any TCP ports on
the LAN we can banner-fingerprint — they phone home to the cloud and
stay quiet otherwise. They do, however, advertise themselves over
multicast DNS, which is how iOS / Android and HomeKit discover them. A
short mDNS browse picks them up by service name even when every port
the TCP sweep probed came back closed.

The browse is confined to a known set of camera-relevant service types
so it stays short and quiet — a handful of seconds, no exhaustive
`_services._dns-sd._udp.local.` meta-walk unless the caller sets
`include_meta=True`.

mDNS is link-local multicast. If the backend runs on a host that is
not in the same L2 broadcast domain as the cameras (e.g. a VLAN away),
nothing comes back and the scan still works — just without the
consumer-cam identification step.
"""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

log = logging.getLogger(__name__)

try:
    from zeroconf import IPVersion, ServiceStateChange
    from zeroconf.asyncio import (
        AsyncServiceBrowser,
        AsyncServiceInfo,
        AsyncZeroconf,
    )
    _ZEROCONF_OK = True
except Exception as _e:  # pragma: no cover
    _ZEROCONF_OK = False
    _ZEROCONF_IMPORT_ERROR = _e


# Service types we actively browse. Order doesn't matter; zeroconf runs
# one AsyncServiceBrowser per type in parallel.
CAMERA_SERVICE_TYPES: tuple[str, ...] = (
    "_hap._tcp.local.",          # HomeKit (Ring, Arlo, iOS HomeKit cams)
    "_rtsp._tcp.local.",         # generic RTSP advertisement
    "_onvif._tcp.local.",        # ONVIF
    "_http._tcp.local.",         # web admin panels
    "_https._tcp.local.",
    "_axis-video._tcp.local.",   # Axis
    "_dahua._tcp.local.",        # Dahua
    "_hikvision._tcp.local.",    # Hikvision
    "_eufy._tcp.local.",         # Eufy HomeBase
    "_wyze._tcp.local.",         # Wyze (some models)
    "_wze._tcp.local.",
    "_googlecast._tcp.local.",   # Chromecast / Nest Hub screens
    "_nest-cam._tcp.local.",     # Nest cams
    "_nvstream._tcp.local.",     # NVIDIA GameStream (noise, filtered later)
    "_ubnt._tcp.local.",         # UniFi / Protect
    "_amzn-wplay._tcp.local.",   # Amazon devices (incl. some Ring kin)
)


# Regex → vendor label. Matched case-insensitively against a
# concatenation of the service type, instance name, and server host.
_VENDOR_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bring[-_. ]|ringcam|ring\.com", re.I),       "Ring"),
    (re.compile(r"\bwyze", re.I),                                "Wyze"),
    (re.compile(r"\beufy|homebase|\banker\b", re.I),             "Eufy"),
    (re.compile(r"\barlo", re.I),                                "Arlo"),
    (re.compile(r"nest[-_ ]?cam|nest[-_ ]?doorbell", re.I),      "Nest"),
    (re.compile(r"hikvision|ds-\d{4}", re.I),                    "Hikvision"),
    (re.compile(r"\bdahua\b", re.I),                             "Dahua"),
    (re.compile(r"axis|_axis-video", re.I),                      "Axis"),
    (re.compile(r"reolink", re.I),                               "Reolink"),
    (re.compile(r"foscam", re.I),                                "Foscam"),
    (re.compile(r"amcrest", re.I),                               "Amcrest"),
    (re.compile(r"ubiquiti|unifi|protect|ubnt", re.I),           "Ubiquiti UniFi"),
    (re.compile(r"vivotek", re.I),                               "Vivotek"),
    (re.compile(r"mobotix", re.I),                               "Mobotix"),
    (re.compile(r"ipcam|ip ?camera|netcam|webcam", re.I),        "generic IP camera"),
]


def classify_mdns_record(rec: dict) -> str | None:
    """Return a vendor label for an mDNS record, or None."""
    blob = " ".join(filter(None, [
        rec.get("service_type"),
        rec.get("name"),
        rec.get("server"),
    ]))
    for pat, label in _VENDOR_HINTS:
        if pat.search(blob):
            return label
    return None


async def discover_mdns(duration: float = 4.0) -> list[dict[str, Any]]:
    """Browse the camera-relevant mDNS service types for `duration` seconds.

    Returns one dict per discovered instance:
        {service_type, name, server, port, addresses: [str, ...]}
    An empty list means either the zeroconf dep is missing, mDNS is
    unreachable from here (cross-subnet, firewalled), or nothing is
    advertising. The caller distinguishes those cases from the log.
    """
    if not _ZEROCONF_OK:
        log.warning("mDNS discovery skipped: zeroconf not importable (%s)",
                    _ZEROCONF_IMPORT_ERROR)
        return []

    found: dict[str, dict] = {}
    fetch_tasks: list[asyncio.Task] = []

    aiozc = AsyncZeroconf()

    async def _fetch(service_type: str, name: str) -> None:
        try:
            info = AsyncServiceInfo(service_type, name)
            ok = await info.async_request(aiozc.zeroconf, 3000)
            if not ok:
                return
            ips = [
                str(ip) for ip in
                info.ip_addresses_by_version(IPVersion.V4Only)
            ]
            found[f"{service_type}|{name}"] = {
                "service_type": service_type,
                "name": name,
                "server": info.server,
                "port": info.port,
                "addresses": ips,
            }
        except Exception as e:
            log.debug("mdns info fetch failed for %s: %s",
                      name, e.__class__.__name__)

    def _on_change(zc, service_type, name, state_change):
        if state_change is ServiceStateChange.Added:
            fetch_tasks.append(asyncio.create_task(_fetch(service_type, name)))

    browser = AsyncServiceBrowser(
        aiozc.zeroconf,
        list(CAMERA_SERVICE_TYPES),
        handlers=[_on_change],
    )
    try:
        await asyncio.sleep(duration)
    finally:
        await browser.async_cancel()
        if fetch_tasks:
            await asyncio.gather(*fetch_tasks, return_exceptions=True)
        await aiozc.async_close()
    return list(found.values())
