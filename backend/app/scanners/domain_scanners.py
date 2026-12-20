"""Domain-oriented scanners: WHOIS, DNS, cert transparency, tech stack hints."""
from __future__ import annotations

import logging
import re

import httpx
import whois

log = logging.getLogger(__name__)

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners._dns import make_resolver, resolves_to_public_ip
from app.scanners.base import Scanner, register

DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$")


@register
class WhoisScanner(Scanner):
    name = "whois"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        try:
            w = whois.whois(target)
        except Exception as e:  # noqa: BLE001
            return [Hit(source="whois", category="whois",
                        title="WHOIS lookup failed",
                        status=ScanStatus.ERROR, severity=Severity.INFO,
                        summary=str(e)[:200])]
        return [Hit(
            source="whois", category="whois",
            title=f"WHOIS for {target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=f"Registrar: {w.registrar}; "
                    f"created {w.creation_date}; expires {w.expiration_date}",
            data={
                "registrar": str(w.registrar),
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "name_servers": list(w.name_servers) if w.name_servers else [],
                "status": w.status if isinstance(w.status, list) else [str(w.status)],
                "emails": w.emails if isinstance(w.emails, list) else [str(w.emails)] if w.emails else [],
            },
        )]


@register
class DnsRecordsScanner(Scanner):
    name = "dns_records"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        resolver = make_resolver()

        hits: list[Hit] = []
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
            try:
                ans = await resolver.resolve(target, rtype)
                records = [r.to_text() for r in ans]
            except Exception:
                records = []
            if records:
                hits.append(Hit(
                    source="dns", category="dns_record",
                    title=f"{rtype} records",
                    status=ScanStatus.FOUND, severity=Severity.INFO,
                    summary=f"{len(records)} record(s)",
                    data={"type": rtype, "records": records},
                ))
        return hits


@register
class CertTransparencyScanner(Scanner):
    """crt.sh — all issued TLS certs for the domain; reveals subdomains."""
    name = "cert_transparency"
    target_type = "domain"
    timeout = 25.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        # crt.sh is routinely slow and drops connections. Treat transport
        # errors as "temporarily unreachable" rather than letting them bubble
        # up to safe_run, which logs the whole traceback to the user's log
        # view.
        try:
            r = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{target}", "output": "json"},
                headers={"User-Agent": settings.user_agent},
            )
        except httpx.HTTPError as e:
            log.warning("crt.sh unreachable: %s", e.__class__.__name__)
            return [Hit(
                source="crt.sh", category="subdomains",
                title="crt.sh unreachable",
                url=f"https://crt.sh/?q=%25.{target}",
                status=ScanStatus.ERROR, severity=Severity.INFO,
                summary="Certificate Transparency service dropped the connection; try again later.",
            )]
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        subdomains: set[str] = set()
        for row in data:
            name = (row.get("name_value") or "").lower()
            for part in name.splitlines():
                part = part.strip()
                if part and part.endswith(target) and "*" not in part:
                    subdomains.add(part)
        return [Hit(
            source="crt.sh", category="subdomains",
            title=f"{len(subdomains)} subdomains in CT logs",
            url=f"https://crt.sh/?q=%25.{target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=", ".join(sorted(subdomains)[:10]) +
                    (f" (+{len(subdomains)-10} more)" if len(subdomains) > 10 else ""),
            data={"subdomains": sorted(subdomains)},
        )]


@register
class HackerTargetHostsearchScanner(Scanner):
    """HackerTarget hostsearch — subdomains + resolved IPs.

    Free, no key. Rate-limited to ~50/day per IP; we treat a 429/403 as
    'no data' rather than an error.
    """
    name = "hackertarget_hostsearch"
    target_type = "domain"
    timeout = 20.0

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        r = await client.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": target},
            headers={"User-Agent": settings.user_agent},
        )
        if r.status_code != 200:
            return []
        text = r.text.strip()
        # HackerTarget signals "no data" / rate limit via a plain-text line.
        if not text or "error" in text.lower() or "api count exceeded" in text.lower():
            return []
        hosts: dict[str, str] = {}
        for line in text.splitlines():
            name, _, ip = line.partition(",")
            name = name.strip().lower()
            ip = ip.strip()
            if name and ip and name.endswith(target):
                hosts[name] = ip
        if not hosts:
            return []
        preview = ", ".join(sorted(hosts)[:10])
        extra = f" (+{len(hosts)-10} more)" if len(hosts) > 10 else ""
        return [Hit(
            source="hackertarget", category="subdomains",
            title=f"{len(hosts)} subdomains with resolved IPs",
            url=f"https://hackertarget.com/find-dns-host-records/?q={target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=preview + extra,
            data={"hosts": hosts},
        )]


@register
class DnssecScanner(Scanner):
    """DNSSEC check — presence of DNSKEY/DS records.

    Not a validation chain walk; just 'is this zone signed at all?'
    """
    name = "dnssec"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        resolver = make_resolver(timeout=4, lifetime=6)

        async def _lookup(rtype: str) -> list[str]:
            try:
                ans = await resolver.resolve(target, rtype)
                return [r.to_text() for r in ans]
            except Exception:
                return []

        dnskey = await _lookup("DNSKEY")
        ds = await _lookup("DS")
        signed = bool(dnskey) or bool(ds)
        return [Hit(
            source="dnssec", category="dns_security",
            title="DNSSEC signed" if signed else "DNSSEC not signed",
            status=ScanStatus.FOUND if signed else ScanStatus.NOT_FOUND,
            severity=Severity.INFO if signed else Severity.LOW,
            summary=f"{len(dnskey)} DNSKEY, {len(ds)} DS record(s)",
            data={"dnskey": dnskey, "ds": ds},
        )]


@register
class CaaScanner(Scanner):
    """CAA records — which CAs are allowed to issue certs for this domain."""
    name = "caa"
    target_type = "domain"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        resolver = make_resolver(timeout=4, lifetime=6)
        try:
            ans = await resolver.resolve(target, "CAA")
            records = [r.to_text() for r in ans]
        except Exception:
            records = []
        if not records:
            return [Hit(
                source="caa", category="dns_security",
                title="No CAA records",
                status=ScanStatus.NOT_FOUND, severity=Severity.LOW,
                summary="Any CA may issue certs for this domain.",
            )]
        return [Hit(
            source="caa", category="dns_security",
            title=f"{len(records)} CAA record(s)",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=", ".join(records[:5]),
            data={"records": records},
        )]


@register
class TechFingerprintScanner(Scanner):
    """Wappalyzer-lite tech fingerprint from homepage headers + body."""
    name = "tech_fingerprint"
    target_type = "domain"
    timeout = 20.0

    _BODY_SIGNATURES = {
        "WordPress":    ["wp-content", "wp-includes", "wp-json"],
        "Drupal":       ["sites/all/", "drupal.js", "drupal-settings"],
        "Joomla":       ["/media/jui/", "joomla"],
        "Shopify":      ["cdn.shopify.com", "shopify.theme"],
        "Squarespace":  ["squarespace-cdn", "static1.squarespace.com"],
        "Wix":          ["wix.com", "parastorage.com"],
        "Ghost":        ["ghost.io", 'content="ghost'],
        "Webflow":      ["webflow.com", "wf-loaded"],
        "Next.js":      ["__next_data__", "/_next/"],
        "Nuxt":         ["__nuxt", "/_nuxt/"],
        "React":        ["_reactrootcontainer", "react-dom"],
        "Vue.js":       ["vue.js", "vue-router", "__vue__"],
        "Angular":      ["ng-version=", "angular.js"],
        "jQuery":       ["jquery.min.js", "jquery.js"],
        "Bootstrap":    ["bootstrap.min.css", "bootstrap.css"],
        "Tailwind":     ["tailwindcss", "tailwind.min.css"],
        "Cloudflare":   ["__cf_bm", "cloudflare"],
    }

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        if not DOMAIN_RE.match(target):
            return []
        # SSRF guard: the only scanner that fetches arbitrary user-supplied
        # URLs. A target like `internal.corp` or `127.0.0.1.nip.io` would
        # otherwise make the backend probe whatever the name resolves to on
        # its own network. Reject any name that resolves to a private /
        # loopback / link-local / multicast / reserved / unspecified
        # address (IPv4 or IPv6).
        ok, bad = await resolves_to_public_ip(target)
        if not ok:
            why = f"non-public address {bad}" if bad else "no resolvable records"
            return [Hit(
                source=self.name, category="refused",
                title=f"Refused to fetch {target}",
                status=ScanStatus.ERROR, severity=Severity.INFO,
                summary=f"SSRF guard: {why}",
            )]
        try:
            r = await client.get(
                f"https://{target}",
                headers={"User-Agent": settings.user_agent},
                timeout=10.0,
            )
        except Exception:
            return []

        headers_l = {k.lower(): v for k, v in r.headers.items()}
        hints: list[str] = []
        for h in ("server", "x-powered-by", "x-generator", "via"):
            if h in headers_l:
                hints.append(f"{h}: {headers_l[h]}")
        if "cf-ray" in headers_l:
            hints.append("cf-ray header → Cloudflare")

        body = (r.text or "")[:200_000].lower()
        detected: set[str] = set()
        for name, sigs in self._BODY_SIGNATURES.items():
            if any(s.lower() in body for s in sigs):
                detected.add(name)
        if "cf-ray" in headers_l:
            detected.add("Cloudflare")

        if not hints and not detected:
            return []
        summary_bits = []
        if detected:
            summary_bits.append(", ".join(sorted(detected)))
        if hints:
            summary_bits.append(hints[0])
        return [Hit(
            source="tech_fingerprint", category="tech_stack",
            title=f"Tech hints for {target}",
            url=f"https://{target}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=" — ".join(summary_bits),
            data={"headers": hints, "detected": sorted(detected)},
        )]
