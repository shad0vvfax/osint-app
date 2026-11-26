"""Phone number scanners.

- `phonenumbers` (Google's libphonenumber): formatting, carrier, region, timezone
- numverify (optional, API key)
- Line type intelligence via regex heuristics
"""
from __future__ import annotations

import httpx
import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from app.core.config import settings
from app.core.models import Hit, ScanStatus, Severity
from app.scanners.base import Scanner, register


@register
class LibphonenumberScanner(Scanner):
    name = "libphonenumber"
    target_type = "phone"

    async def run(self, target: str, _: httpx.AsyncClient) -> list[Hit]:
        try:
            # Accept either E.164 (+14155552671) or raw — assume US if no +.
            parsed = phonenumbers.parse(
                target, None if target.strip().startswith("+") else "US"
            )
        except phonenumbers.NumberParseException as e:
            return [Hit(
                source="libphonenumber", category="phone_parse",
                title="Could not parse number",
                status=ScanStatus.ERROR, severity=Severity.INFO,
                summary=str(e),
            )]

        valid = phonenumbers.is_valid_number(parsed)
        possible = phonenumbers.is_possible_number(parsed)
        region = phonenumbers.region_code_for_number(parsed)
        number_type = phonenumbers.number_type(parsed)
        type_names = {
            0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE",
            3: "TOLL_FREE", 4: "PREMIUM_RATE", 5: "SHARED_COST",
            6: "VOIP", 7: "PERSONAL_NUMBER", 8: "PAGER",
            9: "UAN", 10: "VOICEMAIL", 27: "UNKNOWN",
        }

        data = {
            "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "country_code": parsed.country_code,
            "region": region,
            "location": geocoder.description_for_number(parsed, "en"),
            "carrier": carrier.name_for_number(parsed, "en"),
            "timezones": list(timezone.time_zones_for_number(parsed)),
            "type": type_names.get(number_type, "UNKNOWN"),
            "valid": valid,
            "possible": possible,
        }

        severity = Severity.INFO if valid else Severity.MEDIUM
        return [Hit(
            source="libphonenumber", category="phone_profile",
            title=f"{data['international']} ({data['type']})",
            status=ScanStatus.FOUND if valid else ScanStatus.UNKNOWN,
            severity=severity,
            summary=(f"{data['location'] or '?'}, {data['carrier'] or '?'} "
                     f"— {'valid' if valid else 'invalid'} number"),
            data=data,
        )]


@register
class NumverifyScanner(Scanner):
    name = "numverify"
    target_type = "phone"
    requires_keys = ("numverify_api_key",)

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        r = await client.get(
            "http://apilayer.net/api/validate",
            params={"access_key": settings.numverify_api_key, "number": target},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        if not data.get("valid"):
            return []
        return [Hit(
            source="numverify", category="phone_profile",
            title=f"Numverify: {data.get('international_format')}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary=f"{data.get('location')} — {data.get('carrier')} ({data.get('line_type')})",
            data=data,
        )]


# A few messaging apps give away whether a number has an account by their
# invite-link endpoints. These are heuristics and may rate-limit you quickly.
@register
class MessagingHeuristicScanner(Scanner):
    name = "messaging_hints"
    target_type = "phone"

    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        try:
            parsed = phonenumbers.parse(target, "US")
            e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164).lstrip("+")
        except Exception:
            return []
        hits = []
        # WhatsApp — a GET to wa.me/<num> returns a page whether or not the
        # number has an account, so we can only confirm the format is accepted.
        hits.append(Hit(
            source="whatsapp_link", category="messaging",
            title="WhatsApp invite link",
            url=f"https://wa.me/{e164}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary="Open this link to check account status manually",
        ))
        hits.append(Hit(
            source="signal_link", category="messaging",
            title="Signal invite format",
            url=f"https://signal.me/#p/+{e164}",
            status=ScanStatus.FOUND, severity=Severity.INFO,
            summary="Open in Signal to see if the number has an account",
        ))
        return hits
