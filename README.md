# OSINT Scanner

A native Android app + Python backend for open-source intelligence work.
The app gives you a clean touch UI; the backend does the actual OSINT, wrapping
battle-tested tools (holehe, libphonenumber, Have I Been Pwned, Sherlock-style
username search, cert-transparency subdomain discovery, WHOIS, Shodan, etc.).

```
┌─────────────────┐  HTTPS/Bearer   ┌──────────────────────┐
│  Android app    │ ──────────────> │  FastAPI backend     │
│  Kotlin+Compose │                 │  Scanner registry    │
│  Material3      │ <────────────── │  holehe · maigret …  │
└─────────────────┘   JSON results  └──────────────────────┘
```

## Why a backend?

Most high-quality OSINT tools (holehe, Sherlock-style username search,
phonenumbers metadata, breach APIs with paid tiers) are Python or need real
HTTP clients with cookie/timing control. Trying to port them into Android
would mean rewriting them worse. The split lets you:

- keep secrets (HIBP/Shodan/Hunter keys) on a server you control;
- rotate scanners without re-publishing the APK;
- rate-limit from one place;
- use the same backend from a CLI or a web UI later.

Run the backend on your laptop over LAN, on a Raspberry Pi, in Docker, or
behind Tailscale. The app talks to it with a bearer token.

## App features

**Scan** — seven target types, severity-sorted results, tap a row to open the source.

**History** — every scan is auto-saved locally (DataStore, newest-first, capped
at 500). Tap a row to open a read-only **Scan details** view of the full hits
(capped per entry, configurable in Settings → Storage; default 200). The
Refresh icon on the row re-runs the scan; the ✕ icon deletes it. "🗑" in the
top bar clears everything. Nothing leaves the device.

**Watchlist** — star a target from any scan screen to add it. The Watchlist
tab shows last-known hit count + highest severity per entry, with a per-row
"Re-scan" button and a top-bar "Re-scan all" that fans them out in parallel.
Re-scans update both the watchlist entry and the history.

**Logs** — the fourth bottom tab shows the backend's recent log records
(level filter + refresh button) pulled from a 500-record ring buffer the
server keeps in memory. Handy for diagnosing why a scan behaved oddly
when you're out of the house and can't `tail -f` the uvicorn console
yourself.

**Export CSV** — the ⬇ button in the History or Watchlist top bar opens the
system Save-File picker (Storage Access Framework); pick any location
(Downloads, Google Drive, a USB stick, …) and the current list is written
there as RFC-4180 CSV with UTC ISO-8601 timestamps. History exports are
long-format: one row per hit with scan metadata repeated, plus a row per
scanner note; filter by `hit_source` or group by `scan_id` in a spreadsheet.
Nothing uploaded on your behalf — the file goes exactly where you point it.

Storage: four typed, file-backed `DataStore<T>` instances serialized as JSON
in the app's private storage — `history.json` (summaries), `results.json`
(full hits per scan), `watchlist.json`, and `settings.json`. No cloud backup
(opted out in `data_extraction_rules.xml`).

## Scan types

| Target       | What runs                                                                                     |
| ------------ | --------------------------------------------------------------------------------------------- |
| **Email**    | holehe (~120 sites), Gravatar, MX/SPF/DMARC DNS, disposable-provider check, XposedOrNot breaches, Hunter.io*, HaveIBeenPwned*, LeakCheck*, IntelX* |
| **Username** | ~40 social/dev platforms (GitHub, Reddit, Instagram, TikTok, Mastodon, Keybase, Lichess, …), Steam Web API*; deep scan adds ~500 more via maigret† |
| **Phone**    | libphonenumber (region/carrier/type/timezone), numverify*, WhatsApp/Signal invite link checks, IntelX* |
| **Password** | HIBP Pwned Passwords (k-anonymity) + local zxcvbn strength scoring                             |
| **Domain**   | WHOIS, A/AAAA/MX/NS/TXT/CNAME, DNSSEC, CAA, crt.sh + HackerTarget subdomains, tech fingerprint, IntelX* |
| **IP**       | ip-api (geo + ASN), reverse DNS, DNSBL (Spamhaus et al.), Tor-exit list, ISC/DShield reputation, Shodan*, IntelX* |
| **Name**     | GitHub users search (full name), ORCID researcher search, Keybase user search. Noisy by nature — returns candidate profiles. |
| **Image**    | Local EXIF parse (GPS, camera, timestamps, software) + reverse-search launchers for Google Lens, Yandex, TinEye, and Bing Visual Search. Keyless. |
| **Network**  | TCP sweep of an IP / CIDR for open ports + HTTP / RTSP banner fingerprinting against the common IP-camera and DVR makers (Hikvision, Dahua, Axis, Reolink, Foscam, Amcrest, Ubiquiti, D-Link, Vivotek, Mobotix, XMEye), plus an mDNS / Bonjour pass that picks up cloud-only consumer cameras (Ring, Wyze, Eufy, Arlo, Nest, HomeKit). **Runs on the phone itself**, not through the backend — mDNS needs the scanner to be on the same L2 broadcast domain as the cameras, which is the WiFi your phone is on. Default-limited to private networks; cap `/24`. An **Allow public ranges** toggle (off by default) lets you point the scan at a public IP you own, e.g. your home WAN IP while you're away. |

`*` = needs an API key in `backend/.env`; scanner is skipped otherwise.
`†` = requires `pip install -r requirements-deep.txt` on the backend.

## Image scan — privacy note

The Image tile picks a photo from your phone and sends it to the backend
(`POST /api/v1/scan/image`, multipart). EXIF is parsed locally on the
backend. For the reverse-search launchers to work, the engines
(Google/Yandex/TinEye/Bing) need a public URL they can fetch, so by
default the backend uploads your image to a keyless public host and
returns that URL as the scan target so History and CSV export treat it
like any other target. Four hosts are supported:

| `IMAGE_HOST`  | Host                 | Retention    | Notes                                                                                  |
| ------------- | -------------------- | ------------ | -------------------------------------------------------------------------------------- |
| `catbox`      | catbox.moe (default) | permanent    | most reliable; content-addressed (same bytes → same URL)                               |
| `litterbox`   | litter.catbox.moe    | 72 h         | same org/infra as catbox but a fresh URL each upload                                   |
| `uguu`        | uguu.se              | 48 h         | independent; DNS flakiness reported on some cellular networks (e.g. Termux)            |
| `0x0`         | 0x0.st               | variable     | **currently disabled** by the operator ("AI botnet spam, no ETA"); kept in case it returns |

Whichever host you pick is tried first; the others form the fallback
chain in the order above, and the returned `ScanResult.errors` list
names which attempts failed and why (view them live from the **Logs**
tab in the app). Set `IMAGE_HOST=none` to disable upload entirely:
only local EXIF runs then, and the image never leaves your server. The
upload is capped at 8 MB (`IMAGE_MAX_BYTES`).

## Anonymizing the backend's egress

The scanners' external calls (ip-api, Shodan, HIBP, LeakCheck, image
uploads, etc.) go out from the backend's source IP by default — which
means those services can tie every lookup to you. Set
`OUTBOUND_PROXY` in `backend/.env` to route that traffic through a
proxy you control:

```
OUTBOUND_PROXY=socks5h://127.0.0.1:9050   # Tor (DNS resolved at proxy)
OUTBOUND_PROXY=http://user:pass@proxy:8080
```

SOCKS schemes need the `httpx[socks]` extra (already pinned). The
Network scan runs entirely on the phone, so this backend proxy
doesn't apply to it; scanning RFC1918 through a Tor exit would
silently break anyway.

## Network scan — legal note

The Network tile does a TCP connect-scan of a target range and
fingerprints HTTP + RTSP banners against the usual IP-camera and DVR
vendor patterns. No credentials are ever sent and no login is ever
attempted — the scan reports which hosts answer and which likely are
cameras, nothing more.

The scan runs **entirely on the Android device**. The backend has no
`/scan/network` endpoint — mDNS and LAN probes only work from a host
that's physically on the target L2 broadcast domain, so routing them
through a remote backend added no value and plenty of confusion.

**Defaults to LAN-only**: targets outside RFC1918, loopback and
link-local address space are refused with an error Hit. Flip the
**Allow public ranges** checkbox on the scan screen only for address
ranges you have explicit written permission to scan (your own home
WAN IP while you're away, a VPS you own, a bug-bounty scope) —
unauthorized port scanning is unlawful in most jurisdictions,
whatever tool is used.

Range size is capped at 256 hosts (one `/24`). Per-host probes run
against a camera-focused port set (80, 81, 443, 554, 1935, 8000,
8080, 8081, 8443, 8554, 8888, 8899, 9000, 9090, 37777, 34567) plus a
general-purpose set (21, 22, 23, 25, 110, 139, 143, 445, 3389, 5555,
5900, 7547, 8009, 8880, 9100, 32400). On open ports we also grab
banners where a server speaks first — SSH / OpenSSH version strings,
FTP / SMTP / POP3 / IMAP welcome lines, VNC `RFB 003.008`, plus HTTP
`Server` headers for 7547 (ISP router CWMP) and 32400 (Plex). A /24
typically finishes in 20–60 s on a LAN.

In parallel with the TCP sweep, a short **mDNS / Bonjour browse**
runs against camera-relevant service types (`_hap`, `_rtsp`,
`_onvif`, `_axis-video`, `_hikvision`, `_dahua`, `_eufy`, `_wyze`,
`_nest-cam`, `_googlecast`, `_ubnt`). This picks up the cloud-only
consumer cameras — Ring, Wyze, Eufy, Nest and HomeKit cams — which
keep every TCP port closed on the LAN but still advertise themselves
over multicast DNS. The browse uses Android's `NsdManager`, so the
app needs `ACCESS_WIFI_STATE` and `CHANGE_WIFI_MULTICAST_STATE`
permissions (both already in the manifest).

## Deep scan

Tick **Deep scan** on the Scan screen (currently only wired for Username)
to include slower, broader scanners in the run. On the API this is the
`deep: true` field on the POST body; without it, deep-only scanners are
skipped so a quick scan stays quick.

Deep scan pulls in `maigret` via `requirements-deep.txt` (~28 extra
packages — `lxml`, `curl-cffi`, `networkx`, Flask, …). On a laptop or Pi
`pip install -r requirements-deep.txt` is enough. On **Termux** the
native builds need toolchain + library headers first:

```bash
pkg install clang make cmake pkg-config libxml2 libxslt libcurl
pip install -r requirements-deep.txt
```

Expect 5–15 min — `lxml` and `curl-cffi` compile from source. The
backend still runs fully without this file; `maigret` is soft-imported
and the Deep-scan checkbox just becomes a no-op.

## Backend setup

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Optional: enable maigret-backed deep username scan (adds ~28 packages).
# pip install -r requirements-deep.txt
cp .env.example .env     # edit API_TOKEN and any optional keys
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Or with Docker:

```bash
cd backend
docker build -t osint-scanner .
# For deep scan (maigret), pass --build-arg DEEP=true. Larger image,
# installs libxml2/libxslt/libcurl dev headers + the maigret stack.
# docker build --build-arg DEEP=true -t osint-scanner:deep .
docker run --rm -p 8000:8000 --env-file .env osint-scanner
```

Verify:

```bash
curl -s -H "Authorization: Bearer $API_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"target":"user@example.com"}' \
     http://localhost:8000/api/v1/scan/email | jq .
```

### Logging

By default the backend logs to stdout (same stream `uvicorn` uses). To also
write to a file with size rotation, set in `.env`:

```properties
LOG_LEVEL=INFO           # DEBUG | INFO | WARNING | ERROR
LOG_FILE=~/osint.log     # omit for stdout-only
LOG_FILE_MAX_BYTES=5242880
LOG_FILE_BACKUP_COUNT=3
```

The file handler doesn't replace stdout — both are written in parallel.

## Android setup

Open `android/` in Android Studio (Koala or newer). Copy
`local.properties.example` to `local.properties` and set at minimum:

```properties
sdk.dir=/Users/you/Library/Android/sdk
```

Build & run; pick a scan type from the home grid, enter a target, tap Scan.

On first launch, open the **Settings** screen (⚙ in the top bar) and enter
your backend URL and token — these are stored on-device and take effect
immediately, no rebuild needed. For the emulator talking to a backend on
the host, use `http://10.0.2.2:8000/api/v1/`; for a real device on your
LAN, use your machine's LAN IP (e.g. `http://192.168.1.42:8000/api/v1/`).

Optional: if you'd rather bake defaults into the APK so a fresh install
works without opening Settings, also add

```properties
OSINT_API_BASE_URL=http://10.0.2.2:8000/api/v1/
OSINT_API_TOKEN=same-token-as-backend
```

to `local.properties`. The Settings screen still overrides these at
runtime; they're just the fallback the build uses when nothing is stored.

## Running tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

CI runs these plus an Android `assembleDebug` on every push and PR
(`.github/workflows/ci.yml`). The built debug APK is uploaded as a
workflow artifact (`osint-scanner-debug-<sha>`) — open the run on GitHub
Actions, scroll to **Artifacts**, and download it to sideload on a
device. Retention is 14 days. The artifact is unsigned debug; for a
release build you still need to sign locally.

## Adding a new scanner

1. Create `backend/app/scanners/my_scanner.py`:

   ```python
   from app.scanners.base import Scanner, register
   from app.core.models import Hit, ScanStatus, Severity

   @register
   class MyScanner(Scanner):
       name = "myscanner"
       target_type = "email"           # or username/phone/domain/ip/password/name

       async def run(self, target, client):
           # ... call APIs, return list[Hit]
           return [Hit(source=self.name, category="demo",
                       title="hello", status=ScanStatus.FOUND)]
   ```

2. Import it in `backend/app/scanners/__init__.py`. Done — the registry picks it up.

To add sites to the username search without writing code, edit
`backend/app/scanners/sites.json` — that's the canonical list the scanner
loads at scan time. Each entry is `{"name", "url" (with `{u}` placeholder),
"check" ("status" | "body_absent" | "body_present"), "value"}`. A minimal
built-in fallback kicks in only if the file is missing or wholly invalid.

## Legal & ethical note

OSINT tools are dual-use. Use them to check your own exposure, respond to
security incidents, investigate consented targets, or do journalism. Do not
use this to harass, stalk, or dox. Rate-limit yourself; most sites targeted
here forbid automated scraping in their ToS. The backend ships with per-IP
rate limiting on by default; keep it on.
