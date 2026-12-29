"""Application configuration loaded from environment variables."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # API
    api_title: str = "OSINT Scanner API"
    api_version: str = "0.1.0"
    api_prefix: str = "/api/v1"

    # Server
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False

    # Auth — a simple shared bearer token between the app and backend.
    # Set this in your .env and in the Android app's local.properties.
    api_token: str = "change-me-to-a-long-random-string"

    # Rate limiting (per client IP)
    rate_limit_per_minute: int = 30

    # Optional external service keys. Everything still works without them,
    # but these endpoints give richer data when provided.
    hibp_api_key: str | None = None            # haveibeenpwned.com
    numverify_api_key: str | None = None       # numverify.com (phone)
    hunter_api_key: str | None = None          # hunter.io (email discovery)
    leakcheck_api_key: str | None = None       # leakcheck.io
    shodan_api_key: str | None = None          # shodan.io (IP/host)
    steam_api_key: str | None = None           # steamcommunity.com/dev (username)
    intelx_api_key: str | None = None          # intelx.io (multi-target leaks)
    intelx_api_url: str = "https://free.intelx.io"  # paid tier: https://2.intelx.io

    # Network behavior
    request_timeout: float = 20.0
    max_concurrent_scans: int = 20

    # Optional outbound proxy for every OSINT lookup that leaves the
    # box (breach checks, ip-api, Shodan, image uploads, etc). Leave
    # unset to send requests straight. Examples:
    #   http://user:pass@proxy.local:8080
    #   socks5://127.0.0.1:9050     # Tor, DNS resolved locally
    #   socks5h://127.0.0.1:9050    # Tor, DNS resolved by the proxy
    # The network (LAN) scan deliberately does NOT use this — scanning
    # RFC1918 through Tor exits would silently break.
    outbound_proxy: str | None = None

    # Image scan: public host used to make an uploaded image fetchable by
    # the big reverse-image engines (Google Lens, Yandex, TinEye, Bing).
    # Both choices are keyless. `none` disables upload entirely — the
    # image stays on your server and only local EXIF parsing runs.
    image_host: str = "catbox"          # catbox | litterbox | uguu | 0x0 | none
    image_max_bytes: int = 8 * 1024 * 1024  # 8 MB — rejected before upload

    # Network scan (TCP port sweep + camera fingerprint). The guard here
    # defaults to LAN-only: scanning somebody else's network is unlawful
    # in most places, whatever the tool. Flip the override only for
    # ranges you have explicit permission to scan.
    allow_public_network_scan: bool = False
    network_scan_max_hosts: int = 256          # one /24
    network_scan_concurrency: int = 128        # TCP connects in flight
    network_scan_tcp_timeout: float = 1.2      # seconds per port
    # mDNS / Bonjour discovery pass — picks up cloud-only cameras
    # (Ring, Wyze, Eufy, Nest, HomeKit) that don't open TCP ports on
    # the LAN. Only works when the backend is in the same L2 broadcast
    # domain as the cameras.
    network_scan_mdns_enabled: bool = True
    network_scan_mdns_duration: float = 4.0

    # Maigret (deep username scan) — how many top-ranked sites to probe.
    # The full database has ~3000; keep this low on phones/Pi hardware,
    # bump it on a laptop or server.
    maigret_top_sites: int = 500

    # Comma-separated fallback DNS resolvers, used when /etc/resolv.conf is
    # missing (e.g. Termux on Android) or has no usable entries.
    dns_fallback_nameservers: str = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4"

    # Logging. LOG_LEVEL applies to both stdout and the file handler.
    # LOG_FILE unset = stdout only. LOG_FILE set = also write to that path
    # with size-based rotation.
    log_level: str = "INFO"
    log_file: str | None = None
    log_file_max_bytes: int = 5 * 1024 * 1024   # 5 MB per file
    log_file_backup_count: int = 3              # keep 3 rotated files

    @property
    def user_agent(self) -> str:
        return f"osint-scanner/{self.api_version} (+security-research)"


settings = Settings()
