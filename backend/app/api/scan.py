"""Scan endpoints — one per target type plus a generic dispatcher."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.models import ScanResult
from app.core.security import require_token
from app.scanners.base import registry
from app.scanners.image_scanners import image_scanner_info, run_image_scan
from app.scanners.network_scanner import network_scanner_info, run_network_scan

router = APIRouter(dependencies=[Depends(require_token)])


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=256)
    # Deep scan enables slower, broader scanners (e.g. maigret's 3000+ sites).
    # Default off so a tap on the Scan button stays fast.
    deep: bool = False


async def _run_scan(target: str, scan_type: str, deep: bool = False) -> ScanResult:
    scanners = registry.for_target(scan_type)
    if not scanners:
        raise HTTPException(400, f"unknown scan type: {scan_type}")

    scanners = [s for s in scanners if deep or not s.deep_only]

    started = datetime.now(timezone.utc)
    async with httpx.AsyncClient(
        timeout=settings.request_timeout,
        follow_redirects=True,
    ) as client:
        results = await asyncio.gather(*[s.safe_run(target, client) for s in scanners])

    hits, errors = [], []
    for h, e in results:
        hits.extend(h)
        if e:
            errors.append(e)

    finished = datetime.now(timezone.utc)
    return ScanResult(
        target=target,
        scan_type=scan_type,
        started_at=started,
        finished_at=finished,
        duration_ms=int((finished - started).total_seconds() * 1000),
        hits=hits,
        errors=errors,
    )


@router.post("/scan/email", response_model=ScanResult)
async def scan_email(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip().lower(), "email", body.deep)


@router.post("/scan/username", response_model=ScanResult)
async def scan_username(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip(), "username", body.deep)


@router.post("/scan/phone", response_model=ScanResult)
async def scan_phone(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip(), "phone", body.deep)


@router.post("/scan/password", response_model=ScanResult)
async def scan_password(body: ScanRequest) -> ScanResult:
    # Password cleartext is hashed locally inside the scanner — the cleartext
    # never leaves the process. Still: warn users to use test values.
    return await _run_scan(body.target, "password", body.deep)


@router.post("/scan/domain", response_model=ScanResult)
async def scan_domain(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip().lower(), "domain", body.deep)


@router.post("/scan/ip", response_model=ScanResult)
async def scan_ip(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip(), "ip", body.deep)


@router.post("/scan/name", response_model=ScanResult)
async def scan_name(body: ScanRequest) -> ScanResult:
    return await _run_scan(body.target.strip(), "name", body.deep)


@router.post("/scan/image", response_model=ScanResult)
async def scan_image(file: UploadFile = File(...)) -> ScanResult:
    """Reverse-image search + EXIF.

    Multipart upload because the payload is binary. The bytes are
    optionally forwarded to a keyless public host (catbox / 0x0.st,
    configurable via IMAGE_HOST) so Google Lens, Yandex, TinEye and Bing
    can fetch them; EXIF is always parsed server-side.
    """
    data = await file.read()
    if not data:
        raise HTTPException(400, "empty file")
    if len(data) > settings.image_max_bytes:
        raise HTTPException(
            413,
            f"image too large: {len(data)} bytes > IMAGE_MAX_BYTES "
            f"({settings.image_max_bytes})",
        )
    filename = file.filename or "image.jpg"
    return await run_image_scan(data, filename, file.content_type)


@router.post("/scan/network", response_model=ScanResult)
async def scan_network(body: ScanRequest) -> ScanResult:
    """Sweep an IP / CIDR / hostname for open ports and IP cameras.

    Defaults to LAN-only (private address space). Scans up to
    `NETWORK_SCAN_MAX_HOSTS` addresses; flip `ALLOW_PUBLIC_NETWORK_SCAN=1`
    in the backend .env to allow public ranges you have permission for.
    """
    return await run_network_scan(body.target.strip(), body.deep)


@router.get("/scan/types")
async def list_types() -> dict:
    out = {}
    for t in registry.all_types():
        out[t] = [
            {
                "name": s.name,
                "available": s.is_available(),
                "requires_keys": list(s.requires_keys),
                "deep_only": s.deep_only,
            }
            for s in registry.for_target(t)
        ]
    out["image"] = image_scanner_info()
    out["network"] = network_scanner_info()
    return out
