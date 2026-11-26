"""Bearer-token auth. Thin on purpose — this API is meant to run on a
private VPN or behind Tailscale/Cloudflare Tunnel, not public internet."""
from fastapi import Header, HTTPException, status

from app.core.config import settings


async def require_token(authorization: str | None = Header(default=None)) -> None:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    if token != settings.api_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )
