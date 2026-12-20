"""Bearer-token auth. Thin on purpose — this API is meant to run on a
private VPN or behind Tailscale/Cloudflare Tunnel, not public internet."""
import hmac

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
    # Constant-time compare: a plain `!=` leaks timing info character by
    # character, enough in principle to recover the token over a noisy
    # network given enough samples. The cost is negligible.
    if not hmac.compare_digest(token.encode("utf-8"),
                               settings.api_token.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )
