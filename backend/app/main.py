"""OSINT Scanner API — FastAPI entry point."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.api.logs import router as logs_router
from app.api.scan import router as scan_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.scanners import registry  # noqa: F401 — imports register scanners

configure_logging()

limiter = Limiter(key_func=get_remote_address,
                  default_limits=[f"{settings.rate_limit_per_minute}/minute"])

app = FastAPI(title=settings.api_title, version=settings.api_version)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS is open so the Android app can hit it over LAN; tighten this for prod.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router, prefix=settings.api_prefix)
app.include_router(logs_router, prefix=settings.api_prefix)


@app.get("/")
def health() -> dict:
    return {
        "name": settings.api_title,
        "version": settings.api_version,
        "scan_types": registry.all_types(),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app",
                host=settings.host, port=settings.port,
                reload=settings.debug)
