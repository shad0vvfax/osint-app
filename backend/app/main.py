"""OSINT Scanner API — FastAPI entry point."""
from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.api.logs import router as logs_router
from app.api.scan import router as scan_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.core.security import require_token
from app.scanners import registry  # noqa: F401 — imports register scanners

configure_logging()

limiter = Limiter(key_func=get_remote_address,
                  default_limits=[f"{settings.rate_limit_per_minute}/minute"])

# Disable FastAPI's default public /docs, /redoc, and /openapi.json. We
# re-expose the same three endpoints below, gated by the bearer token,
# so an anonymous visitor can't read the whole API surface off the box.
app = FastAPI(
    title=settings.api_title,
    version=settings.api_version,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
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


# ---- Authenticated API docs ------------------------------------------------
# Returning the JSON schema and the two HTML viewers behind the same
# bearer dependency used for scan endpoints. Swagger / ReDoc still fetch
# /openapi.json from the browser, so a user who wants to actually use
# the docs UI has to click "Authorize" in Swagger and paste the token —
# otherwise the schema fetch 401s and the UI stays empty. That's fine:
# this feature is for the owner, not drive-by visitors.
_PROTECTED_OPENAPI_URL = "/openapi.json"


@app.get(_PROTECTED_OPENAPI_URL, include_in_schema=False,
         dependencies=[Depends(require_token)])
async def protected_openapi() -> dict:
    return app.openapi()


@app.get("/docs", include_in_schema=False,
         dependencies=[Depends(require_token)])
async def protected_swagger() -> object:
    return get_swagger_ui_html(
        openapi_url=_PROTECTED_OPENAPI_URL,
        title=f"{settings.api_title} — docs",
    )


@app.get("/redoc", include_in_schema=False,
         dependencies=[Depends(require_token)])
async def protected_redoc() -> object:
    return get_redoc_html(
        openapi_url=_PROTECTED_OPENAPI_URL,
        title=f"{settings.api_title} — redoc",
    )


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
