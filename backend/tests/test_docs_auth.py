"""Tests that /docs, /redoc, and /openapi.json require the bearer token.

Before this, FastAPI's auto-docs were anonymously readable. A neighbor
on the same WiFi could visit http://host:port/docs and learn the full
API surface. They stay available to the owner (who holds the token);
they stop serving anyone else.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app


@pytest.fixture(autouse=True)
def _real_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "api_token", "the-real-token")


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _auth(token: str = "the-real-token") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ------- unauthenticated: all three must 401 --------------------------------

@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_endpoints_require_token(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 401, f"{path} is still public! status={r.status_code}"


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_endpoints_reject_wrong_token(client: TestClient, path: str) -> None:
    r = client.get(path, headers=_auth("not-the-real-token"))
    assert r.status_code == 401


# ------- authenticated: all three still work --------------------------------

def test_openapi_json_served_with_token(client: TestClient) -> None:
    r = client.get("/openapi.json", headers=_auth())
    assert r.status_code == 200
    body = r.json()
    assert "openapi" in body
    assert "paths" in body
    # Spot-check an endpoint we know should be listed.
    assert "/api/v1/scan/network" in body["paths"]


def test_swagger_served_with_token(client: TestClient) -> None:
    r = client.get("/docs", headers=_auth())
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert "swagger" in r.text.lower()


def test_redoc_served_with_token(client: TestClient) -> None:
    r = client.get("/redoc", headers=_auth())
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert "redoc" in r.text.lower()


# ------- the landing page stays open ----------------------------------------

def test_root_landing_page_stays_public(client: TestClient) -> None:
    """GET / is the only health/informational endpoint — no sensitive data,
    stays public so you can confirm the backend is up from a browser."""
    r = client.get("/")
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == settings.api_title
