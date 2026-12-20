"""Tests for the bearer-token auth helper."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import require_token


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(settings, "api_token", "the-real-token")

    app = FastAPI()

    @app.get("/guarded", dependencies=[__import__("fastapi").Depends(require_token)])
    async def guarded() -> dict:
        return {"ok": True}

    return TestClient(app)


def test_missing_header_is_401(client: TestClient) -> None:
    assert client.get("/guarded").status_code == 401


def test_wrong_scheme_is_401(client: TestClient) -> None:
    r = client.get("/guarded", headers={"Authorization": "Basic the-real-token"})
    assert r.status_code == 401


def test_wrong_token_is_401(client: TestClient) -> None:
    r = client.get("/guarded", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_right_token_is_200(client: TestClient) -> None:
    r = client.get("/guarded", headers={"Authorization": "Bearer the-real-token"})
    assert r.status_code == 200


def test_different_length_token_does_not_blow_up(client: TestClient) -> None:
    # compare_digest allows unequal-length inputs; make sure we don't
    # regress to a comparator that raises on them.
    r = client.get("/guarded", headers={"Authorization": "Bearer x"})
    assert r.status_code == 401
