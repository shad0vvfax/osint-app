"""Tests for the in-memory log buffer + /logs endpoint."""
from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.logging import configure_logging, memory_log_handler
from app.main import app


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(settings, "api_token", "test-token")
    configure_logging()  # idempotent
    memory_log_handler.records.clear()
    return TestClient(app)


def _log(level: int, msg: str) -> None:
    logging.getLogger("test").log(level, msg)


def test_requires_bearer_token(client: TestClient) -> None:
    r = client.get("/api/v1/logs")
    assert r.status_code == 401


def test_returns_buffered_records(client: TestClient) -> None:
    _log(logging.INFO, "scan started")
    _log(logging.WARNING, "upload slow")
    _log(logging.ERROR, "upload failed")

    r = client.get("/api/v1/logs", headers={"Authorization": "Bearer test-token"})
    assert r.status_code == 200
    body = r.json()
    msgs = [e["message"] for e in body["logs"]]
    assert "scan started" in msgs
    assert "upload slow" in msgs
    assert "upload failed" in msgs
    assert body["capacity"] == memory_log_handler.records.maxlen


def test_filters_by_level(client: TestClient) -> None:
    _log(logging.INFO, "noise")
    _log(logging.ERROR, "real problem")

    r = client.get(
        "/api/v1/logs",
        params={"level": "ERROR"},
        headers={"Authorization": "Bearer test-token"},
    )
    assert r.status_code == 200
    msgs = [e["message"] for e in r.json()["logs"]]
    assert msgs == ["real problem"]


def test_filters_by_since(client: TestClient) -> None:
    _log(logging.INFO, "first")
    cutoff = memory_log_handler.records[-1]["ts"]
    _log(logging.INFO, "second")

    r = client.get(
        "/api/v1/logs",
        params={"since": cutoff},
        headers={"Authorization": "Bearer test-token"},
    )
    assert r.status_code == 200
    msgs = [e["message"] for e in r.json()["logs"]]
    assert msgs == ["second"]


def test_rejects_unknown_level(client: TestClient) -> None:
    r = client.get(
        "/api/v1/logs",
        params={"level": "LOUD"},
        headers={"Authorization": "Bearer test-token"},
    )
    assert r.status_code == 400
