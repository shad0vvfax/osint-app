"""Tests for the API-key redaction filter in app.core.logging."""
from __future__ import annotations

import logging

import pytest

from app.core.logging import _RedactSensitiveFilter, _redact


def _record(msg: str, *args: object) -> logging.LogRecord:
    return logging.LogRecord(
        name="test", level=logging.INFO, pathname=__file__, lineno=0,
        msg=msg, args=args, exc_info=None,
    )


def test_redact_helper_rewrites_known_params() -> None:
    url = "https://api.shodan.io/shodan/host/8.8.8.8?key=SECRETVALUE"
    assert _redact(url) == "https://api.shodan.io/shodan/host/8.8.8.8?key=<redacted>"


def test_redact_helper_handles_each_param_name() -> None:
    for name in (
        "api_key", "apikey", "access_key", "access-token",
        "token", "auth", "password", "secret",
    ):
        url = f"https://x.example/?{name}=SECRETVALUE"
        assert _redact(url).endswith(f"?{name}=<redacted>"), name


def test_redact_helper_ignores_unknown_params() -> None:
    url = "https://x.example/?q=cats&page=3"
    assert _redact(url) == url


def test_redact_helper_only_matches_leading_sep() -> None:
    # "monkey=X" shouldn't be touched; "&key=" should.
    url = "https://x.example/?monkey=A&key=B"
    assert _redact(url) == "https://x.example/?monkey=A&key=<redacted>"


def test_filter_rewrites_formatted_message() -> None:
    f = _RedactSensitiveFilter()
    r = _record("HTTP Request: GET https://x.example?key=%s", "SECRETVALUE")
    f.filter(r)
    # After filter, record.msg holds the redacted formatted string and
    # args are cleared so formatters don't re-interpolate the value.
    assert r.getMessage() == "HTTP Request: GET https://x.example?key=<redacted>"
    assert r.args is None


def test_filter_leaves_non_secret_messages_alone() -> None:
    f = _RedactSensitiveFilter()
    r = _record("image uploaded via %s: %s", "catbox", "https://files.catbox.moe/abc.jpg")
    f.filter(r)
    assert r.getMessage() == "image uploaded via catbox: https://files.catbox.moe/abc.jpg"
    # args kept intact when nothing was redacted.
    assert r.args == ("catbox", "https://files.catbox.moe/abc.jpg")


def test_filter_handles_multiple_secrets_in_one_message() -> None:
    f = _RedactSensitiveFilter()
    r = _record("x?key=AAA / y?token=BBB", )
    f.filter(r)
    msg = r.getMessage()
    assert "AAA" not in msg and "BBB" not in msg
    assert msg.count("<redacted>") == 2
