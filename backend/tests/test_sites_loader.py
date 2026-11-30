"""Tests for the sites.json loader in username_scanners."""
import json
from pathlib import Path

import pytest

from app.scanners.username_scanners import (
    SITES_FILE,
    _DEFAULT_SITES,
    _load_sites,
    _validate_site,
    USERNAME_RE,
)


def test_defaults_when_file_missing(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    assert _load_sites(missing) == _DEFAULT_SITES


def test_defaults_when_json_broken(tmp_path: Path, caplog) -> None:
    p = tmp_path / "sites.json"
    p.write_text("{ this is not json")
    with caplog.at_level("WARNING"):
        sites = _load_sites(p)
    assert sites == _DEFAULT_SITES
    assert any("unreadable" in r.message for r in caplog.records)


def test_defaults_when_top_level_not_a_list(tmp_path: Path) -> None:
    p = tmp_path / "sites.json"
    p.write_text(json.dumps({"name": "GitHub"}))
    assert _load_sites(p) == _DEFAULT_SITES


def test_loads_valid_entries(tmp_path: Path) -> None:
    p = tmp_path / "sites.json"
    p.write_text(json.dumps([
        {"name": "Foo", "url": "https://foo/{u}", "check": "status", "value": 200},
        {"name": "Bar", "url": "https://bar/{u}", "check": "body_absent", "value": "not found"},
    ]))
    sites = _load_sites(p)
    assert len(sites) == 2
    assert sites[0]["name"] == "Foo"


def test_invalid_entries_are_dropped(tmp_path: Path, caplog) -> None:
    p = tmp_path / "sites.json"
    p.write_text(json.dumps([
        {"name": "Good", "url": "https://x/{u}", "check": "status", "value": 200},
        {"name": "BadCheck", "url": "https://x/{u}", "check": "weird", "value": 200},
        {"name": "NoPlaceholder", "url": "https://x/static", "check": "status", "value": 200},
        {"name": "WrongValueType", "url": "https://x/{u}", "check": "status", "value": "200"},
        "not even a dict",
    ]))
    with caplog.at_level("WARNING"):
        sites = _load_sites(p)
    assert len(sites) == 1
    assert sites[0]["name"] == "Good"
    # Four bad entries → four warnings.
    assert sum("rejected" in r.message for r in caplog.records) == 4


def test_defaults_when_all_entries_invalid(tmp_path: Path) -> None:
    p = tmp_path / "sites.json"
    p.write_text(json.dumps([{"name": "nope"}]))
    assert _load_sites(p) == _DEFAULT_SITES


@pytest.mark.parametrize("entry", [
    {"name": "A", "url": "https://x/{u}", "check": "status", "value": 200},
    {"name": "B", "url": "https://x/{u}", "check": "body_absent", "value": "x"},
    {"name": "C", "url": "https://x/{u}", "check": "body_present", "value": "x"},
])
def test_validate_accepts_each_check_type(entry: dict) -> None:
    assert _validate_site(entry) is entry


@pytest.mark.parametrize("entry", [
    None,
    "string",
    {"name": "", "url": "https://x/{u}", "check": "status", "value": 200},
    {"url": "https://x/{u}", "check": "status", "value": 200},
    {"name": "A", "url": "https://x/no-placeholder", "check": "status", "value": 200},
    {"name": "A", "url": "https://x/{u}", "check": "status"},
])
def test_validate_rejects_malformed(entry: object) -> None:
    assert _validate_site(entry) is None


def test_defaults_are_internally_valid() -> None:
    """Sanity: every built-in fallback site passes validation."""
    for s in _DEFAULT_SITES:
        assert _validate_site(s) is s, s["name"]


def test_shipped_sites_json_loads_and_validates() -> None:
    """The canonical sites.json beside the scanner must parse and have
    every entry pass validation — this guards against hand-edited breakage."""
    assert SITES_FILE.exists(), "sites.json should ship next to the scanner"
    sites = _load_sites(SITES_FILE)
    assert len(sites) >= 10, "shipped sites.json should have the full default list"
    for s in sites:
        assert _validate_site(s) is s, s.get("name")


@pytest.mark.parametrize("good", ["alice", "bob_42", "u.ser-name", "AB"])
def test_username_regex_accepts(good: str) -> None:
    assert USERNAME_RE.match(good)


@pytest.mark.parametrize("bad", ["", "a", "a" * 33, "has space", "email@x", "sl/ash"])
def test_username_regex_rejects(bad: str) -> None:
    assert not USERNAME_RE.match(bad)
