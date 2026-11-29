"""Public smoke tests for Fetch Metadata classification."""

from __future__ import annotations

from fmx import audit, decide, parse, relation


def test_full_metadata_is_classified() -> None:
    parsed = parse(
        {
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-User": "?1",
        }
    )
    assert parsed["site"] == "same-origin"
    assert parsed["user"] is True
    assert parsed["warnings"] == []


def test_relation_splits_origin_site_and_cross_site() -> None:
    assert relation("https://a.example.com/list", "https://b.example.com/item") == "same-site"
    assert relation("https://example.com/a", "https://other.org/a") == "cross-site"


def test_cross_site_write_is_blocked() -> None:
    result = decide(
        {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors"},
        {"origin": "https://example.com", "target": "https://other.org", "method": "POST"},
    )
    assert result["allow"] is False
    assert result["codes"] == ["cross-site-write"]


def test_absent_metadata_uses_conservative_defaults() -> None:
    parsed = parse({})
    assert parsed["site"] == "cross-site"
    assert parsed["mode"] == "no-cors"
    assert parsed["dest"] == "empty"
    assert parsed["warnings"] == ["site-missing"]


def test_audit_counts_allowed_and_blocked() -> None:
    entries = [
        {
            "headers": {"sec-fetch-site": "same-origin"},
            "context": {"origin": "https://example.com/a", "target": "https://example.com/b", "method": "GET"},
        },
        {
            "headers": {"sec-fetch-site": "cross-site"},
            "context": {"origin": "https://example.com", "target": "https://other.org", "method": "POST"},
        },
    ]
    report = audit(entries)
    assert report["allowed"] == 1
    assert report["blocked"] == 1
    assert report["codes"] == ["cross-site-write"]