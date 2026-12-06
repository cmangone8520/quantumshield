"""Exports escape text that came from the scanned server."""

import copy

import pytest

from quantumshield import reports
from quantumshield.assessment import assess, grade_for

EVIL = '<img src=x onerror=alert(1)> [click](https://evil.example) | **bold** `code`'


@pytest.fixture(scope="module")
def record(servers, openssl):
    import asyncio
    from quantumshield.scanner import run_scan
    raw = asyncio.run(run_scan(servers.target("legacy"), openssl, timeout=4))
    for cert in raw["baseline"]["certs"]:
        cert["subject"] = cert["issuer"] = EVIL
    return {"id": "00000000-0000-0000-0000-000000000000", "created_at": "2026-12-06T00:00:00+00:00",
            "target": raw["target"], "duration_ms": 1, "handshakes": raw["handshakes"],
            "openssl_version": raw["openssl_version"], "assessment": assess(raw), "raw": {}}


def test_html_escapes_server_text(record):
    page = reports.to_html(record)
    assert "<img" not in page and "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "<script" not in page


def test_markdown_escapes_server_text(record):
    text = reports.to_markdown(record)
    assert "<img" not in text
    assert "[click](https" not in text, "no live links"
    assert "\\| \\*\\*bold\\*\\*" in text, "can't break out of a table cell or add formatting"


def test_filename_is_safe(record):
    r = copy.deepcopy(record)
    r["target"]["host"] = '../"evil'
    assert reports.filename(r, "md") == "quantumshield-..__evil-2026-12-06.md"


def test_grades():
    assert [grade_for(s) for s in (100, 85, 84, 70, 55, 40, 39)] == ["A", "A", "B", "B", "C", "D", "F"]
