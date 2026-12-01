from datetime import datetime, timezone
from pathlib import Path

import pytest

from surfacemap import tls

DATA = Path(__file__).parent / "data"
EXAMPLE_PEM = (DATA / "example-cert.pem").read_text()
EXPIRED_PEM = (DATA / "expired-cert.pem").read_text()
# Frozen 'now' so days_left stays stable regardless of when tests run.
NOW = datetime(2026, 12, 1, 18, 0, 0, tzinfo=timezone.utc)


def test_parse_example_cert_subject_san_and_expiry():
    info = tls.parse_pem(EXAMPLE_PEM, now=NOW)
    assert info["subject"] == "example.com"
    assert info["issuer"] == "example.com"
    assert info["san"] == ["example.com", "www.example.com", "api.example.com"]
    assert info["not_before"].startswith("2026-12-01T")
    assert info["not_after"].startswith("2027-01-15T")
    assert info["expired"] is False
    assert info["expires_soon"] is False
    assert 40 <= info["days_left"] <= 50


def test_parse_expired_cert():
    info = tls.parse_pem(EXPIRED_PEM, now=NOW)
    assert info["subject"] == "expired.example.com"
    assert info["san"] == ["expired.example.com"]
    assert info["not_before"] == "2020-01-01T00:00:00Z"
    assert info["not_after"] == "2020-01-15T00:00:00Z"
    assert info["expired"] is True
    assert info["expires_soon"] is False
    assert info["days_left"] < 0


def test_expires_soon_within_30_days():
    soon = datetime(2027, 1, 1, tzinfo=timezone.utc)
    info = tls.parse_pem(EXAMPLE_PEM, now=soon)
    assert info["expired"] is False
    assert info["expires_soon"] is True
    assert 0 <= info["days_left"] < 30


def test_parse_rejects_garbage():
    with pytest.raises(ValueError):
        tls.parse_pem("-----BEGIN CERTIFICATE-----\nZm9vYmFy\n-----END CERTIFICATE-----\n")
    with pytest.raises(ValueError):
        tls.pem_to_der("")


def test_fetch_certificate_uses_opener_and_marks_verified():
    def opener(host, port, timeout):
        assert (host, port, timeout) == ("example.com", 443, 5)
        return EXAMPLE_PEM, True, None
    info = tls.fetch_certificate("example.com", timeout=5, opener=opener, now=NOW)
    assert info["verified"] is True and info["subject"] == "example.com"
    assert "error" not in info


def test_fetch_certificate_keeps_verify_error_and_parses_anyway():
    def opener(host, port, timeout):
        return EXPIRED_PEM, False, "expired"
    info = tls.fetch_certificate("expired.example.com", opener=opener, now=NOW)
    assert info["verified"] is False and info["expired"] is True
    assert info["error"] == "expired"


def test_fetch_certificate_connection_error():
    def opener(host, port, timeout):
        raise TimeoutError("nope")
    assert tls.fetch_certificate("example.com", opener=opener) == {"error": "TimeoutError"}


def test_fetch_certificate_unparseable_pem():
    def opener(host, port, timeout):
        return "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n", True, None
    info = tls.fetch_certificate("example.com", opener=opener)
    assert info["verified"] is False and "unparseable" in info["error"]
