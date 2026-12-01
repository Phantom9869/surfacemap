from unittest import mock

import requests

from surfacemap import probe


class FakeResp:
    def __init__(self, status=200, body=b"", headers=None, url="https://a.example.com/", history=()):
        self.status_code = status
        self._body = body
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        self.url = url
        self.history = list(history)
        self.encoding = "utf-8"
        self.closed = False

    def iter_content(self, n):
        for i in range(0, len(self._body), n):
            yield self._body[i:i + n]

    def close(self):
        self.closed = True


def session_with(*effects):
    s = mock.MagicMock()
    s.get.side_effect = list(effects)
    s.__enter__.return_value = s
    return s


def test_extract_title():
    assert probe.extract_title("<html><TITLE>\n  Hello &amp;\n world </TITLE>") == "Hello & world"
    assert probe.extract_title("<p>none</p>") is None
    assert probe.extract_title("<title>   </title>") is None


def test_probe_captures_fields_and_redirects():
    hop = mock.Mock(url="http://a.example.com/")
    resp = FakeResp(200, b"<title>Home</title>", {"Server": "nginx", "X-Powered-By": "Express"},
                    url="https://a.example.com/home", history=[hop])
    r = probe.probe_url("http://a.example.com/", session_with(resp))
    assert r.alive and r.status == 200 and r.title == "Home" and r.server == "nginx"
    assert r.final_url == "https://a.example.com/home"
    assert r.redirects == ["http://a.example.com/"]
    assert r.tech == ["Express", "nginx"]
    assert "missing CSP" in r.header_issues
    assert "missing HSTS" not in r.header_issues  # HTTP probe
    assert resp.closed


def test_probe_attaches_tls_info_on_https_only():
    def fake_tls(host, port, timeout):
        assert (host, port, timeout) == ("a.example.com", 443, 8.0)
        return {"subject": "a.example.com", "not_after": "2027-01-15T00:00:00Z", "expired": False}

    https = probe.probe_url("https://a.example.com/", session_with(FakeResp(200)), fetch_tls=fake_tls)
    assert https.tls["subject"] == "a.example.com"
    http = probe.probe_url("http://a.example.com/", session_with(FakeResp(200)), fetch_tls=fake_tls)
    assert http.tls is None


def test_probe_records_security_headers_on_https():
    resp = FakeResp(200, b"<title>Ok</title>", {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    })
    r = probe.probe_url("https://a.example.com/", session_with(resp))
    assert r.header_issues == []
    assert r.security_headers["strict-transport-security"] == "max-age=31536000"


def test_probe_tls_error_falls_back_unverified():
    s = session_with(requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"), FakeResp(403))
    r = probe.probe_url("https://a.example.com/", s)
    assert r.status == 403 and r.tls_error == "CERTIFICATE_VERIFY_FAILED"
    assert s.get.call_args_list[1].kwargs["verify"] is False


def test_probe_tls_error_twice():
    s = session_with(requests.exceptions.SSLError("x"), requests.exceptions.SSLError("x"))
    r = probe.probe_url("https://a.example.com/", s)
    assert not r.alive and r.error == "SSLError" and r.tls_error == "TLS error"
    # Unknown SSL errors are not retried without verification.
    assert s.get.call_count == 1


def test_probe_tls_eof_is_not_called_a_verify_failure():
    exc = requests.exceptions.SSLError("SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred")
    s = session_with(exc, FakeResp(200))
    r = probe.probe_url("https://a.example.com/", s)
    assert not r.alive and r.error == "SSLError"
    assert r.tls_error == "connection closed"
    assert s.get.call_count == 1


def test_probe_errors():
    for exc, name in [(requests.exceptions.ConnectTimeout(), "Timeout"),
                      (requests.exceptions.TooManyRedirects(), "TooManyRedirects"),
                      (requests.exceptions.ConnectionError(), "ConnectionError")]:
        r = probe.probe_url("http://a.example.com/", session_with(exc))
        assert not r.alive and r.error == name


def test_body_is_capped(monkeypatch):
    monkeypatch.setattr(probe, "MAX_BODY", 100)
    resp = FakeResp(200, b"x" * 1000 + b"<title>late</title>")
    r = probe.probe_url("http://a.example.com/", session_with(resp))
    assert r.title is None


def test_probe_host_tries_both_schemes():
    s = session_with(FakeResp(200), FakeResp(301))
    out = probe.probe_host("a.example.com", s)
    assert [x.url for x in out] == ["https://a.example.com/", "http://a.example.com/"]
    assert s.get.call_args.kwargs["timeout"] == 8.0


def test_probe_many_uses_session_factory():
    calls = []

    def factory():
        s = session_with(FakeResp(200), FakeResp(200))
        calls.append(s)
        return s

    seen = []
    out = probe.probe_many(["a.example.com", "b.example.com"], workers=2, session_factory=factory,
                           on_result=lambda h, r: seen.append(h))
    assert set(out) == {"a.example.com", "b.example.com"}
    assert len(calls) == 2 and sorted(seen) == ["a.example.com", "b.example.com"]
    assert probe.probe_many([]) == {}
