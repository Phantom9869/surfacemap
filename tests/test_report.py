import json
from io import StringIO

import pytest

from surfacemap import report
from surfacemap.probe import ProbeResult
from surfacemap.resolve import HostRecord


def sample():
    recs = [
        HostRecord(name="www.example.com", a=["93.184.215.14"], status="resolved", sources=["crtsh"]),
        HostRecord(name="blog.example.com", cname=["old.herokuapp.com"], status="no-address",
                   service="Heroku", takeover="dangling CNAME -> old.herokuapp.com (Heroku): NXDOMAIN"),
        HostRecord(name="evil.example.com", a=["10.0.0.5"], status="resolved"),
    ]
    probes = {
        "www.example.com": [
            ProbeResult(url="https://www.example.com/", status=200, title="Example Domain",
                        server="ECS", final_url="https://www.example.com/", tech=["nginx"],
                        header_issues=["missing HSTS", "missing CSP"],
                        tls={"subject": "example.com", "issuer": "example.com",
                             "not_after": "2027-01-15T17:06:28Z", "days_left": 44,
                             "expired": False, "expires_soon": False, "san": ["example.com"]}),
            ProbeResult(url="http://www.example.com/", error="Timeout"),
        ],
        "evil.example.com": [
            ProbeResult(url="https://evil.example.com/", status=200,
                        title='<script>alert(1)</script>\x1b[31m', server="x\x07y",
                        final_url="https://evil.example.com/login", tls_error="self-signed",
                        tls={"subject": "evil.example.com", "not_after": "2020-01-15T00:00:00Z",
                             "days_left": -2512, "expired": True, "expires_soon": False}),
        ],
    }
    path_findings = {
        "www.example.com": [{
            "path": "/.git/HEAD", "status": 200, "interesting": True,
            "reason": "exposed Git HEAD", "snippet": "ref: refs/heads/main", "error": None,
        }],
    }
    return report.build_report("example.com", recs, probes, wildcard={"1.2.3.4"},
                               generated_at="2026-11-30T00:00:00+05:30", sources={"crtsh": 3},
                               path_findings=path_findings)


def test_summary_counts():
    assert sample()["summary"] == {
        "subdomains": 3, "resolved": 2, "live_http": 2, "takeover_candidates": 1, "header_issues": 1, "tls_issues": 1, "exposed_paths": 1,
    }


def test_json_roundtrip():
    data = json.loads(report.render_json(sample()))
    assert data["root"] == "example.com" and data["tool"] == "surfacemap"
    assert data["hosts"][0]["http"][0]["title"] == "Example Domain"
    assert data["wildcard_ips"] == ["1.2.3.4"]


def test_table_contents_and_control_chars_stripped():
    out = report.render_table(sample())
    assert "www.example.com" in out and "200 https" in out and "Example Domain" in out
    assert "no-address !" in out and "-> old.herokuapp.com" in out
    assert "takeover candidate" in out and "verify manually" in out
    assert "wildcard DNS detected: 1.2.3.4" in out
    assert "2 issue(s)" in out and "sec www.example.com: missing HSTS, missing CSP" in out
    assert "tls www.example.com: expires 2027-01-15 (44 days, CN=example.com)" in out
    assert "tls evil.example.com: EXPIRED on 2020-01-15, CN=evil.example.com" in out
    assert "path www.example.com: /.git/HEAD (exposed Git HEAD)" in out
    assert "\x1b" not in out and "\x07" not in out


def test_table_empty():
    r = report.build_report("example.com", [], {})
    assert "0 subdomains" in report.render_table(r)


def test_html_escapes_untrusted_content():
    out = report.render_html(sample())
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert out.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in out
    assert 'class="takeover"' in out and "TLS: self-signed" in out
    assert "missing HSTS, missing CSP" in out and "hosts with header issues" in out
    assert "cert example.com until 2027-01-15" in out
    assert "cert evil.example.com until 2020-01-15" in out and "TLS expiry issues" in out
    assert "/.git/HEAD" in out and "exposed Git HEAD" in out and "hosts with exposed paths" in out
    assert "http://www.example.com/ &mdash; Timeout" in out
    assert "<link" not in out and "src=\"http" not in out  # self-contained


def test_write_atomic(tmp_path):
    p = tmp_path / "r.json"
    report.write_atomic(str(p), "one")
    report.write_atomic(str(p), "two")
    assert p.read_text() == "two"
    assert [x.name for x in tmp_path.iterdir()] == ["r.json"]


def test_write_atomic_rejects_directory(tmp_path):
    with pytest.raises(IsADirectoryError):
        report.write_atomic(str(tmp_path), "x")


def test_csv_has_header_and_one_row_per_host():
    import csv
    from io import StringIO
    text = report.render_csv(sample())
    rows = list(csv.DictReader(StringIO(text)))
    assert [r["host"] for r in rows] == ["www.example.com", "blog.example.com", "evil.example.com"]
    www = rows[0]
    assert www["root"] == "example.com"
    assert www["dns_status"] == "resolved"
    assert www["http_status"] == "200"
    assert www["title"] == "Example Domain"
    assert www["tls_subject"] == "example.com"
    assert www["tls_expired"] == "false"
    assert www["exposed_paths"] == "/.git/HEAD"
    assert www["header_issues"] == "missing HSTS; missing CSP"
    blog = rows[1]
    assert "herokuapp.com" in blog["cname"]
    assert blog["http_status"] == ""
    evil = rows[2]
    assert evil["tls_expired"] == "true"
    # Control characters and commas in untrusted text must be legal CSV, not break rows.
    assert len(rows) == 3


def test_csv_escapes_commas_and_quotes():
    recs = [__import__("surfacemap.resolve", fromlist=["HostRecord"]).HostRecord(
        name="a.example.com", a=["10.0.0.1"], status="resolved")]
    from surfacemap.probe import ProbeResult
    probes = {"a.example.com": [ProbeResult(
        url="https://a.example.com/", status=200, title='Hello, "world"',
        server="nginx", tech=["nginx"])]}
    text = report.render_csv(report.build_report("example.com", recs, probes))
    assert 'Hello, ""world""' in text or '"Hello, ""world"""' in text
    import csv
    from io import StringIO
    row = next(csv.DictReader(StringIO(text)))
    assert row["title"] == 'Hello, "world"'


@pytest.mark.parametrize("title", ["=HYPERLINK(\"http://evil.example\",\"x\")", "+1+1", "-2+3", "@SUM(A1)"])
def test_csv_neutralizes_spreadsheet_formulas(title):
    import csv
    from surfacemap.probe import ProbeResult
    from surfacemap.resolve import HostRecord

    recs = [HostRecord(name="a.example.com", a=["10.0.0.1"], status="resolved")]
    probes = {"a.example.com": [ProbeResult(
        url="https://a.example.com/", status=200, title=title, server="=cmd|'/c calc'!A0")]}
    text = report.render_csv(report.build_report("example.com", recs, probes))
    row = list(csv.DictReader(StringIO(text)))[0]
    assert row["title"] == "'" + title
    assert row["server"] == "'=cmd|'/c calc'!A0"
    assert row["host"] == "a.example.com"


def test_csv_leaves_ordinary_text_alone():
    import csv
    from surfacemap.probe import ProbeResult
    from surfacemap.resolve import HostRecord

    recs = [HostRecord(name="a.example.com", a=["10.0.0.1"], status="resolved")]
    probes = {"a.example.com": [ProbeResult(
        url="https://a.example.com/", status=200, title="Welcome - Example", server="nginx")]}
    row = list(csv.DictReader(StringIO(report.render_csv(
        report.build_report("example.com", recs, probes)))))[0]
    assert row["title"] == "Welcome - Example"
    assert row["server"] == "nginx"
