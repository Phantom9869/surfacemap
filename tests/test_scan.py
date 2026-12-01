from unittest import mock

import pytest

from fakes import FakeDns
from surfacemap import ct, scan
from surfacemap.probe import ProbeResult


ZONE = {
    ("example.com", "A"): ["93.184.215.14"],
    ("www.example.com", "A"): ["93.184.215.14"],
    ("blog.example.com", "CNAME"): ["gone.herokuapp.com"],
    ("api.example.com", "A"): ["10.1.1.1"],
    ("dev.example.com", "A"): ["10.1.1.2"],
}


class FakeSession:
    def __init__(self):
        self.max_redirects = 5

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url, **kw):
        resp = mock.Mock(status_code=200, url=url, history=[], encoding="utf-8")
        resp.headers = {"Server": "nginx"}
        resp.iter_content.return_value = [b"<title>Hi</title>"]
        return resp


def fake_ct(names):
    def fetch(root, timeout, excludes):
        from surfacemap.domain import filter_scope
        return filter_scope(names, root, excludes)
    return fetch


def test_full_pipeline_with_ct():
    opts = scan.ScanOptions(root="example.com", rate=0)
    out = scan.run(opts, dns_client=FakeDns(ZONE), session_factory=FakeSession,
                   fetch_ct=fake_ct(["www.example.com", "blog.example.com", "ghost.example.com"]),
                   fetch_tls=lambda *a, **k: {"subject": "example.com", "not_after": "2027-01-15T00:00:00Z",
                                              "days_left": 44, "expired": False, "expires_soon": False})
    names = [h["name"] for h in out["hosts"]]
    assert names == ["example.com", "blog.example.com", "ghost.example.com", "www.example.com"]
    byname = {h["name"]: h for h in out["hosts"]}
    assert byname["example.com"]["sources"] == ["input"]
    assert byname["blog.example.com"]["takeover"]
    assert byname["ghost.example.com"]["status"] == "nxdomain"
    assert byname["www.example.com"]["http"][0]["title"] == "Hi"
    assert byname["www.example.com"]["http"][0]["tls"]["subject"] == "example.com"
    assert out["summary"]["live_http"] == 2 and out["sources"] == {"crtsh": 3}


def test_brute_force_keeps_only_resolving_names(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("api\nnothere\nwww\n")
    opts = scan.ScanOptions(root="example.com", use_ct=False, brute=True, wordlist=str(wl),
                            probe=False, rate=0)
    out = scan.run(opts, dns_client=FakeDns(ZONE))
    byname = {h["name"]: h for h in out["hosts"]}
    assert set(byname) == {"example.com", "api.example.com", "www.example.com"}
    assert byname["api.example.com"]["sources"] == ["bruteforce"]
    assert out["sources"] == {"bruteforce": 2}
    assert all(h["http"] == [] for h in out["hosts"])


def test_brute_force_filters_wildcard():
    class Wild(FakeDns):
        def query(self, name, rdtype):
            if name.startswith("sm-") or name == "anything.example.com":
                return ["6.6.6.6"] if rdtype == "A" else []
            return super().query(name, rdtype)

    zone = dict(ZONE)
    zone[("anything.example.com", "A")] = ["6.6.6.6"]
    opts = scan.ScanOptions(root="example.com", use_ct=False, brute=True, probe=False, rate=0)
    with mock.patch("surfacemap.brute.load_wordlist", return_value=["anything", "api"]):
        out = scan.run(opts, dns_client=Wild(zone))
    names = {h["name"] for h in out["hosts"]}
    assert "anything.example.com" not in names and "api.example.com" in names
    assert out["wildcard_ips"] == ["6.6.6.6"]


def test_ct_failure_is_warning_when_root_resolves():
    def boom(*a, **k):
        raise ct.CTError("crt.sh HTTP 503")
    logs = []
    out = scan.run(scan.ScanOptions(root="example.com", probe=False), dns_client=FakeDns(ZONE),
                   fetch_ct=boom, log=logs.append)
    assert [h["name"] for h in out["hosts"]] == ["example.com"]
    assert any("503" in m for m in logs)


def test_excluded_root_with_failed_ct_raises():
    def boom(*a, **k):
        raise ct.CTError("crt.sh HTTP 503")
    opts = scan.ScanOptions(root="example.com", excludes=["example.com"], probe=False)
    with pytest.raises(scan.ScanError, match="503"):
        scan.run(opts, dns_client=FakeDns(ZONE), fetch_ct=boom)


def test_hackertarget_and_otx_names_are_merged():
    def ht(root, timeout, excludes):
        from surfacemap.domain import filter_scope
        return filter_scope(["api.example.com"], root, excludes)

    def otx(root, timeout, excludes):
        from surfacemap.domain import filter_scope
        return filter_scope(["api.example.com", "dev.example.com"], root, excludes)

    opts = scan.ScanOptions(root="example.com", use_ct=False, use_hackertarget=True,
                            use_otx=True, probe=False, rate=0)
    out = scan.run(opts, dns_client=FakeDns(ZONE), fetch_hackertarget=ht, fetch_otx=otx)
    byname = {h["name"]: h for h in out["hosts"]}
    assert set(byname) == {"example.com", "api.example.com", "dev.example.com"}
    assert byname["api.example.com"]["sources"] == ["hackertarget", "otx"]
    assert byname["dev.example.com"]["sources"] == ["otx"]
    assert out["sources"] == {"hackertarget": 1, "otx": 2}


def test_passive_source_failure_is_warning_when_root_resolves():
    def boom(*a, **k):
        from surfacemap.sources import SourceError
        raise SourceError("HackerTarget HTTP 429")

    logs = []
    opts = scan.ScanOptions(root="example.com", use_ct=False, use_hackertarget=True,
                            probe=False, rate=0)
    out = scan.run(opts, dns_client=FakeDns(ZONE), fetch_hackertarget=boom, log=logs.append)
    assert [h["name"] for h in out["hosts"]] == ["example.com"]
    assert any("429" in m for m in logs)


def test_path_checks_run_on_live_hosts():
    findings = {
        "example.com": [{
            "path": "/.env", "status": 200, "interesting": True,
            "reason": "exposed .env file", "snippet": "keys: SECRET_KEY", "error": None,
        }],
        "www.example.com": [{
            "path": "/robots.txt", "status": 200, "interesting": False,
            "reason": "robots.txt present", "snippet": None, "error": None,
        }],
    }

    def fake_check(bases, **kwargs):
        assert "example.com" in bases and "www.example.com" in bases
        assert "blog.example.com" not in bases  # not resolved
        return findings

    import surfacemap.paths as paths_mod
    opts = scan.ScanOptions(root="example.com", check_paths=True, rate=0)
    with mock.patch.object(paths_mod, "check_many", side_effect=fake_check):
        out = scan.run(opts, dns_client=FakeDns(ZONE), session_factory=FakeSession,
                       fetch_ct=fake_ct(["www.example.com", "blog.example.com"]),
                       fetch_tls=lambda *a, **k: None)
    byname = {h["name"]: h for h in out["hosts"]}
    assert byname["example.com"]["paths"][0]["interesting"] is True
    assert "SECRET_KEY" in byname["example.com"]["paths"][0]["snippet"]
    assert out["summary"]["exposed_paths"] == 1


def test_limit_keeps_root_and_drops_the_rest():
    names = [f"h{i}.example.com" for i in range(8)]
    logs = []
    opts = scan.ScanOptions(root="example.com", probe=False, rate=0, limit=3)
    out = scan.run(opts, dns_client=FakeDns(ZONE), fetch_ct=fake_ct(names), log=logs.append)
    kept = [h["name"] for h in out["hosts"]]
    assert kept[0] == "example.com"
    assert len(kept) == 3
    assert any("limited to 3 names" in m and "dropped" in m for m in logs)


def test_limit_not_applied_when_under_cap():
    opts = scan.ScanOptions(root="example.com", probe=False, rate=0, limit=50)
    out = scan.run(opts, dns_client=FakeDns(ZONE),
                   fetch_ct=fake_ct(["www.example.com", "blog.example.com"]))
    assert {h["name"] for h in out["hosts"]} == {
        "example.com", "www.example.com", "blog.example.com"}
