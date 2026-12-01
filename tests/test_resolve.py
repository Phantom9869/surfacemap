from unittest import mock

import dns.exception
import dns.resolver

from fakes import FakeDns
from surfacemap import resolve
from surfacemap.ratelimit import RateLimiter


def test_plain_a_and_aaaa():
    c = FakeDns({("www.example.com", "A"): ["93.184.215.14"], ("www.example.com", "AAAA"): ["2606::1"]})
    rec = resolve.resolve_host("www.example.com", c)
    assert rec.resolved and rec.a == ["93.184.215.14"] and rec.aaaa == ["2606::1"]
    assert rec.cname == [] and rec.takeover is None


def test_nxdomain():
    rec = resolve.resolve_host("nope.example.com", FakeDns())
    assert rec.status == "nxdomain" and not rec.takeover


def test_cname_chain_followed():
    c = FakeDns({
        ("cdn.example.com", "CNAME"): ["edge.cdnprovider.net"],
        ("edge.cdnprovider.net", "CNAME"): ["e1.cdnprovider.net"],
        ("e1.cdnprovider.net", "A"): ["1.2.3.4"],
    })
    rec = resolve.resolve_host("cdn.example.com", c)
    assert rec.cname == ["edge.cdnprovider.net", "e1.cdnprovider.net"]
    assert rec.a == ["1.2.3.4"] and rec.resolved and rec.takeover is None


def test_dangling_cname_to_known_service_flagged():
    c = FakeDns({("blog.example.com", "CNAME"): ["oldblog.herokuapp.com"]})
    rec = resolve.resolve_host("blog.example.com", c)
    assert rec.status == "no-address"
    assert rec.service == "Heroku"
    assert "dangling CNAME" in rec.takeover and "NXDOMAIN" in rec.takeover


def test_dangling_cname_to_cloudflare_pages_flagged():
    c = FakeDns({("docs.example.com", "CNAME"): ["unused.pages.dev"]})
    rec = resolve.resolve_host("docs.example.com", c)
    assert rec.status == "no-address"
    assert rec.service == "Cloudflare Pages"
    assert "unused.pages.dev" in rec.takeover


def test_dangling_cname_unknown_service_still_flagged():
    c = FakeDns({("x.example.com", "CNAME"): ["gone.example.net"], ("gone.example.net", "A"): []})
    rec = resolve.resolve_host("x.example.com", c)
    assert rec.service is None
    assert "no A/AAAA records" in rec.takeover


def test_live_service_cname_not_flagged():
    c = FakeDns({("docs.example.com", "CNAME"): ["acme.github.io"], ("acme.github.io", "A"): ["185.199.108.153"]})
    rec = resolve.resolve_host("docs.example.com", c)
    assert rec.service == "GitHub Pages" and rec.takeover is None and rec.resolved


def test_cname_loop_detected():
    c = FakeDns({("a.example.com", "CNAME"): ["b.example.com"], ("b.example.com", "CNAME"): ["a.example.com"]})
    rec = resolve.resolve_host("a.example.com", c)
    assert rec.error == "CNAME loop"


def test_dns_error_recorded():
    c = FakeDns(errors={"t.example.com": dns.exception.Timeout()})
    rec = resolve.resolve_host("t.example.com", c)
    assert rec.status == "error" and rec.error == "Timeout"


def test_match_service():
    assert resolve.match_service("bucket.s3.amazonaws.com.") == "AWS S3"
    assert resolve.match_service("bucket.s3-website-us-east-1.amazonaws.com") == "AWS S3 website"
    assert resolve.match_service("acme.pages.dev") == "Cloudflare Pages"
    assert resolve.match_service("app.web.app") == "Firebase"
    assert resolve.match_service("shop.azurefd.net") == "Azure Front Door"
    assert resolve.match_service("cname.vercel-dns.com") == "Vercel"
    assert resolve.match_service("org.ondigitalocean.app") == "DigitalOcean App Platform"
    assert resolve.match_service("notgithub.io.example.com") is None
    assert resolve.match_service("pages.dev.evil.net") is None
    assert resolve.match_service("web.app.example.com") is None


def test_detect_wildcard():
    class Wild:
        def query(self, name, rdtype):
            return ["10.0.0.1"] if rdtype == "A" else []
    assert resolve.detect_wildcard("example.com", Wild()) == {"10.0.0.1"}
    assert resolve.detect_wildcard("example.com", FakeDns()) == set()


def test_resolve_many_preserves_order_and_callbacks():
    c = FakeDns({("a.example.com", "A"): ["1.1.1.1"], ("b.example.com", "A"): ["2.2.2.2"]})
    seen = []
    out = resolve.resolve_many(["a.example.com", "b.example.com", "c.example.com"], c,
                               workers=3, on_result=seen.append)
    assert [r.name for r in out] == ["a.example.com", "b.example.com", "c.example.com"]
    assert [r.status for r in out] == ["resolved", "resolved", "nxdomain"]
    assert len(seen) == 3
    assert resolve.resolve_many([], c) == []


def test_dnsclient_wraps_dnspython():
    client = resolve.DnsClient(timeout=1.5, nameservers=["9.9.9.9"])
    assert client.resolver.lifetime == 1.5 and client.resolver.nameservers == ["9.9.9.9"]
    with mock.patch.object(client.resolver, "resolve", side_effect=dns.resolver.NXDOMAIN()):
        try:
            client.query("x.example.com", "A")
        except resolve.NXDomain:
            pass
        else:
            raise AssertionError("expected NXDomain")
    empty = mock.Mock(rrset=None)
    with mock.patch.object(client.resolver, "resolve", return_value=empty):
        assert client.query("x.example.com", "A") == []
    rr = mock.Mock()
    rr.target.to_text.return_value = "Target.Example.NET."
    with mock.patch.object(client.resolver, "resolve", return_value=mock.Mock(rrset=[rr])):
        assert client.query("x.example.com", "CNAME") == ["target.example.net"]


def test_rate_limiter_spaces_calls():
    now = [0.0]
    slept = []
    rl = RateLimiter(2, clock=lambda: now[0], sleep=slept.append)
    rl.acquire(); rl.acquire(); rl.acquire()
    assert slept == [0.5, 1.0]


def test_rate_limiter_disabled():
    slept = []
    rl = RateLimiter(0, sleep=slept.append)
    for _ in range(5):
        rl.acquire()
    assert slept == []
