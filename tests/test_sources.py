from unittest import mock

import pytest
import requests

from surfacemap import sources


class FakeResp:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text


def make_session(*responses):
    sess = mock.Mock()
    sess.get.side_effect = list(responses)
    return sess


HT_BODY = """
www.example.com,93.184.215.14
mail.example.com,93.184.215.14
# comment
other.org,1.2.3.4
API.example.com,10.0.0.1
evil.example.com.attacker.net,9.9.9.9
"""


def test_parse_hackertarget_extracts_scoped_names():
    assert sources.parse_hackertarget(HT_BODY, "example.com") == [
        "api.example.com", "mail.example.com", "www.example.com"]


def test_parse_hackertarget_honours_excludes():
    out = sources.parse_hackertarget(HT_BODY, "example.com", excludes=["mail.example.com"])
    assert "mail.example.com" not in out
    assert "www.example.com" in out


def test_parse_hackertarget_empty():
    assert sources.parse_hackertarget("  ", "example.com") == []


@pytest.mark.parametrize("body", [
    "error check your search parameter",
    "API count exceeded - Increase Quota with Membership",
    "error invalid host",
    "<html><body>error</body></html>",
])
def test_parse_hackertarget_error_bodies(body):
    with pytest.raises(sources.SourceError, match="HackerTarget"):
        sources.parse_hackertarget(body, "example.com")


def test_fetch_hackertarget_success():
    sess = make_session(FakeResp(200, HT_BODY))
    out = sources.fetch_hackertarget("example.com", session=sess)
    assert "www.example.com" in out
    _, kwargs = sess.get.call_args
    assert kwargs["params"] == {"q": "example.com"}
    assert "surfacemap" in kwargs["headers"]["User-Agent"]


def test_fetch_hackertarget_http_error():
    with pytest.raises(sources.SourceError, match="HTTP 429"):
        sources.fetch_hackertarget("example.com", session=make_session(FakeResp(429, "slow down")))


def test_fetch_hackertarget_network_error():
    sess = mock.Mock()
    sess.get.side_effect = requests.ConnectionError("boom")
    with pytest.raises(sources.SourceError, match="query failed"):
        sources.fetch_hackertarget("example.com", session=sess)


OTX_PAYLOAD = {
    "passive_dns": [
        {"hostname": "www.example.com"},
        {"hostname": "cdn.example.com", "address": "1.2.3.4"},
        {"hostname_raw": "legacy.example.com"},
        {"hostname": "evil.com"},
        {"hostname": "x.staging.example.com"},
        "junk",
        {"address": "5.6.7.8"},
    ]
}


def test_parse_otx_extracts_scoped_names():
    assert sources.parse_otx(OTX_PAYLOAD, "example.com", excludes=["staging.example.com"]) == [
        "cdn.example.com", "legacy.example.com", "www.example.com"]


def test_parse_otx_bad_shape():
    with pytest.raises(sources.SourceError, match="unexpected"):
        sources.parse_otx(["not", "a", "dict"], "example.com")


def test_fetch_otx_success():
    import json
    sess = make_session(FakeResp(200, json.dumps(OTX_PAYLOAD)))
    out = sources.fetch_otx("example.com", session=sess)
    assert "cdn.example.com" in out
    url, kwargs = sess.get.call_args
    assert "example.com" in url[0]
    assert "surfacemap" in kwargs["headers"]["User-Agent"]


def test_fetch_otx_empty_body():
    assert sources.fetch_otx("example.com", session=make_session(FakeResp(200, "  "))) == []


def test_fetch_otx_404_is_empty():
    assert sources.fetch_otx("example.com", session=make_session(FakeResp(404, "missing"))) == []


def test_fetch_otx_invalid_json():
    with pytest.raises(sources.SourceError, match="invalid JSON"):
        sources.fetch_otx("example.com", session=make_session(FakeResp(200, "<html>")))


def test_fetch_otx_http_error():
    with pytest.raises(sources.SourceError, match="HTTP 503"):
        sources.fetch_otx("example.com", session=make_session(FakeResp(503, "")))


def test_fetch_otx_network_error():
    sess = mock.Mock()
    sess.get.side_effect = requests.Timeout("slow")
    with pytest.raises(sources.SourceError, match="query failed"):
        sources.fetch_otx("example.com", session=sess)
