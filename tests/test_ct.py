from unittest import mock

import pytest
import requests

from surfacemap import ct


class FakeResp:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text


def make_session(*responses):
    sess = mock.Mock()
    sess.get.side_effect = list(responses)
    return sess


ENTRIES = [
    {"name_value": "www.example.com\n*.example.com\nAPI.example.com", "common_name": "example.com"},
    {"name_value": "mail.example.com", "common_name": "mail.example.com"},
    {"name_value": "other.org", "common_name": "evil.example.com.attacker.net"},
    "junk",
]


def test_parse_crtsh_extracts_scoped_names():
    assert ct.parse_crtsh(ENTRIES, "example.com") == [
        "example.com", "api.example.com", "mail.example.com", "www.example.com"]


def test_parse_crtsh_honours_excludes():
    assert "mail.example.com" not in ct.parse_crtsh(ENTRIES, "example.com", excludes=["mail.example.com"])


def test_fetch_crtsh_success_sends_wildcard_query():
    import json
    sess = make_session(FakeResp(200, json.dumps(ENTRIES)))
    out = ct.fetch_crtsh("example.com", session=sess, backoff=0)
    assert "www.example.com" in out
    _, kwargs = sess.get.call_args
    assert kwargs["params"] == {"q": "%.example.com", "output": "json"}
    assert "surfacemap" in kwargs["headers"]["User-Agent"]


def test_fetch_crtsh_empty_body_returns_empty():
    assert ct.fetch_crtsh("example.com", session=make_session(FakeResp(200, "  ")), backoff=0) == []


def test_fetch_crtsh_retries_transient_errors():
    sess = make_session(FakeResp(503), requests.ConnectionError("boom"), FakeResp(200, "[]"))
    assert ct.fetch_crtsh("example.com", session=sess, retries=2, backoff=0) == []
    assert sess.get.call_count == 3


def test_fetch_crtsh_gives_up_after_retries():
    sess = make_session(FakeResp(502), FakeResp(502))
    with pytest.raises(ct.CTError, match="502"):
        ct.fetch_crtsh("example.com", session=sess, retries=1, backoff=0)


def test_fetch_crtsh_non_retryable_status_fails_fast():
    sess = make_session(FakeResp(404))
    with pytest.raises(ct.CTError, match="404"):
        ct.fetch_crtsh("example.com", session=sess, retries=3, backoff=0)
    assert sess.get.call_count == 1


def test_fetch_crtsh_invalid_json():
    with pytest.raises(ct.CTError, match="invalid JSON"):
        ct.fetch_crtsh("example.com", session=make_session(FakeResp(200, "<html>")), backoff=0)


def test_fetch_crtsh_unexpected_shape():
    with pytest.raises(ct.CTError, match="unexpected"):
        ct.fetch_crtsh("example.com", session=make_session(FakeResp(200, '{"a": 1}')), backoff=0)
