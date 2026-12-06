import pytest

from surfacemap.domain import (
    InvalidDomainError,
    filter_scope,
    in_scope,
    is_excluded,
    is_valid_hostname,
    normalize,
    validate_root,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("  WWW.Example.COM. ", "www.example.com"),
        ("*.example.com", "example.com"),
        ("*.*.dev.example.com", "dev.example.com"),
        ("https://api.example.com/path?q=1", "api.example.com"),
        ("https://foo.bar:pass@example.com/path", "example.com"),
        ("foo.bar:secret@api.example.com", "api.example.com"),
        ("https://user@api.example.com:8443/path", "api.example.com"),
        ("example.com:8443", "example.com"),
        (".example.com", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("name", ["example.com", "a-b.example.co.uk", "x.io", "localhost"])
def test_valid_hostnames(name):
    assert is_valid_hostname(name)


@pytest.mark.parametrize(
    "name", ["", "-bad.example.com", "bad-.example.com", "a..b", "10.0.0.1", "ex ample.com",
             "a" * 64 + ".com", "under_score.com"]
)
def test_invalid_hostnames(name):
    assert not is_valid_hostname(name)


def test_validate_root_accepts_and_normalizes():
    assert validate_root("Example.COM.") == "example.com"


@pytest.mark.parametrize("bad", ["", "localhost", "not a domain", "1.2.3.4", "-x.com", "::1"])
def test_validate_root_rejects(bad):
    with pytest.raises(InvalidDomainError):
        validate_root(bad)


@pytest.mark.parametrize(
    "raw",
    [
        "https://example.com:65536/",
        "http://example.com:99999",
        "https://[::1]:65536/",
    ],
)
def test_validate_root_rejects_out_of_range_url_port(raw):
    """A pasted URL with an invalid port must not crash on urlsplit."""
    with pytest.raises(InvalidDomainError, match="invalid domain"):
        validate_root(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "https://foo.bar:pass@example.com",
        "https://user@example.com/path",
        "user:pass@example.com",
    ],
)
def test_validate_root_rejects_credentials(raw):
    """A pasted URL with userinfo must not be treated as a different host."""
    with pytest.raises(InvalidDomainError, match="credentials"):
        validate_root(raw)
    # The hostname itself is still recovered, so scope checks stay correct
    # if a name like this appears in a source list.
    assert normalize(raw) == "example.com"


def test_in_scope():
    assert in_scope("example.com", "example.com")
    assert in_scope("a.b.example.com", "example.com")
    assert not in_scope("badexample.com", "example.com")
    assert not in_scope("example.com.evil.net", "example.com")


def test_is_excluded_matches_subtree():
    assert is_excluded("dev.example.com", ["dev.example.com"])
    assert is_excluded("x.dev.example.com", ["DEV.example.com."])
    assert not is_excluded("devops.example.com", ["dev.example.com"])


def test_filter_scope_dedupes_sorts_and_excludes():
    names = ["b.example.com", "*.B.example.com", "a.example.com", "evil.com",
             "x.staging.example.com", "bad_name.example.com", "a.example.com."]
    out = filter_scope(names, "example.com", excludes=["staging.example.com"])
    assert out == ["a.example.com", "b.example.com"]
