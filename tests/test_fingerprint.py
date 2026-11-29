from surfacemap.fingerprint import fingerprint


def test_server_and_powered_by_headers():
    tech = fingerprint({"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.2"})
    assert tech == ["nginx", "PHP"]


def test_header_names_case_insensitive_and_presence_signatures():
    assert "Cloudflare" in fingerprint({"CF-RAY": "8abc-BOM"})
    assert "Amazon CloudFront" in fingerprint({"x-amz-cf-id": "abc"})


def test_cookies_and_body():
    body = '<link href="/wp-content/themes/x.css"><script src="/js/jquery-3.7.1.min.js"></script>'
    tech = fingerprint({"Set-Cookie": "PHPSESSID=abc; path=/"}, body)
    assert tech == ["jQuery", "PHP", "WordPress"]


def test_generator_meta_tag():
    body = '<meta name="generator" content="Hugo 0.120.4">'
    assert fingerprint({}, body) == ["Hugo 0.120.4"]


def test_no_false_positives_on_empty():
    assert fingerprint({}, "") == []
    assert fingerprint(None) == []
