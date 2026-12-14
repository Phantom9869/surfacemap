from surfacemap.headers import audit, collect


def test_collect_is_case_insensitive_and_records_absences():
    found = collect({"Strict-Transport-Security": "max-age=31536000", "Server": "nginx"})
    assert found["strict-transport-security"] == "max-age=31536000"
    assert found["content-security-policy"] is None
    assert "server" not in found


def test_audit_https_missing_all_common_headers():
    found, issues = audit({}, scheme="https")
    assert found["strict-transport-security"] is None
    assert issues == [
        "missing HSTS",
        "missing CSP",
        "missing X-Frame-Options",
        "missing X-Content-Type-Options",
        "missing Referrer-Policy",
    ]


def test_audit_skips_hsts_on_http():
    _, issues = audit({}, scheme="http")
    assert "missing HSTS" not in issues
    assert "missing CSP" in issues


def test_audit_accepts_a_complete_https_set():
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    found, issues = audit(headers, scheme="https")
    assert issues == []
    assert found["permissions-policy"] == "camera=()"


def test_csp_frame_ancestors_covers_x_frame_options():
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
    }
    _, issues = audit(headers, scheme="https")
    assert issues == []


def test_hsts_without_max_age_and_tiny_max_age():
    _, issues = audit({"Strict-Transport-Security": "includeSubDomains"}, scheme="https")
    assert "HSTS missing max-age" in issues
    _, issues = audit({"Strict-Transport-Security": "max-age=60"}, scheme="https")
    assert "HSTS max-age is under 1 day" in issues


def test_xcto_must_be_nosniff():
    _, issues = audit({"X-Content-Type-Options": "safe"}, scheme="http")
    assert "missing X-Content-Type-Options" in issues


_BASE = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def test_xfo_deny_and_sameorigin_are_accepted_case_insensitively():
    for value in ("DENY", "sameorigin", " SameOrigin "):
        _, issues = audit({**_BASE, "X-Frame-Options": value}, scheme="http")
        assert issues == [], value


def test_xfo_allow_from_and_unknown_values_do_not_count():
    for value in ("ALLOW-FROM https://example.com", "ALLOWALL", "deny, deny"):
        _, issues = audit({**_BASE, "X-Frame-Options": value}, scheme="http")
        assert issues == ["X-Frame-Options is not DENY or SAMEORIGIN"], value


def test_csp_frame_ancestors_covers_an_ignored_xfo_value():
    headers = {
        **_BASE,
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Frame-Options": "ALLOW-FROM https://example.com",
    }
    _, issues = audit(headers, scheme="http")
    assert issues == []


def test_missing_xfo_is_still_reported_as_missing():
    _, issues = audit(_BASE, scheme="http")
    assert issues == ["missing X-Frame-Options"]
