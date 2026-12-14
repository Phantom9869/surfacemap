"""Audit of common HTTP security headers on a live response."""

from __future__ import annotations

import re

# Names we record on every live probe (values may be None when absent).
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
)

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


def _xfo_protects(value: str) -> bool:
    """True when X-Frame-Options is DENY or SAMEORIGIN (case-insensitive)."""
    return value.strip().lower() in ("deny", "sameorigin")


def collect(headers) -> dict[str, str | None]:
    """Return the security headers present on a response, keyed in lowercase."""
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    return {name: lower.get(name) for name in SECURITY_HEADERS}


def audit(headers, *, scheme: str = "https") -> tuple[dict[str, str | None], list[str]]:
    """Collect security headers and return a list of human-readable issues.

    Missing HSTS is only reported for HTTPS responses. Clickjacking protection
    counts as present when either ``X-Frame-Options`` or CSP ``frame-ancestors``
    is set. ``Permissions-Policy`` and ``Cross-Origin-Opener-Policy`` are
    recorded but not required.
    """
    found = collect(headers)
    issues: list[str] = []
    if scheme.lower() == "https":
        hsts = found["strict-transport-security"]
        if not hsts:
            issues.append("missing HSTS")
        else:
            match = _MAX_AGE_RE.search(hsts)
            if not match:
                issues.append("HSTS missing max-age")
            elif int(match.group(1)) < 86400:
                issues.append("HSTS max-age is under 1 day")
    if not found["content-security-policy"]:
        issues.append("missing CSP")
    csp = (found["content-security-policy"] or "").lower()
    xfo = found["x-frame-options"]
    if "frame-ancestors" not in csp:
        if not xfo:
            issues.append("missing X-Frame-Options")
        elif not _xfo_protects(xfo):
            # Browsers ignore ALLOW-FROM and any value they do not recognise,
            # so the page can still be framed.
            issues.append("X-Frame-Options is not DENY or SAMEORIGIN")
    xcto = found["x-content-type-options"]
    if not xcto or "nosniff" not in xcto.lower():
        issues.append("missing X-Content-Type-Options")
    if not found["referrer-policy"]:
        issues.append("missing Referrer-Policy")
    return found, issues
