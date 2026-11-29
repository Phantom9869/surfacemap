"""Simple technology fingerprinting from response headers, cookies and HTML."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Signature:
    tech: str
    where: str  # "header:<name>", "cookie", or "body"
    pattern: re.Pattern


def _sig(tech, where, pattern):
    return Signature(tech, where, re.compile(pattern, re.IGNORECASE))


SIGNATURES = [
    _sig("nginx", "header:server", r"\bnginx\b"),
    _sig("Apache", "header:server", r"\bapache\b"),
    _sig("Microsoft IIS", "header:server", r"microsoft-iis"),
    _sig("LiteSpeed", "header:server", r"litespeed"),
    _sig("Caddy", "header:server", r"\bcaddy\b"),
    _sig("Cloudflare", "header:server", r"cloudflare"),
    _sig("Cloudflare", "header:cf-ray", r"."),
    _sig("Amazon CloudFront", "header:via", r"cloudfront"),
    _sig("Amazon CloudFront", "header:x-amz-cf-id", r"."),
    _sig("Amazon S3", "header:server", r"amazons3"),
    _sig("Fastly", "header:x-served-by", r"cache-"),
    _sig("Akamai", "header:server", r"akamai"),
    _sig("Vercel", "header:server", r"vercel"),
    _sig("Vercel", "header:x-vercel-id", r"."),
    _sig("Netlify", "header:server", r"netlify"),
    _sig("GitHub Pages", "header:server", r"github\.com"),
    _sig("Heroku", "header:via", r"vegur"),
    _sig("Express", "header:x-powered-by", r"express"),
    _sig("PHP", "header:x-powered-by", r"\bphp\b"),
    _sig("ASP.NET", "header:x-powered-by", r"asp\.net"),
    _sig("ASP.NET", "header:x-aspnet-version", r"."),
    _sig("Next.js", "header:x-powered-by", r"next\.js"),
    _sig("PHP", "cookie", r"\bPHPSESSID="),
    _sig("Java", "cookie", r"\bJSESSIONID="),
    _sig("Laravel", "cookie", r"\blaravel_session="),
    _sig("Django", "cookie", r"\bcsrftoken="),
    _sig("WordPress", "body", r"/wp-content/|/wp-includes/"),
    _sig("Drupal", "body", r"Drupal\.settings|/sites/default/files/"),
    _sig("Joomla", "body", r"/media/jui/|content=\"Joomla"),
    _sig("Shopify", "body", r"cdn\.shopify\.com"),
    _sig("Next.js", "body", r"/_next/static/|__NEXT_DATA__"),
    _sig("Nuxt", "body", r"__NUXT__|/_nuxt/"),
    _sig("React", "body", r"data-reactroot|react-dom"),
    _sig("Angular", "body", r"ng-version="),
    _sig("Vue.js", "body", r"data-v-[0-9a-f]{6,}|vue(\.min)?\.js"),
    _sig("jQuery", "body", r"jquery(\.min)?\.js|jquery-[0-9.]+(\.min)?\.js"),
    _sig("Grafana", "body", r"<title>Grafana</title>|grafana-app"),
    _sig("Jenkins", "header:x-jenkins", r"."),
    _sig("GitLab", "body", r"gon\.gitlab_url|content=\"GitLab"),
]

_GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.IGNORECASE)


def fingerprint(headers: dict, body: str = "") -> list[str]:
    """Return a sorted, deduplicated list of detected technologies."""
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    cookies = lower.get("set-cookie", "")
    found: set[str] = set()
    for sig in SIGNATURES:
        if sig.where == "body":
            text = body
        elif sig.where == "cookie":
            text = cookies
        else:
            text = lower.get(sig.where.split(":", 1)[1])
        if text and sig.pattern.search(text):
            found.add(sig.tech)
    m = _GENERATOR_RE.search(body or "")
    if m:
        gen = m.group(1).strip()
        if gen:
            found.add(gen[:60])
    return sorted(found, key=str.lower)
