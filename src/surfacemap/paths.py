"""Optional, read-only checks for a few common exposed paths.

Off by default and limited to a single GET per path. Report output never
includes secret values from an exposed ``.env`` file, only variable names.
"""

from __future__ import annotations

import re

import requests

from .ct import USER_AGENT
from .pool import map_threads
from .probe import _read_body
from .ratelimit import RateLimiter

DEFAULT_PATHS = (
    "/.git/HEAD",
    "/.env",
    "/robots.txt",
    "/.well-known/security.txt",
    "/security.txt",
)

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
MAX_SNIPPET = 80


def _looks_like_html(body: str, content_type: str) -> bool:
    ctype = (content_type or "").lower()
    if "html" in ctype:
        return True
    start = body.lstrip().lower()
    return start.startswith("<!doctype") or start.startswith("<html")


def env_keys(body: str) -> list[str]:
    """Return assignment keys from a dotenv-like body, never the values."""
    keys: list[str] = []
    seen: set[str] = set()
    for raw in (body or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key = line.split("=", 1)[0].strip()
        if not _ENV_KEY_RE.match(key) or key in seen:
            continue
        seen.add(key)
        keys.append(key)
    return keys


def classify(path: str, status: int | None, body: str = "",
             content_type: str = "", error: str | None = None) -> dict:
    """Classify one path probe; ``interesting`` is True only for likely exposures."""
    finding = {
        "path": path,
        "status": status,
        "interesting": False,
        "reason": None,
        "snippet": None,
        "error": error,
    }
    if status != 200 or error:
        return finding
    text = body or ""
    if path == "/.git/HEAD":
        first = text.strip().splitlines()[0] if text.strip() else ""
        if first.startswith("ref:") or _SHA1_RE.match(first):
            finding["interesting"] = True
            finding["reason"] = "exposed Git HEAD"
            finding["snippet"] = first[:MAX_SNIPPET]
    elif path == "/.env":
        if not _looks_like_html(text, content_type):
            keys = env_keys(text)
            if keys:
                finding["interesting"] = True
                finding["reason"] = "exposed .env file"
                finding["snippet"] = "keys: " + ", ".join(keys[:12])
    elif path == "/robots.txt":
        if "user-agent" in text.lower() and not _looks_like_html(text, content_type):
            finding["reason"] = "robots.txt present"
    elif path.endswith("security.txt"):
        if "contact:" in text.lower() and not _looks_like_html(text, content_type):
            finding["reason"] = "security.txt present"
    return finding


def check_paths(base_url: str, session, paths=DEFAULT_PATHS,
                timeout: float = 8.0) -> list[dict]:
    """GET each path under ``base_url`` once, without following redirects."""
    results = []
    for path in paths:
        url = base_url.rstrip("/") + path
        try:
            resp = session.get(
                url, timeout=timeout, allow_redirects=False, stream=True,
                headers={"User-Agent": USER_AGENT},
            )
            try:
                body = _read_body(resp)[:4096]
            finally:
                resp.close()
            ctype = resp.headers.get("Content-Type", "")
            results.append(classify(path, resp.status_code, body, ctype))
        except requests.RequestException as exc:
            results.append(classify(path, None, error=type(exc).__name__))
    return results


def check_many(bases: dict[str, str], *, workers: int = 10, rate: float = 0.0,
               timeout: float = 8.0, paths=DEFAULT_PATHS,
               session_factory=requests.Session) -> dict[str, list[dict]]:
    """Check paths for many ``{host: base_url}`` entries."""
    limiter = RateLimiter(rate)
    items = list(bases.items())
    if not items:
        return {}

    def work(item):
        host, base = item
        limiter.acquire()
        with session_factory() as sess:
            return host, check_paths(base, sess, paths, timeout)

    return dict(map_threads(work, items, workers))
