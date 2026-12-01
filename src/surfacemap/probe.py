"""Live HTTP/HTTPS probing: status, title, Server header, redirects, tech."""

from __future__ import annotations

import html
import re
import warnings
from urllib.parse import urlparse
from dataclasses import dataclass, field

import requests
import urllib3

from .ct import USER_AGENT
from .fingerprint import fingerprint
from .headers import audit as audit_headers
from .pool import map_threads
from .ratelimit import RateLimiter

MAX_BODY = 256 * 1024
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass
class ProbeResult:
    url: str
    status: int | None = None
    title: str | None = None
    server: str | None = None
    final_url: str | None = None
    redirects: list[str] = field(default_factory=list)
    tech: list[str] = field(default_factory=list)
    security_headers: dict = field(default_factory=dict)
    header_issues: list[str] = field(default_factory=list)
    tls: dict | None = None
    tls_error: str | None = None
    error: str | None = None

    @property
    def alive(self) -> bool:
        return self.status is not None


def extract_title(body: str) -> str | None:
    m = _TITLE_RE.search(body or "")
    if not m:
        return None
    title = " ".join(html.unescape(m.group(1)).split())
    return title[:200] or None


def _read_body(resp) -> str:
    chunks, size = [], 0
    for chunk in resp.iter_content(8192):
        chunks.append(chunk)
        size += len(chunk)
        if size >= MAX_BODY:
            break
    raw = b"".join(chunks)[:MAX_BODY]
    return raw.decode(resp.encoding or "utf-8", errors="replace")



def _attach_tls(result: ProbeResult, url: str, timeout: float, fetch_tls) -> None:
    if not fetch_tls or not url.lower().startswith("https://"):
        return
    parsed = urlparse(url)
    if not parsed.hostname:
        return
    try:
        result.tls = fetch_tls(parsed.hostname, parsed.port or 443, timeout)
    except Exception:
        # Certificate collection must not hide a successful probe.
        result.tls = {"error": "tls lookup failed"}


def probe_url(url: str, session, timeout: float = 8.0, max_redirects: int = 5, fetch_tls=None) -> ProbeResult:
    result = ProbeResult(url=url)
    verify = True
    for _ in range(2):
        try:
            session.max_redirects = max_redirects
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                resp = session.get(url, timeout=timeout, allow_redirects=True, stream=True,
                                   verify=verify, headers={"User-Agent": USER_AGENT})
            try:
                body = _read_body(resp)
            finally:
                resp.close()
            result.status = resp.status_code
            result.server = resp.headers.get("Server")
            result.final_url = resp.url
            result.redirects = [r.url for r in resp.history]
            result.title = extract_title(body)
            result.tech = fingerprint(dict(resp.headers), body)
            scheme = url.split(":", 1)[0]
            result.security_headers, result.header_issues = audit_headers(
                resp.headers, scheme=scheme)
            _attach_tls(result, url, timeout, fetch_tls)
            return result
        except requests.exceptions.SSLError as exc:
            if not verify:
                result.error = "SSLError"
                _attach_tls(result, url, timeout, fetch_tls)
                return result
            result.tls_error = _short(exc)
            if not _is_verify_failure(result.tls_error):
                # Connection-level TLS failures (EOF, reset, protocol) are not
                # certificate problems; retrying without verification does not help.
                result.error = "SSLError"
                _attach_tls(result, url, timeout, fetch_tls)
                return result
            # Record the certificate problem, then retry without verification
            # so the host still shows up as live in the report.
            verify = False
        except requests.exceptions.TooManyRedirects:
            result.error = "TooManyRedirects"
            return result
        except requests.exceptions.Timeout:
            result.error = "Timeout"
            return result
        except requests.exceptions.RequestException as exc:
            result.error = type(exc).__name__
            return result
    return result


_VERIFY_MARKERS = ("CERTIFICATE_VERIFY_FAILED", "hostname mismatch", "self-signed", "expired")


def _is_verify_failure(label: str) -> bool:
    """True if ``label`` (from ``_short``) is a certificate verification problem."""
    return any(marker.lower() in label.lower() for marker in _VERIFY_MARKERS) or label == "TLS verification failed"


def _short(exc: Exception) -> str:
    text = str(exc)
    for marker in _VERIFY_MARKERS:
        if marker.lower() in text.lower():
            return marker
    if "EOF" in text or "UNEXPECTED_EOF" in text:
        return "connection closed"
    return "TLS error"


def probe_host(host: str, session, timeout: float = 8.0, schemes=("https", "http"), fetch_tls=None) -> list[ProbeResult]:
    return [probe_url(f"{scheme}://{host}/", session, timeout, fetch_tls=fetch_tls) for scheme in schemes]


def probe_many(hosts, *, workers: int = 10, rate: float = 0.0, timeout: float = 8.0,
               schemes=("https", "http"), session_factory=requests.Session,
               on_result=None, fetch_tls=None) -> dict[str, list[ProbeResult]]:
    limiter = RateLimiter(rate)
    hosts = list(hosts)
    if not hosts:
        return {}

    def work(host):
        limiter.acquire()
        with session_factory() as sess:
            res = probe_host(host, sess, timeout, schemes, fetch_tls=fetch_tls)
        if on_result:
            on_result(host, res)
        return host, res

    return dict(map_threads(work, hosts, workers))
