"""Additional passive subdomain sources (HackerTarget and AlienVault OTX).

These APIs are queried read-only and are best-effort: rate limits, outages
and unexpected payloads become a warning in the scan, not a hard failure.
"""

from __future__ import annotations

import json

import requests

from .ct import USER_AGENT
from .domain import filter_scope

HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns"


class SourceError(RuntimeError):
    """Raised when a passive source cannot be queried or returns an error."""


def parse_hackertarget(text: str, root: str, excludes=()) -> list[str]:
    """Extract in-scope hostnames from a HackerTarget hostsearch body.

    A successful response is one hostname and IP per line, separated by a
    comma. Error messages are a single line starting with ``error``.
    """
    text = (text or "").strip()
    if not text:
        return []
    lower = text.lower()
    if lower.startswith("error") or "<html" in lower or "api count exceeded" in lower:
        raise SourceError(f"HackerTarget: {text.splitlines()[0][:200]}")
    names: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        names.append(line.split(",", 1)[0].strip())
    return filter_scope(names, root, excludes)


def fetch_hackertarget(root: str, *, timeout: float = 30.0,
                       session: requests.Session | None = None,
                       excludes=()) -> list[str]:
    """Query the public HackerTarget hostsearch API for ``root``."""
    sess = session or requests.Session()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/plain"}
    try:
        resp = sess.get(HACKERTARGET_URL, params={"q": root}, headers=headers,
                        timeout=timeout)
    except requests.RequestException as exc:
        raise SourceError(f"HackerTarget query failed: {exc}") from exc
    if resp.status_code == 200:
        return parse_hackertarget(resp.text, root, excludes)
    raise SourceError(f"HackerTarget HTTP {resp.status_code}")


def parse_otx(data, root: str, excludes=()) -> list[str]:
    """Extract in-scope hostnames from an AlienVault OTX passive_dns payload."""
    if not isinstance(data, dict):
        raise SourceError("OTX returned an unexpected JSON shape")
    names: list[str] = []
    for entry in data.get("passive_dns") or []:
        if not isinstance(entry, dict):
            continue
        host = entry.get("hostname") or entry.get("hostname_raw")
        if isinstance(host, str):
            names.append(host)
    return filter_scope(names, root, excludes)


def fetch_otx(root: str, *, timeout: float = 30.0,
              session: requests.Session | None = None,
              excludes=()) -> list[str]:
    """Query AlienVault OTX passive DNS for ``root``."""
    sess = session or requests.Session()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    url = OTX_URL.format(root=root)
    try:
        resp = sess.get(url, headers=headers, timeout=timeout)
    except requests.RequestException as exc:
        raise SourceError(f"OTX query failed: {exc}") from exc
    if resp.status_code == 200:
        text = resp.text.strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise SourceError(f"OTX returned invalid JSON: {exc}") from exc
        return parse_otx(data, root, excludes)
    if resp.status_code == 404:
        return []
    raise SourceError(f"OTX HTTP {resp.status_code}")
