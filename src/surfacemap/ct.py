"""Passive subdomain enumeration from certificate transparency logs (crt.sh)."""

from __future__ import annotations

import json
import time

import requests

from . import __version__
from .domain import filter_scope

CRTSH_URL = "https://crt.sh/"
USER_AGENT = f"surfacemap/{__version__} (+https://github.com/Phantom9869/surfacemap)"


class CTError(RuntimeError):
    """Raised when the certificate transparency source cannot be queried."""


def parse_crtsh(entries: list, root: str, excludes=()) -> list[str]:
    """Extract in-scope hostnames from crt.sh JSON entries.

    Each entry's ``name_value`` may contain several newline-separated names
    (the certificate's SANs) and ``common_name`` is another candidate.
    """
    names: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key in ("name_value", "common_name"):
            value = entry.get(key)
            if isinstance(value, str):
                names.extend(value.splitlines())
    return filter_scope(names, root, excludes)


def fetch_crtsh(root: str, *, timeout: float = 30.0, retries: int = 2,
                session: requests.Session | None = None, excludes=(),
                backoff: float = 2.0) -> list[str]:
    """Query crt.sh for certificates covering ``%.root`` and return hostnames.

    crt.sh is often slow or returns 5xx under load, so transient failures are
    retried with a simple linear backoff.
    """
    sess = session or requests.Session()
    params = {"q": f"%.{root}", "output": "json"}
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            resp = sess.get(CRTSH_URL, params=params, headers=headers, timeout=timeout)
            if resp.status_code == 200:
                text = resp.text.strip()
                if not text:
                    return []
                try:
                    data = json.loads(text)
                except ValueError as exc:
                    raise CTError(f"crt.sh returned invalid JSON: {exc}") from exc
                if not isinstance(data, list):
                    raise CTError("crt.sh returned an unexpected JSON shape")
                return parse_crtsh(data, root, excludes)
            if resp.status_code in (429, 500, 502, 503, 504):
                last_error = CTError(f"crt.sh HTTP {resp.status_code}")
            else:
                raise CTError(f"crt.sh HTTP {resp.status_code}")
        except requests.RequestException as exc:
            last_error = exc
        if attempt < retries:
            time.sleep(backoff * (attempt + 1))
    raise CTError(f"crt.sh query failed: {last_error}")
