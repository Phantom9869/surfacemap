"""Hostname normalization, validation and scope checks."""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class InvalidDomainError(ValueError):
    """Raised when a root domain is not a valid DNS name."""


def _authority(name: str) -> str:
    """Return the host[:port] from a pasted hostname or URL, dropping userinfo."""
    if "://" in name:
        parts = urlsplit(name)
        try:
            hostname = parts.hostname
            port = parts.port
        except ValueError:
            # urlsplit raises when the port is outside 0-65535.
            return ""
        if hostname:
            if port:
                host = hostname
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                return f"{host}:{port}"
            return hostname
        name = name.split("://", 1)[1]
    # Cut path/query/fragment first so a later @ in a query is ignored.
    for sep in ("/", "?", "#"):
        name = name.split(sep, 1)[0]
    if "@" in name:
        name = name.rsplit("@", 1)[1]
    return name


def _has_userinfo(raw: str) -> bool:
    """True if a pasted domain or URL includes userinfo (user[:password]@host)."""
    text = (raw or "").strip()
    if not text:
        return False
    if "://" in text:
        parts = urlsplit(text)
        return bool(parts.username or parts.password)
    authority = text
    for sep in ("/", "?", "#"):
        authority = authority.split(sep, 1)[0]
    return "@" in authority


def normalize(name: str) -> str:
    """Normalize a hostname: strip whitespace, lowercase, drop a trailing dot,
    a leading wildcard label and any scheme/userinfo/path/port someone pasted in."""
    name = (name or "").strip().lower()
    name = _authority(name)
    if name.startswith("[") or name.count(":") > 1:
        return name  # IPv6 literal, leave alone (rejected by is_valid_hostname)
    name = name.split(":", 1)[0]
    name = name.rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if name.startswith("."):
        name = name.lstrip(".")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return name


def is_valid_hostname(name: str) -> bool:
    """True if ``name`` (already normalized) is a syntactically valid hostname."""
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return False
    # An all-numeric TLD means it is an IPv4 address, not a hostname.
    if labels[-1].isdigit():
        return False
    return True


def validate_root(domain: str) -> str:
    """Normalize and validate a root domain given on the command line."""
    if _has_userinfo(domain):
        raise InvalidDomainError(
            "credentials in the domain are not allowed; pass only the hostname"
        )
    norm = normalize(domain)
    if not is_valid_hostname(norm) or "." not in norm:
        raise InvalidDomainError(f"invalid domain: {domain!r}")
    return norm


def in_scope(name: str, root: str) -> bool:
    """True if ``name`` is ``root`` itself or a subdomain of it."""
    return name == root or name.endswith("." + root)


def is_excluded(name: str, excludes: Iterable[str]) -> bool:
    """True if ``name`` equals or is under any of the excluded names."""
    for ex in excludes:
        ex = normalize(ex)
        if ex and (name == ex or name.endswith("." + ex)):
            return True
    return False


def filter_scope(names: Iterable[str], root: str, excludes: Iterable[str] = ()) -> list[str]:
    """Normalize, dedupe, scope-check and sort a collection of hostnames."""
    excludes = list(excludes)
    seen: set[str] = set()
    for raw in names:
        name = normalize(raw)
        if not is_valid_hostname(name):
            continue
        if not in_scope(name, root) or is_excluded(name, excludes):
            continue
        seen.add(name)
    return sorted(seen, key=lambda n: (n.split(".")[::-1], n))
