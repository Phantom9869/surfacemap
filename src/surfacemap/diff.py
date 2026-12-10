"""Compare two surfacemap JSON reports and list added, removed and changed hosts."""

from __future__ import annotations

import json
from pathlib import Path


class DiffError(ValueError):
    """Raised when a report file cannot be read or is the wrong shape."""


def load_report(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise DiffError(f"cannot read {path}: {exc}") from exc
    except ValueError as exc:
        raise DiffError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise DiffError(f"{path} is not a surfacemap JSON report")
    try:
        data["hosts"] = _validate_hosts(data["hosts"])
    except DiffError as exc:
        raise DiffError(f"{path}: {exc}") from exc
    return data


_LIST_FIELDS = ("a", "aaaa", "cname", "http")


def _validate_hosts(hosts: list) -> list[dict]:
    """Check every host entry and normalize string-valued list fields.

    A host must be a JSON object with a string ``name``. The list fields
    ``a``, ``aaaa``, ``cname`` and ``http`` must be lists; a bare string is
    accepted as a single-item list for ``a``, ``aaaa`` and ``cname``. Without this
    check a string would be split character by character, and a non-object
    entry or a list-valued name would crash the diff.
    """
    if not isinstance(hosts, list):
        raise DiffError(f"hosts is {_describe(hosts)}, expected a list")
    clean: list[dict] = []
    for i, host in enumerate(hosts):
        where = f"hosts[{i}]"
        if not isinstance(host, dict):
            raise DiffError(f"{where} is {_describe(host)}, expected an object")
        name = host.get("name")
        if name is not None and not isinstance(name, str):
            raise DiffError(f"{where}.name is {_describe(name)}, expected a string")
        host = dict(host)
        for field in _LIST_FIELDS:
            value = host.get(field)
            if value is None:
                continue
            if isinstance(value, str):
                value = [value] if value else []
                host[field] = value
            if not isinstance(value, list):
                raise DiffError(f"{where}.{field} is {_describe(value)}, expected a list")
            for j, item in enumerate(value):
                if field == "http":
                    ok = isinstance(item, dict)
                    want = "an object"
                else:
                    ok = isinstance(item, str)
                    want = "a string"
                if not ok:
                    raise DiffError(f"{where}.{field}[{j}] is {_describe(item)}, expected {want}")
        clean.append(host)
    return clean


def _describe(value) -> str:
    if value is None:
        return "null"
    kind = {bool: "a boolean", int: "a number", float: "a number", str: "a string",
            list: "a list", dict: "an object"}.get(type(value), type(value).__name__)
    return kind


def _live(host: dict) -> bool:
    return any(p.get("status") is not None for p in host.get("http") or [])


def _addresses(host: dict) -> list[str]:
    return list(host.get("a") or []) + list(host.get("aaaa") or [])


def _summary(host: dict) -> dict:
    return {
        "name": host.get("name"),
        "status": host.get("status"),
        "addresses": _addresses(host),
        "cname": list(host.get("cname") or []),
        "takeover": host.get("takeover"),
        "live_http": _live(host),
    }


def diff_reports(old: dict, new: dict) -> dict:
    """Return a structured diff of two reports keyed by hostname."""
    old_hosts = {h["name"]: h for h in _validate_hosts(old.get("hosts") or []) if h.get("name")}
    new_hosts = {h["name"]: h for h in _validate_hosts(new.get("hosts") or []) if h.get("name")}
    added_names = sorted(set(new_hosts) - set(old_hosts))
    removed_names = sorted(set(old_hosts) - set(new_hosts))
    changed = []
    for name in sorted(set(old_hosts) & set(new_hosts)):
        a, b = old_hosts[name], new_hosts[name]
        changes: dict = {}
        if a.get("status") != b.get("status"):
            changes["dns_status"] = {"from": a.get("status"), "to": b.get("status")}
        if _addresses(a) != _addresses(b):
            changes["addresses"] = {"from": _addresses(a), "to": _addresses(b)}
        if (a.get("cname") or []) != (b.get("cname") or []):
            changes["cname"] = {"from": list(a.get("cname") or []), "to": list(b.get("cname") or [])}
        if a.get("takeover") != b.get("takeover"):
            changes["takeover"] = {"from": a.get("takeover"), "to": b.get("takeover")}
        if _live(a) != _live(b):
            changes["live_http"] = {"from": _live(a), "to": _live(b)}
        if changes:
            changed.append({"name": name, "changes": changes})

    new_takeovers = [n for n in added_names if new_hosts[n].get("takeover")]
    new_takeovers += [
        c["name"] for c in changed
        if c["changes"].get("takeover") and c["changes"]["takeover"]["to"]
        and not c["changes"]["takeover"]["from"]
    ]
    return {
        "tool": "surfacemap",
        "action": "diff",
        "old": {
            "root": old.get("root"),
            "generated_at": old.get("generated_at") or "",
            "hosts": len(old_hosts),
        },
        "new": {
            "root": new.get("root"),
            "generated_at": new.get("generated_at") or "",
            "hosts": len(new_hosts),
        },
        "added": [_summary(new_hosts[n]) for n in added_names],
        "removed": [_summary(old_hosts[n]) for n in removed_names],
        "changed": changed,
        "summary": {
            "added": len(added_names),
            "removed": len(removed_names),
            "changed": len(changed),
            "new_takeovers": len(new_takeovers),
        },
    }


def render_diff(diff: dict) -> str:
    s = diff["summary"]
    old, new = diff["old"], diff["new"]
    root = new.get("root") or old.get("root") or ""
    lines = [
        f"diff {root}: {old.get('generated_at') or 'old'} -> {new.get('generated_at') or 'new'}",
        f"{s['added']} added, {s['removed']} removed, {s['changed']} changed, "
        f"{s['new_takeovers']} new takeover candidate(s)",
    ]
    for h in diff["added"]:
        extra = " !" if h.get("takeover") else ""
        lines.append(f"  + {h['name']} ({h.get('status')}{extra})")
    for h in diff["removed"]:
        lines.append(f"  - {h['name']} ({h.get('status')})")
    for item in diff["changed"]:
        bits = []
        for key, change in item["changes"].items():
            bits.append(f"{key}: {change['from']!r} -> {change['to']!r}")
        lines.append(f"  ~ {item['name']}: " + "; ".join(bits))
    return "\n".join(lines)
