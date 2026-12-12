"""Terminal table, JSON and self-contained HTML reports."""

from __future__ import annotations

import csv
import html
import io
import json
import os
import re
import tempfile
from dataclasses import asdict

from . import __version__

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def host_to_dict(rec, probes=None, path_findings=None) -> dict:
    data = asdict(rec)
    data["http"] = [asdict(p) for p in (probes or [])]
    data["paths"] = list(path_findings or [])
    return data


def build_report(root: str, records, probes: dict, *, wildcard=(), generated_at: str = "",
                 sources: dict | None = None, path_findings: dict | None = None) -> dict:
    path_findings = path_findings or {}
    hosts = [host_to_dict(r, probes.get(r.name), path_findings.get(r.name)) for r in records]
    return {
        "tool": "surfacemap",
        "version": __version__,
        "root": root,
        "generated_at": generated_at,
        "sources": sources or {},
        "wildcard_ips": sorted(wildcard),
        "summary": summarize(hosts),
        "hosts": hosts,
    }


def best_probe(host: dict) -> dict | None:
    live = [p for p in host["http"] if p["status"] is not None]
    return live[0] if live else None


def tls_warning(info) -> str | None:
    """Short warning for an expired or soon-to-expire certificate, else None."""
    if not info or info.get("error") and not info.get("not_after"):
        return None
    if info.get("expired"):
        return f"EXPIRED on {str(info.get('not_after') or '')[:10]}"
    if info.get("expires_soon"):
        days = info.get("days_left")
        return f"expires in {days} day(s) ({str(info.get('not_after') or '')[:10]})"
    return None


def summarize(hosts: list[dict]) -> dict:
    return {
        "subdomains": len(hosts),
        "resolved": sum(1 for h in hosts if h["status"] == "resolved"),
        "live_http": sum(1 for h in hosts if any(p["status"] is not None for p in h["http"])),
        "takeover_candidates": sum(1 for h in hosts if h.get("takeover")),
        "header_issues": sum(1 for h in hosts if (p := best_probe(h)) and p.get("header_issues")),
        "tls_issues": sum(1 for h in hosts if tls_warning((best_probe(h) or {}).get("tls"))),
        "exposed_paths": sum(1 for h in hosts if any(p.get("interesting") for p in h.get("paths") or [])),
    }


def _clean(value, width: int | None = None) -> str:
    text = _CTRL_RE.sub("?", "" if value is None else str(value))
    if width and len(text) > width:
        text = text[: width - 1] + "…"
    return text


def render_table(report: dict) -> str:
    headers = ["HOST", "DNS", "ADDRESSES / CNAME", "HTTP", "TITLE", "SERVER", "TECH", "SEC"]
    rows = []
    for h in report["hosts"]:
        p = best_probe(h)
        addr = ", ".join(h["a"] + h["aaaa"]) or (("-> " + h["cname"][-1]) if h["cname"] else "")
        http = ""
        sec = ""
        if p:
            scheme = p["url"].split(":", 1)[0]
            http = f"{p['status']} {scheme}"
            issues = p.get("header_issues") or []
            sec = f"{len(issues)} issue(s)" if issues else "ok"
        status = h["status"] + (" !" if h.get("takeover") else "")
        rows.append([
            _clean(h["name"], 45), _clean(status), _clean(addr, 40), _clean(http),
            _clean(p["title"] if p else "", 30), _clean(p["server"] if p else "", 20),
            _clean(", ".join(p["tech"]) if p else "", 30), _clean(sec, 16),
        ])
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i])
              for i in range(len(headers))]
    lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip(),
             "  ".join("-" * w for w in widths)]
    for r in rows:
        lines.append("  ".join(r[i].ljust(widths[i]) for i in range(len(r))).rstrip())
    s = report["summary"]
    lines.append("")
    lines.append(f"{s['subdomains']} subdomains, {s['resolved']} resolved, "
                 f"{s['live_http']} live over HTTP, {s['takeover_candidates']} takeover candidate(s)")
    for h in report["hosts"]:
        if h.get("takeover"):
            lines.append(f"  ! {_clean(h['name'])}: {_clean(h['takeover'])} (verify manually)")
    for h in report["hosts"]:
        p = best_probe(h)
        issues = (p or {}).get("header_issues") or []
        if issues:
            lines.append(f"  sec {_clean(h['name'])}: {_clean(', '.join(issues))}")
    for h in report["hosts"]:
        p = best_probe(h)
        info = (p or {}).get("tls") or {}
        warn = tls_warning(info)
        if warn:
            cn = info.get("subject") or ""
            extra = f", CN={cn}" if cn else ""
            lines.append(f"  tls {_clean(h['name'])}: {_clean(warn + extra)}")
        elif info.get("not_after"):
            days = info.get("days_left")
            cn = info.get("subject") or ""
            extra = f", CN={cn}" if cn else ""
            lines.append(f"  tls {_clean(h['name'])}: expires {str(info['not_after'])[:10]} ({days} days{extra})")
    for h in report["hosts"]:
        for finding in h.get("paths") or []:
            if finding.get("interesting"):
                reason = finding.get("reason") or "exposed path"
                lines.append(f"  path {_clean(h['name'])}: {_clean(finding['path'])} ({_clean(reason)})")
    if report.get("wildcard_ips"):
        lines.append("  wildcard DNS detected: " + ", ".join(report["wildcard_ips"]))
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=False) + "\n"


CSV_COLUMNS = [
    "root", "host", "dns_status", "addresses", "cname", "takeover", "sources",
    "http_status", "url", "title", "server", "tech", "header_issues",
    "tls_subject", "tls_not_after", "tls_expired", "exposed_paths",
]


_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value):
    """Prefix cells that a spreadsheet would run as a formula with an apostrophe.

    Page titles, Server headers and similar fields come from the scanned
    hosts, so a hostile site could put a formula such as =HYPERLINK(...) in
    them. A leading apostrophe makes Excel and LibreOffice treat it as text.
    """
    if isinstance(value, str) and value.startswith(_FORMULA_STARTS):
        return "'" + value
    return value


def render_csv(report: dict) -> str:
    """One row per host, with the best live HTTP probe when present."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore",
                            lineterminator="\n")
    writer.writeheader()
    root = report.get("root") or ""
    for h in report.get("hosts") or []:
        p = best_probe(h)
        info = (p or {}).get("tls") or {}
        exposed = [f["path"] for f in (h.get("paths") or []) if f.get("interesting")]
        writer.writerow({k: _csv_safe(v) for k, v in {
            "root": root,
            "host": h.get("name") or "",
            "dns_status": h.get("status") or "",
            "addresses": " ".join((h.get("a") or []) + (h.get("aaaa") or [])),
            "cname": " ".join(h.get("cname") or []),
            "takeover": h.get("takeover") or "",
            "sources": " ".join(h.get("sources") or []),
            "http_status": "" if not p else p.get("status") or "",
            "url": "" if not p else p.get("url") or "",
            "title": "" if not p else p.get("title") or "",
            "server": "" if not p else p.get("server") or "",
            "tech": ", ".join((p or {}).get("tech") or []),
            "header_issues": "; ".join((p or {}).get("header_issues") or []),
            "tls_subject": info.get("subject") or "",
            "tls_not_after": info.get("not_after") or "",
            "tls_expired": "" if not info else str(bool(info.get("expired"))).lower(),
            "exposed_paths": " ".join(exposed),
        }.items()})
    return buf.getvalue()


_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#1d232a;background:#f7f8fa}
h1{margin:0 0 .25rem}.meta{color:#5b6470;margin-bottom:1.5rem}
.cards{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.5rem}
.card{background:#fff;border:1px solid #e1e4e8;border-radius:8px;padding:.75rem 1rem;min-width:9rem}
.card b{display:block;font-size:1.6rem}
table{border-collapse:collapse;width:100%;background:#fff;font-size:.9rem}
th,td{border:1px solid #e1e4e8;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#eef1f4;position:sticky;top:0}
tr.takeover{background:#fff4e5}.tag{display:inline-block;background:#eef1f4;border-radius:4px;padding:0 .35rem;margin:1px}
.warn{color:#b54708;font-weight:600}.muted{color:#8a929b}
input{padding:.4rem;margin-bottom:1rem;width:20rem;max-width:100%}
.notice{margin-top:2rem;color:#5b6470;font-size:.85rem}
"""

_JS = """
document.getElementById('f').addEventListener('input',function(e){
  var q=e.target.value.toLowerCase();
  document.querySelectorAll('tbody tr').forEach(function(r){
    r.style.display=r.textContent.toLowerCase().indexOf(q)>-1?'':'none';});});
"""


def render_html(report: dict) -> str:
    e = html.escape
    s = report["summary"]
    rows = []
    for h in report["hosts"]:
        probes = []
        for p in h["http"]:
            if p["status"] is None:
                probes.append(f'<div class="muted">{e(p["url"])} &mdash; {e(p["error"] or "no response")}</div>')
                continue
            bits = [f'<b>{e(str(p["status"]))}</b> {e(p["url"])}']
            if p["final_url"] and p["final_url"] != p["url"]:
                bits.append(f'&rarr; {e(p["final_url"])}')
            if p["tls_error"]:
                bits.append(f'<span class="warn">TLS: {e(p["tls_error"])}</span>')
            info = p.get("tls") or {}
            if info.get("not_after"):
                cls = "warn" if tls_warning(info) else "muted"
                bits.append(f'<span class="{cls}">cert {e(str(info.get("subject") or ""))} until {e(str(info["not_after"])[:10])}</span>')
            elif info.get("error"):
                bits.append(f'<span class="muted">cert: {e(str(info["error"]))}</span>')
            if p.get("header_issues"):
                bits.append(f'<span class="warn">{e(", ".join(p["header_issues"]))}</span>')
            probes.append("<div>" + " ".join(bits) + "</div>")
        for finding in h.get("paths") or []:
            if finding.get("interesting"):
                probes.append(
                    f'<div class="warn">{e(finding["path"])} &mdash; {e(finding.get("reason") or "exposed")}'
                    f'{" (" + e(finding["snippet"]) + ")" if finding.get("snippet") else ""}</div>'
                )
            elif finding.get("reason"):
                probes.append(f'<div class="muted">{e(finding["path"])} &mdash; {e(finding["reason"])}</div>')
        best = best_probe(h)
        tech = "".join(f'<span class="tag">{e(t)}</span>' for t in (best["tech"] if best else []))
        dns_bits = [e(x) for x in h["a"] + h["aaaa"]]
        if h["cname"]:
            dns_bits.append("CNAME " + " &rarr; ".join(e(c) for c in h["cname"]))
        status = e(h["status"])
        if h.get("takeover"):
            status += f'<div class="warn">{e(h["takeover"])}</div>'
        rows.append(
            f'<tr class="{"takeover" if h.get("takeover") else ""}">'
            f'<td>{e(h["name"])}</td><td>{status}</td><td>{"<br>".join(dns_bits)}</td>'
            f'<td>{"".join(probes)}</td><td>{e((best or {}).get("title") or "")}</td>'
            f'<td>{e((best or {}).get("server") or "")}</td><td>{tech}</td></tr>'
        )
    wildcard = ""
    if report.get("wildcard_ips"):
        wildcard = f'<p class="warn">Wildcard DNS detected: {e(", ".join(report["wildcard_ips"]))}</p>'
    cards = "".join(f'<div class="card"><b>{s[k]}</b>{e(label)}</div>' for k, label in [
        ("subdomains", "subdomains"), ("resolved", "resolved"), ("live_http", "live over HTTP"),
        ("takeover_candidates", "takeover candidates"),
        ("header_issues", "hosts with header issues"),
        ("tls_issues", "TLS expiry issues"),
        ("exposed_paths", "hosts with exposed paths")])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>surfacemap report: {e(report["root"])}</title><style>{_CSS}</style></head>
<body><h1>Attack surface: {e(report["root"])}</h1>
<div class="meta">surfacemap {e(report["version"])} &middot; {e(report.get("generated_at") or "")}</div>
<div class="cards">{cards}</div>{wildcard}
<input id="f" placeholder="Filter hosts, titles, tech..." aria-label="Filter">
<table><thead><tr><th>Host</th><th>DNS status</th><th>Records</th><th>HTTP</th><th>Title</th><th>Server</th><th>Tech</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table>
<p class="notice">Takeover flags are informational and need manual verification. Only scan domains you own or are authorized to test.</p>
<script>{_JS}</script></body></html>
"""


def write_atomic(path: str, content: str) -> None:
    """Write ``content`` to ``path`` atomically (temp file + rename)."""
    if os.path.isdir(path):
        raise IsADirectoryError(f"{path} is a directory")
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".surfacemap-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
