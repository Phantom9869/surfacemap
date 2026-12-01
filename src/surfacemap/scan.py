"""Glue that runs enumeration, resolution and probing for one root domain."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import brute, ct, paths, probe, report, resolve, tls
from . import sources as passive
from .domain import filter_scope


@dataclass
class ScanOptions:
    root: str
    use_ct: bool = True
    brute: bool = False
    wordlist: str | None = None
    wordlist_limit: int | None = None
    excludes: list[str] = field(default_factory=list)
    workers: int = 10
    rate: float = 10.0
    timeout: float = 8.0
    dns_timeout: float = 3.0
    nameservers: list[str] | None = None
    probe: bool = True
    use_hackertarget: bool = False
    use_otx: bool = False
    check_paths: bool = False
    limit: int | None = None


class ScanError(RuntimeError):
    pass


def run(opts: ScanOptions, *, dns_client=None, session_factory=None, fetch_ct=None,
        fetch_hackertarget=None, fetch_otx=None, fetch_tls=None,
        log=lambda msg: None) -> dict:
    client = dns_client or resolve.DnsClient(opts.dns_timeout, opts.nameservers)
    fetch_ct = fetch_ct or ct.fetch_crtsh
    sources: dict[str, set[str]] = {}
    counts: dict[str, int] = {}
    failures = []

    if opts.use_ct:
        log("querying crt.sh certificate transparency logs...")
        try:
            names = fetch_ct(opts.root, timeout=max(opts.timeout, 30.0), excludes=opts.excludes)
            counts["crtsh"] = len(names)
            for n in names:
                sources.setdefault(n, set()).add("crtsh")
            log(f"crt.sh: {len(names)} names")
        except ct.CTError as exc:
            failures.append(str(exc))
            log(f"warning: {exc}")

    extra = []
    if opts.use_hackertarget:
        extra.append(("hackertarget", "HackerTarget hostsearch",
                      fetch_hackertarget or passive.fetch_hackertarget))
    if opts.use_otx:
        extra.append(("otx", "AlienVault OTX passive DNS",
                      fetch_otx or passive.fetch_otx))
    for key, label, fetch in extra:
        log(f"querying {label}...")
        try:
            names = fetch(opts.root, timeout=max(opts.timeout, 30.0), excludes=opts.excludes)
            counts[key] = len(names)
            for n in names:
                sources.setdefault(n, set()).add(key)
            log(f"{key}: {len(names)} names")
        except passive.SourceError as exc:
            failures.append(str(exc))
            log(f"warning: {exc}")

    wildcard: set[str] = set()
    brute_names: list[str] = []
    if opts.brute:
        wildcard = resolve.detect_wildcard(opts.root, client)
        if wildcard:
            log(f"warning: wildcard DNS detected ({', '.join(sorted(wildcard))}); filtering matches")
        words = brute.load_wordlist(opts.wordlist, opts.wordlist_limit)
        brute_names = [n for n in brute.candidates(opts.root, words, opts.excludes) if n not in sources]
        log(f"brute force: trying {len(brute_names)} candidates")

    base = filter_scope([opts.root, *sources], opts.root, opts.excludes)
    if opts.root in base:
        sources.setdefault(opts.root, set()).add("input")

    total_before = len(base) + len(brute_names)
    if opts.limit is not None and total_before > opts.limit:
        reserved = 1 if opts.root in base else 0
        room = max(0, opts.limit - reserved)
        rest = [n for n in base if n != opts.root]
        kept = rest[:room]
        leftover = max(0, room - len(kept))
        dropped = (len(rest) - len(kept)) + max(0, len(brute_names) - leftover)
        base = ([opts.root] if opts.root in base else []) + kept
        brute_names = brute_names[:leftover]
        log(f"warning: limited to {opts.limit} names ({dropped} dropped; use --limit to change)")

    log(f"resolving {len(base) + len(brute_names)} names...")
    records = resolve.resolve_many(base, client, workers=opts.workers, rate=opts.rate)
    brute_records = resolve.resolve_many(brute_names, client, workers=opts.workers, rate=opts.rate)
    found = 0
    for rec in brute_records:
        if rec.status == "nxdomain" or rec.status == "error":
            continue
        if wildcard and rec.addresses and set(rec.addresses) <= wildcard and not rec.cname:
            continue
        sources.setdefault(rec.name, set()).add("bruteforce")
        records.append(rec)
        found += 1
    if opts.brute:
        counts["bruteforce"] = found

    if failures and not records:
        raise ScanError("; ".join(failures))

    for rec in records:
        rec.sources = sorted(sources.get(rec.name, ()))
    records.sort(key=lambda r: (r.name.split(".")[::-1], r.name))

    probes = {}
    if opts.probe:
        live = [r.name for r in records if r.resolved]
        log(f"probing {len(live)} hosts over HTTP/HTTPS...")
        kwargs = {"session_factory": session_factory} if session_factory else {}
        tls_fn = fetch_tls if fetch_tls is not None else tls.fetch_certificate
        probes = probe.probe_many(live, workers=opts.workers, rate=opts.rate,
                                  timeout=opts.timeout, fetch_tls=tls_fn, **kwargs)

    path_findings: dict[str, list] = {}
    if opts.check_paths:
        bases = {}
        for rec in records:
            if not rec.resolved:
                continue
            live = next((p for p in probes.get(rec.name, []) if p.alive), None)
            bases[rec.name] = live.url if live else f"https://{rec.name}/"
        log(f"checking common paths on {len(bases)} live hosts...")
        kwargs = {"session_factory": session_factory} if session_factory else {}
        path_findings = paths.check_many(
            bases, workers=opts.workers, rate=opts.rate, timeout=opts.timeout, **kwargs)

    generated = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    return report.build_report(opts.root, records, probes, wildcard=wildcard,
                               generated_at=generated, sources=counts,
                               path_findings=path_findings)
