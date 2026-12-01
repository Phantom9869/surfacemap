"""Command-line interface."""

from __future__ import annotations

import argparse
import sys

from . import __version__, diff, report, scan
from .domain import InvalidDomainError, validate_root

NOTICE = "Only use surfacemap on domains you own or are explicitly authorized to test."


def positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}")
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def non_negative_float(value: str) -> float:
    try:
        n = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}")
    if n < 0 or n != n:
        raise argparse.ArgumentTypeError("must be zero or positive")
    return n


def positive_float(value: str) -> float:
    n = non_negative_float(value)
    if n == 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="surfacemap",
        description="Map the attack surface of a domain: subdomains from certificate "
                    "transparency logs (and optional DNS brute force), DNS records, "
                    "dangling-CNAME flags and live HTTP/HTTPS services.",
        epilog=NOTICE,
    )
    p.add_argument("domain", help="root domain, e.g. example.com")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    src = p.add_argument_group("enumeration")
    src.add_argument("--no-ct", action="store_true", help="skip the crt.sh certificate transparency lookup")
    src.add_argument("--no-hackertarget", action="store_true",
                     help="skip the HackerTarget hostsearch lookup")
    src.add_argument("--no-otx", action="store_true",
                     help="skip the AlienVault OTX passive DNS lookup")
    src.add_argument("-b", "--brute", action="store_true", help="also brute force subdomains from a wordlist")
    src.add_argument("-w", "--wordlist", metavar="FILE", help="wordlist for --brute (default: bundled list)")
    src.add_argument("--wordlist-limit", type=positive_int, metavar="N", help="use only the first N words")
    src.add_argument("-x", "--exclude", action="append", default=[], metavar="NAME",
                     help="exclude NAME and everything under it (repeatable)")
    src.add_argument("--limit", type=positive_int, metavar="N",
                     help="resolve at most N names (root is always kept)")
    net = p.add_argument_group("network")
    net.add_argument("-c", "--concurrency", type=positive_int, default=10, metavar="N",
                     help="worker threads for DNS and HTTP (default: 10)")
    net.add_argument("-r", "--rate", type=non_negative_float, default=10.0, metavar="PER_SEC",
                     help="max new DNS/HTTP jobs per second, 0 for no limit (default: 10)")
    net.add_argument("-t", "--timeout", type=positive_float, default=8.0, metavar="SEC",
                     help="HTTP timeout in seconds (default: 8)")
    net.add_argument("--dns-timeout", type=positive_float, default=3.0, metavar="SEC",
                     help="DNS timeout in seconds (default: 3)")
    net.add_argument("--nameserver", action="append", metavar="IP", help="DNS server to use (repeatable)")
    net.add_argument("--no-probe", action="store_true", help="skip HTTP/HTTPS probing")
    net.add_argument("--paths", action="store_true",
                     help="also GET common paths (/.git/HEAD, /.env, /robots.txt, "
                          "/.well-known/security.txt, /security.txt); off by default")
    out = p.add_argument_group("output")
    out.add_argument("-j", "--json", metavar="FILE", help="write a JSON report ('-' for stdout)")
    out.add_argument("-o", "--html", metavar="FILE", help="write a self-contained HTML report")
    out.add_argument("--csv", metavar="FILE", help="write a CSV report ('-' for stdout)")
    out.add_argument("-q", "--quiet", action="store_true", help="no progress messages")
    out.add_argument("--no-table", action="store_true", help="do not print the terminal table")
    return p


def build_diff_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="surfacemap diff",
        description="Compare two surfacemap JSON reports and list added, removed "
                    "and changed hosts, including new takeover candidates.",
    )
    p.add_argument("old", help="older JSON report")
    p.add_argument("new", help="newer JSON report")
    p.add_argument("-j", "--json", metavar="FILE", help="write the diff as JSON ('-' for stdout)")
    p.add_argument("-q", "--quiet", action="store_true", help="do not print the text diff")
    return p


def main_diff(argv) -> int:
    parser = build_diff_parser()
    args = parser.parse_args(argv)
    try:
        result = diff.diff_reports(diff.load_report(args.old), diff.load_report(args.new))
    except diff.DiffError as exc:
        print(f"surfacemap: error: {exc}", file=sys.stderr)
        return 1
    json_stdout = args.json == "-"
    if not args.quiet and not json_stdout:
        print(diff.render_diff(result))
    if args.json:
        text = report.render_json(result)
        if json_stdout:
            sys.stdout.write(text)
        else:
            try:
                report.write_atomic(args.json, text)
            except OSError as exc:
                print(f"surfacemap: error: {exc}", file=sys.stderr)
                return 1
    return 0


def main(argv=None, *, run=scan.run) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "diff":
        return main_diff(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        root = validate_root(args.domain)
    except InvalidDomainError as exc:
        parser.error(str(exc))
    if args.no_ct and args.no_hackertarget and args.no_otx and not args.brute:
        print("note: no enumeration sources enabled; only the root domain itself is checked",
              file=sys.stderr)

    def log(msg):
        if not args.quiet:
            print(f"[surfacemap] {msg}", file=sys.stderr, flush=True)

    opts = scan.ScanOptions(
        root=root, use_ct=not args.no_ct, brute=args.brute, wordlist=args.wordlist,
        wordlist_limit=args.wordlist_limit, excludes=args.exclude, workers=args.concurrency,
        rate=args.rate, timeout=args.timeout, dns_timeout=args.dns_timeout,
        nameservers=args.nameserver, probe=not args.no_probe,
        use_hackertarget=not args.no_hackertarget, use_otx=not args.no_otx,
        check_paths=args.paths, limit=args.limit,
    )
    try:
        result = run(opts, log=log)
        json_stdout = args.json == "-"
        csv_stdout = args.csv == "-"
        if not args.no_table and not json_stdout and not csv_stdout:
            print(report.render_table(result))
        if args.json:
            if json_stdout:
                sys.stdout.write(report.render_json(result))
            else:
                report.write_atomic(args.json, report.render_json(result))
                log(f"JSON report written to {args.json}")
        if args.csv:
            if csv_stdout:
                sys.stdout.write(report.render_csv(result))
            else:
                report.write_atomic(args.csv, report.render_csv(result))
                log(f"CSV report written to {args.csv}")
        if args.html:
            report.write_atomic(args.html, report.render_html(result))
            log(f"HTML report written to {args.html}")
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except scan.ScanError as exc:
        print(f"surfacemap: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"surfacemap: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
