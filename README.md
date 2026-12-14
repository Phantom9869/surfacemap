# Surfacemap

[![CI](https://github.com/Phantom9869/surfacemap/actions/workflows/ci.yml/badge.svg)](https://github.com/Phantom9869/surfacemap/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, dependency-light **subdomain and attack-surface mapper** for authorized
security testing and learning. Give it a root domain and it will:

1. **Enumerate subdomains passively** from certificate transparency logs (crt.sh),
   HackerTarget hostsearch and AlienVault OTX passive DNS, with an optional,
   rate-limited wordlist DNS brute force.
2. **Resolve** every name (A / AAAA / CNAME chains), detect wildcard DNS and
   **flag dangling CNAMEs** as possible subdomain-takeover candidates.
3. **Probe live hosts** over HTTPS and HTTP: status code, page title, `Server`
   header, redirect chain, TLS certificate expiry and SAN, simple tech
   fingerprints and a security-header audit (HSTS, CSP, X-Frame-Options, and friends).
4. **Optionally check common paths** (`--paths`, off by default): a single GET
   each for `/.git/HEAD`, `/.env`, `/robots.txt` and `security.txt`.
5. **Report** as a terminal table, JSON, CSV, and a single self-contained HTML file.

> [!WARNING]
> **Only use surfacemap on domains you own or are explicitly authorized to test.**
> Certificate transparency, HackerTarget and OTX lookups are passive, but DNS brute forcing, HTTP
> probing and `--paths` checks send traffic to the target. Takeover flags are informational hints for
> the domain owner to verify; surfacemap never tries to claim or exploit anything.

## Install

```bash
git clone https://github.com/Phantom9869/surfacemap
cd surfacemap
pip install .
# or, for development
pip install -e ".[dev]"
```

Requires Python 3.10+. Runtime dependencies: `dnspython` and `requests`.

## Usage

```bash
# Passive CT enumeration + DNS + HTTP probing, terminal table
surfacemap example.com

# Add the bundled wordlist brute force (about 100 common labels)
surfacemap example.com --brute

# Your own wordlist, first 500 words, gentler rate
surfacemap example.com --brute -w words.txt --wordlist-limit 500 -c 5 -r 3

# DNS only, skip a subtree, write JSON and HTML reports
surfacemap example.com --no-probe -x staging.example.com -j report.json -o report.html --csv report.csv

# Also check common paths (off by default; one GET each, no redirects)
surfacemap example.com --paths

# JSON to stdout for piping into jq
surfacemap example.com -q -j - | jq '.hosts[] | select(.takeover)'

# Compare two saved JSON reports
surfacemap diff yesterday.json today.json
```

| Option | What it does |
| --- | --- |
| `-b`, `--brute` | also try `word.domain` for each word in the wordlist |
| `-w FILE`, `--wordlist-limit N` | custom wordlist / only the first N words |
| `--no-ct` | skip crt.sh |
| `--no-hackertarget`, `--no-otx` | skip HackerTarget hostsearch / AlienVault OTX |
| `-x NAME` | exclude NAME and everything under it (repeatable) |
| `--limit N` | resolve at most N names (the root is always kept) |
| `-c N` | worker threads for DNS and HTTP (default 10) |
| `-r PER_SEC` | max new jobs per second, `0` for unlimited (default 10) |
| `-t SEC`, `--dns-timeout SEC` | HTTP / DNS timeouts |
| `--nameserver IP` | use a specific resolver (repeatable) |
| `--no-probe` | skip HTTP/HTTPS probing |
| `--paths` | also GET `/.git/HEAD`, `/.env`, `/robots.txt` and `security.txt` (off by default) |
| `-j FILE`, `-o FILE`, `--csv FILE` | write JSON (`-` = stdout) / HTML / CSV report |
| `-q`, `--no-table` | no progress messages / no table |
| `diff OLD.json NEW.json` | show hosts added, removed or changed between two reports |

Exit codes: `0` success, `1` scan or output error, `2` bad arguments such as an
invalid domain, `130` interrupted with Ctrl-C.

## Sample output

Illustrative output (addresses are documentation ranges):

```text
$ surfacemap example.com
[surfacemap] querying crt.sh certificate transparency logs...
[surfacemap] crt.sh: 4 names
[surfacemap] resolving 5 names...
[surfacemap] probing 4 hosts over HTTP/HTTPS...
HOST                  DNS           ADDRESSES / CNAME         HTTP       TITLE           SERVER      TECH              SEC
--------------------  ------------  ------------------------  ---------  --------------  ----------  ----------------  ----------
example.com           resolved      192.0.2.10                200 https  Example Domain  nginx       nginx             ok
api.example.com       resolved      192.0.2.20                401 https                  nginx       Express, nginx    2 issue(s)
blog.example.com      no-address !  -> oldblog.herokuapp.com
dev.example.com       resolved      198.51.100.7              200 http   Dashboard       Apache      Apache, PHP       ok
www.example.com       resolved      192.0.2.10                200 https  Example Domain  nginx       nginx             ok

5 subdomains, 4 resolved, 4 live over HTTP, 1 takeover candidate(s)
  ! blog.example.com: dangling CNAME -> oldblog.herokuapp.com (Heroku): NXDOMAIN (verify manually)
  sec api.example.com: missing HSTS, missing CSP
  tls example.com: expires 2027-01-15 (45 days, CN=example.com)
```

The HTML report has summary cards, a filter box, highlighted takeover candidates,
security-header issues and every probe result. It is one file with inline CSS, a strict
Content-Security-Policy and no external requests, so it can be shared or archived.

## How it works

- **Certificate transparency** (`ct.py`): queries `https://crt.sh/?q=%.domain&output=json`,
  splits each certificate's SAN list, strips wildcards, lowercases, IDNA-encodes and
  dedupes. Transient 429/5xx responses are retried with backoff.
- **Other passive sources** (`sources.py`): HackerTarget hostsearch and AlienVault OTX
  passive DNS, both read-only public APIs. Failures (rate limits, outages, odd
  payloads) are warnings; the scan continues with whatever names the other
  sources returned. Skip either with `--no-hackertarget` or `--no-otx`.
- **Scope** (`domain.py`): only the root and its subdomains are kept
  (`badexample.com` and `example.com.evil.net` are dropped), and `--exclude`
  removes whole subtrees. `--limit N` caps how many names are resolved after
  enumeration (the root is always kept), which helps when a source returns thousands of names.
- **Brute force** (`brute.py`): the bundled list lives in
  `src/surfacemap/data/subdomains.txt`. Before brute forcing, two random labels are
  resolved; if they answer, the domain has wildcard DNS and matches that only
  return the wildcard addresses are discarded.
- **Resolution** (`resolve.py`): follows CNAME chains hop by hop (loop-safe), then
  asks for A and AAAA. A CNAME whose final target has no address is reported as a
  dangling CNAME, labelled with the service when the target matches a known
  hosting provider (S3, Azure, Heroku, GitHub Pages, Netlify, Cloudflare Pages, Firebase, Vercel, Render, ...).
- **Probing** (`probe.py`): `https://` then `http://` for every resolving host,
  following up to 5 redirects and reading at most 256 KB of body. If the TLS
  certificate fails verification, the problem is recorded and the request is
  retried without verification so the service still appears. For HTTPS hosts the
  certificate is read (`tls.py`) for subject, issuer, SAN and expiry; expired
  or soon-to-expire (under 30 days) certificates are flagged. Each live response
  is also audited (`headers.py`) for HSTS (HTTPS only), CSP, X-Frame-Options or
  CSP `frame-ancestors`, `X-Content-Type-Options: nosniff` and Referrer-Policy. An `X-Frame-Options` value other than `DENY` or
  `SAMEORIGIN` (such as the obsolete `ALLOW-FROM`) is reported, because browsers ignore it.
- **Exposed paths** (`paths.py`): with `--paths`, one GET each (no redirects) for
  `/.git/HEAD`, `/.env`, `/robots.txt`, `/.well-known/security.txt` and
  `/security.txt`. Only likely exposures (a real Git HEAD, a dotenv-like `.env`)
  are flagged; `robots.txt` and `security.txt` are recorded as informational.
  An exposed `.env` is reported by variable names only, never by values.
- **Fingerprinting** (`fingerprint.py`): a small table of regexes over headers,
  cookies and HTML (nginx, Apache, IIS, Cloudflare, CloudFront, WordPress,
  Next.js, PHP, ...) plus the `<meta name="generator">` tag.
- **Concurrency**: a thread pool sized by `-c` and a shared rate limiter (`-r`)
  for DNS and HTTP; Ctrl-C cancels queued work and exits with 130.
- **Diff** (`diff.py`): `surfacemap diff old.json new.json` compares two saved
  reports and lists added, removed and changed hosts (DNS status, addresses,
  live HTTP, new or cleared takeover flags).
- **Reports** (`report.py`): untrusted text (titles, headers) is escaped in HTML
  and stripped of control characters in the terminal. CSV cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe so spreadsheets do not run them as formulas. Files are written atomically.

## Development

```bash
pip install -e ".[dev]"
pytest -q --cov=surfacemap
```

Every network call (crt.sh, HackerTarget, OTX, DNS, HTTP) is mocked in the test suite, so the tests
run offline. CI runs on Python 3.10, 3.11 and 3.13 and also builds the wheel.

A log of authorized live runs (what was scanned, when, and which results were unreliable because of intercepted DNS) is in [`docs/testing-notes.md`](docs/testing-notes.md).

## License

MIT, see [LICENSE](LICENSE).
