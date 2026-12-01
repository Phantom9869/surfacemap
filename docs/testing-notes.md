# Live testing notes

Run on **1 December 2026, 10:44–10:49 PM IST**, against only domains that
are explicitly okay to test. Every scan used 3 workers and a cap of 3 new
jobs per second (`-c 3 -r 3`), an 8 second timeout, and no wordlist brute
force. `--paths` was on except for the dedicated `expired.badssl.com` run.
surfacemap 0.2.0. All six commands exited 0.

## Environment: DNS is not trustworthy here

System DNS, and queries sent to 1.1.1.1 and 8.8.8.8, returned
`198.18.0.1` for every hostname tried (`example.com`, `scanme.nmap.org`,
`badssl.com`, `testphp.vulnweb.com`, `phantom9869.github.io`, `crt.sh`).
Queries to 9.9.9.9 timed out. `198.18.0.1` is a documentation-range
address used by a local intercepting proxy, not a real address for any of
these sites.

**Every A record in the reports below is therefore unreliable.** HTTP and
HTTPS still often reached the intended site by name (SNI / Host header)
through that proxy. When a request did not, the proxy frequently answered
with `HTTP 500` and `Server: Pingora`. Those 500s are the proxy, not the
target, and must not be read as a live service or as a header-audit result
for the domain.

AlienVault OTX returned HTTP 429 on every run; surfacemap logged a warning
and continued. crt.sh and HackerTarget both answered.

## Commands

```bash
surfacemap example.com -c 3 -r 3 -t 8 --paths --no-table -j example.json --csv example.csv
surfacemap scanme.nmap.org -c 3 -r 3 -t 8 --paths --no-table -j scanme.json
surfacemap phantom9869.github.io -c 3 -r 3 -t 8 --paths --no-table -j githubio.json
surfacemap testphp.vulnweb.com -c 3 -r 3 -t 8 --paths --no-table -j testphp.json
surfacemap badssl.com --limit 25 -c 3 -r 3 -t 8 --paths --no-table -j badssl.json
surfacemap expired.badssl.com --no-ct --no-hackertarget --no-otx -c 3 -r 3 -t 8 --no-table -j expired.json
```

## Findings

### example.com (10:45:32 PM IST)

crt.sh returned 7 in-scope names; HackerTarget returned `www.example.com`.
HTTPS to `example.com` and `www.example.com` returned **200**, title
"Example Domain", `Server: cloudflare`. The verified certificate was for
`example.com` / `*.example.com`, issued by "Cloudflare TLS Issuing ECC CA
3", valid until 2027-02-22 (83 days left). Common security headers (HSTS,
CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) were
absent. `--paths` on both hosts returned **404** for `/.git/HEAD`, `/.env`,
`/robots.txt` and both `security.txt` locations — no exposure.

The other five names (`dev`, `emudhra-lab`, `m`, `products`, `support`)
did not complete a TLS handshake (`SSLEOFError`). Their HTTP 500 Pingora
answers, and the path checks based on them, are proxy noise.

### scanme.nmap.org (10:46:21 PM IST)

crt.sh had no names under this exact host; HackerTarget returned the root.
HTTPS did not complete (`SSLEOFError`). HTTP was a Pingora 500. **The
report's "live" and header findings are not a real view of
scanme.nmap.org.** A manual `curl` to the same host also failed the same
way in this environment.

### phantom9869.github.io (10:46:45 PM IST)

crt.sh had 0 names; HackerTarget returned the root. HTTPS returned **404**
with title "Site not found · GitHub Pages", `Server: GitHub.com`, tech
fingerprints GitHub Pages and Fastly, and a CSP. That matches a GitHub
user pages host with no site at `/` (the project site lives at
`/Revenant/`; a separate manual GET of
`https://phantom9869.github.io/Revenant/` returned 200 from GitHub Pages).
The verified certificate was for `*.github.io` (Let's Encrypt "YR1"),
valid until 2026-12-29 — **28 days left**, so it was flagged as soon to
expire. That is GitHub's shared certificate, not one this repo can renew.
`--paths` all returned 404. HTTP was a Pingora 500.

### testphp.vulnweb.com (10:47:21 PM IST)

Same pattern as scanme: crt.sh 0, HackerTarget 1, HTTPS handshake dropped,
HTTP Pingora 500, path checks 500. **No reliable view of the Acunetix test
site from this network.**

### badssl.com, `--limit 25` (10:49:16 PM IST)

This is what prompted `--limit`. crt.sh returned **9975** names (plus 50
from HackerTarget). The cap kept the root and 24 other names and logged
that 9998 were dropped.

The names that actually completed HTTPS looked like the real badssl lab:

- `badssl.com` — 200, title "badssl.com", verified `*.badssl.com`
  certificate until 2026-12-28 (27 days, flagged soon-to-expire),
  `robots.txt` present (informational, not an exposure).
- `expired.badssl.com` — 200, title "expired.badssl.com",
  `CERTIFICATE_VERIFY_FAILED`, certificate `*.badssl.com` **expired
  2015-04-12** (4251 days overdue). The expiry check did the right thing.
- Other completed names (`cbc`, `dh2048`, `ecc256`, `ecc384`,
  `dh-small-subgroup`, `client`, `client-cert-missing`, plus several
  deliberately-bad certificates such as `1000-sans`,
  `blocked-interception`, `captive-portal`, `dsdtestprovider`,
  `edellroot`) returned the titles and certificate problems those lab
  hosts are known for. `client` / `client-cert-missing` returned 400 "No
  required SSL certificate was sent".
- A few names (`10000-sans`, `3des`, `dh480`, `dh512`, `dh1024`,
  `dh-composite`) did not finish the handshake. In this run those were
  still labelled "TLS verification failed"; that wording was a bug and is
  fixed in a later commit (see below). Their HTTP 500 Pingora answers are
  not real services.

No exposed `/.git/HEAD` or `/.env` on the hosts that reached badssl for
real. Several of them had `robots.txt`.

### expired.badssl.com alone (10:49:21 PM IST)

Repeat of the expired-certificate result above, with no extra enumeration:
200, `CERTIFICATE_VERIFY_FAILED`, certificate expired 2015-04-12, flagged
as a TLS expiry issue. Confirms the feature against a public test host.

## Bug found and fixed

A dropped TLS handshake (`SSLEOFError`) was reported as "TLS verification
failed" and retried with verification off. That showed up on
`scanme.nmap.org`, `testphp.vulnweb.com`, and several `example.com`
subdomains. The follow-up commit only retries without verification for
real certificate problems, and labels a dropped handshake as "connection
closed".

## What this run does not show

DNS addresses, HTTP 500 Pingora responses, and header or path findings
based only on those 500s are not facts about the target. No takeover
candidates appeared. Wordlist brute force was not used. The tool was not
run against any domain outside this authorized list.
