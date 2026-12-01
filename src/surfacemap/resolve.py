"""DNS resolution (A/AAAA/CNAME), wildcard detection and dangling-CNAME flags.

Takeover flags are informational only: they mark records worth a manual look
by the domain owner. Nothing here tries to claim or exploit anything.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

from .pool import map_threads
from .ratelimit import RateLimiter

MAX_CNAME_HOPS = 8

# CNAME target suffixes of services where a dangling record has historically
# been claimable by someone else. Used only to label findings.
TAKEOVER_SERVICES = {
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 website",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud Services",
    "cloudapp.azure.com": "Azure",
    "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob Storage",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "azure-api.net": "Azure API Management",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "github.io": "GitHub Pages",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "bitballoon.com": "Netlify",
    "vercel.app": "Vercel",
    "vercel-dns.com": "Vercel",
    "fastly.net": "Fastly",
    "pantheonsite.io": "Pantheon",
    "ghost.io": "Ghost",
    "surge.sh": "Surge",
    "myshopify.com": "Shopify",
    "wpengine.com": "WP Engine",
    "wpenginepowered.com": "WP Engine",
    "zendesk.com": "Zendesk",
    "readthedocs.io": "Read the Docs",
    "bitbucket.io": "Bitbucket",
    "unbouncepages.com": "Unbounce",
    "helpscoutdocs.com": "Help Scout",
    "fly.dev": "Fly.io",
    "web.app": "Firebase",
    "firebaseapp.com": "Firebase",
    "storage.googleapis.com": "Google Cloud Storage",
    "appspot.com": "Google App Engine",
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "trycloudflare.com": "Cloudflare Tunnel",
    "onrender.com": "Render",
    "railway.app": "Railway",
    "ondigitalocean.app": "DigitalOcean App Platform",
    "digitaloceanspaces.com": "DigitalOcean Spaces",
    "ngrok.io": "ngrok",
    "ngrok-free.app": "ngrok",
    "ngrok.app": "ngrok",
    "webflow.io": "Webflow",
    "tumblr.com": "Tumblr",
    "wordpress.com": "WordPress.com",
    "statuspage.io": "Statuspage",
    "intercom.help": "Intercom",
    "freshdesk.com": "Freshdesk",
    "readme.io": "ReadMe",
    "gitbook.io": "GitBook",
    "gitbook.com": "GitBook",
    "notion.site": "Notion",
    "carrd.co": "Carrd",
    "hubspot.net": "HubSpot",
    "hs-sites.com": "HubSpot",
    "wixdns.net": "Wix",
    "wixsite.com": "Wix",
    "weebly.com": "Weebly",
    "strikingly.com": "Strikingly",
    "strikinglydns.com": "Strikingly",
    "uservoice.com": "UserVoice",
    "helpjuice.com": "Helpjuice",
    "softr.app": "Softr",
    "kinsta.cloud": "Kinsta",
}


class NXDomain(Exception):
    """The queried name does not exist."""


@dataclass
class HostRecord:
    name: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    status: str = "unresolved"  # resolved | nxdomain | no-address | error
    error: str | None = None
    service: str | None = None
    takeover: str | None = None
    sources: list[str] = field(default_factory=list)

    @property
    def addresses(self) -> list[str]:
        return self.a + self.aaaa

    @property
    def resolved(self) -> bool:
        return self.status == "resolved"


def match_service(target: str) -> str | None:
    target = target.rstrip(".").lower()
    for suffix, service in TAKEOVER_SERVICES.items():
        if target == suffix or target.endswith("." + suffix) or (suffix == "s3-website" and suffix in target):
            return service
    return None


class DnsClient:
    """Thin wrapper over dnspython returning plain strings."""

    def __init__(self, timeout: float = 3.0, nameservers: list[str] | None = None):
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout
        self.resolver.timeout = timeout
        if nameservers:
            self.resolver.nameservers = nameservers

    def query(self, name: str, rdtype: str) -> list[str]:
        """Return answers for ``name``/``rdtype``; [] on no data; NXDomain if absent."""
        try:
            answer = self.resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            raise NXDomain(name) from exc
        if answer.rrset is None:
            return []
        if rdtype == "CNAME":
            return [r.target.to_text().rstrip(".").lower() for r in answer.rrset]
        return sorted(r.to_text() for r in answer.rrset)


def resolve_host(name: str, client) -> HostRecord:
    rec = HostRecord(name=name)
    try:
        # Follow the CNAME chain hop by hop so we know the final target.
        current = name
        for _ in range(MAX_CNAME_HOPS):
            try:
                targets = client.query(current, "CNAME")
            except NXDomain:
                if current == name:
                    rec.status = "nxdomain"
                    return rec
                break  # target of the chain does not exist
            if not targets:
                break
            current = targets[0]
            if current in rec.cname or current == name:
                rec.error = "CNAME loop"
                break
            rec.cname.append(current)

        target_nx = False
        try:
            rec.a = client.query(current, "A")
            rec.aaaa = client.query(current, "AAAA")
        except NXDomain:
            target_nx = True

        if rec.cname:
            rec.service = match_service(rec.cname[-1])
        if rec.addresses:
            rec.status = "resolved"
        elif rec.cname:
            rec.status = "no-address"
            reason = "NXDOMAIN" if target_nx else "no A/AAAA records"
            label = f" ({rec.service})" if rec.service else ""
            rec.takeover = f"dangling CNAME -> {rec.cname[-1]}{label}: {reason}"
        elif target_nx:
            rec.status = "nxdomain"
        else:
            rec.status = "no-address"
    except (dns.exception.DNSException, OSError) as exc:
        rec.status = "error"
        rec.error = type(exc).__name__
    return rec


def detect_wildcard(root: str, client, probes: int = 2) -> set[str]:
    """Return addresses that random, non-existent labels resolve to (wildcard DNS)."""
    ips: set[str] = set()
    for _ in range(probes):
        rec = resolve_host(f"sm-{secrets.token_hex(6)}.{root}", client)
        ips.update(rec.addresses)
    return ips


def resolve_many(names, client, *, workers: int = 20, rate: float = 0.0,
                 on_result=None) -> list[HostRecord]:
    limiter = RateLimiter(rate)

    def work(n):
        limiter.acquire()
        rec = resolve_host(n, client)
        if on_result:
            on_result(rec)
        return rec

    return map_threads(work, names, workers)
