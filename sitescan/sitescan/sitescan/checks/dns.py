"""DNS hygiene: CAA records and dangling CNAMEs (subdomain takeover risk)."""
from __future__ import annotations

from ..models import Finding, passed, info

CAT = "DNS"

# Hosting services where a CNAME pointing at a deleted resource can be claimed by someone else.
TAKEOVER_SUFFIXES = (
    "github.io", "herokuapp.com", "herokudns.com", "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
    "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "s3.amazonaws.com", "s3-website",
    "elasticbeanstalk.com", "cloudfront.net", "pantheonsite.io", "netlify.app", "netlify.com", "vercel.app",
    "surge.sh", "bitbucket.io", "ghost.io", "myshopify.com", "wordpress.com", "fly.dev", "readthedocs.io",
    "zendesk.com", "helpscoutdocs.com", "webflow.io", "unbouncepages.com", "firebaseapp.com", "web.app",
)


def analyze_caa(records: list[str]) -> list[Finding]:
    if records:
        return [passed("dns.caa", CAT, "CAA record limits who can issue certificates", records=records)]
    return [Finding("dns.caa", CAT, "No CAA record", "warn", "low",
                    impact="Any certificate authority may issue an SSL certificate for your domain.",
                    fix="Add a CAA record naming your certificate provider, e.g. `0 issue \"letsencrypt.org\"`. "
                        "Cloudflare users: add CAA records for the CAs Cloudflare uses, or skip this.")]


def analyze_cname(name: str, cname_target: str | None, target_nxdomain: bool) -> list[Finding]:
    if not cname_target:
        return []
    risky = any(s in cname_target.lower() for s in TAKEOVER_SUFFIXES)
    if risky and target_nxdomain:
        return [Finding("dns.dangling", CAT, f"{name} points to a service that no longer exists", "fail", "critical",
                        detail=f"{name} → {cname_target} (target does not resolve)",
                        evidence={"name": name, "target": cname_target},
                        impact="Someone else may be able to claim that service and publish their own content on your domain.",
                        fix=f"Delete the CNAME record for {name}, or recreate the resource at {cname_target} under your own account.")]
    if target_nxdomain:
        return [Finding("dns.broken_cname", CAT, f"{name} points to a name that doesn't exist", "warn", "low",
                        detail=f"{name} → {cname_target}", evidence={"name": name, "target": cname_target},
                        impact="The address is broken for visitors.",
                        fix=f"Remove or correct the CNAME for {name}.")]
    return [info(f"dns.cname.{name}", CAT, f"{name} is hosted at {cname_target}", target=cname_target)]


def run(ctx) -> list[Finding]:
    r = ctx.resolver
    out = []
    caa_res = r.resolve(ctx.email_domain, "CAA")
    if not caa_res.error:
        out += analyze_caa(caa_res.records)

    names = {ctx.domain, ctx.email_domain, f"www.{ctx.email_domain}"}
    for name in sorted(names):
        c = r.resolve(name, "CNAME")
        if not c.records:
            continue
        target = c.records[0]
        t = r.resolve(target, "A")
        t6 = r.resolve(target, "AAAA") if not t.records else t
        out += analyze_cname(name, target, t.nxdomain and not t6.records)
    return out
