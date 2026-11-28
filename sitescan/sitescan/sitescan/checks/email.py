"""Email spoofing protection: SPF, DMARC, DKIM (DNS lookups only)."""
from __future__ import annotations

import re

from ..models import Finding, passed, info, error

CAT = "Email security"
# Common DKIM selectors. DKIM can't be fully enumerated from outside, so
# "not found" is reported as info, never as a failure.
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
                  "s1", "s2", "smtp", "zoho", "mxvault", "hostinger", "everlytickey1", "mandrill", "sendgrid"]


def analyze_spf(txt_records: list[str], has_mx: bool) -> list[Finding]:
    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    if not spf:
        return [Finding("email.spf", CAT, "No SPF record", "fail", "high" if has_mx else "medium",
                        impact="Anyone can send emails that appear to come from your domain, a common way to scam your customers.",
                        fix=("Add a TXT record on your domain listing who sends your mail, e.g. "
                             "`v=spf1 include:_spf.google.com ~all` for Google Workspace. Your email provider's help pages give the exact value."
                             if has_mx else
                             "This domain doesn't receive email, so publish `v=spf1 -all` to say it never sends any."))]
    if len(spf) > 1:
        return [Finding("email.spf", CAT, "Multiple SPF records", "fail", "medium",
                        detail=f"{len(spf)} records found; receivers treat this as an error and ignore SPF.",
                        evidence={"records": spf},
                        impact="Your SPF protection effectively doesn't work.",
                        fix="Merge them into a single TXT record that starts with v=spf1."),]
    rec = spf[0]
    ev = {"record": rec}
    lookups = len(re.findall(r"\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", rec, re.I))
    if re.search(r"[+]all\b", rec, re.I) or re.search(r"\sall\b", rec, re.I) and not re.search(r"[-~?]all\b", rec):
        return [Finding("email.spf", CAT, "SPF allows anyone to send as you", "fail", "high", detail=rec, evidence=ev,
                        impact="'+all' means every server in the world is authorised to send your email.",
                        fix="Replace '+all' with '~all' (soft fail) or '-all' (hard fail).")]
    if re.search(r"\?all\b", rec):
        return [Finding("email.spf", CAT, "SPF is set to neutral (?all)", "warn", "medium", detail=rec, evidence=ev,
                        impact="Receivers get no instruction to reject forged email.",
                        fix="Change '?all' to '~all' or '-all'.")]
    if not re.search(r"[-~]all\b|redirect=", rec):
        return [Finding("email.spf", CAT, "SPF record has no 'all' rule", "warn", "medium", detail=rec, evidence=ev,
                        impact="Mail from unlisted servers is not flagged.",
                        fix="End the record with '~all' or '-all'.")]
    out = [passed("email.spf", CAT, "SPF record is set", rec, **ev)]
    if lookups > 10:
        out.append(Finding("email.spf_lookups", CAT, "SPF may exceed the 10-lookup limit", "warn", "medium",
                           detail=f"About {lookups} DNS-lookup mechanisms at the top level (includes can add more).", evidence=ev,
                           impact="Over 10 lookups makes SPF fail for everyone, so real mail can land in spam.",
                           fix="Remove senders you no longer use, or flatten the record with an SPF flattening service."))
    return out


def analyze_dmarc(txt_records: list[str], nxdomain: bool = False) -> list[Finding]:
    recs = [r for r in txt_records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not recs:
        return [Finding("email.dmarc", CAT, "No DMARC policy", "fail", "high",
                        impact="Email providers have no instruction to block forged mail from your domain, and Gmail, Yahoo and "
                               "Microsoft now reject or junk bulk mail from domains without DMARC.",
                        fix="Add a TXT record at _dmarc.yourdomain: `v=DMARC1; p=none; rua=mailto:dmarc@yourdomain`. "
                            "Watch the reports for 2–4 weeks, then move to p=quarantine and finally p=reject.")]
    rec = recs[0]
    tags = {k.strip().lower(): v.strip().lower() for k, _, v in (t.partition("=") for t in rec.split(";")) if k.strip()}
    policy = tags.get("p", "")
    ev = {"record": rec, "policy": policy}
    pct = tags.get("pct", "100")
    if policy == "none" or policy not in {"quarantine", "reject"}:
        return [Finding("email.dmarc", CAT, "DMARC is in monitor-only mode (p=none)", "warn", "medium", detail=rec, evidence=ev,
                        impact="Forged emails are reported but still delivered to your customers.",
                        fix="Once your reports show all real mail passes, change to p=quarantine, then p=reject.")]
    if pct.isdigit() and int(pct) < 100:
        return [Finding("email.dmarc", CAT, f"DMARC applies to only {pct}% of mail", "warn", "low", detail=rec, evidence=ev,
                        impact="Part of the forged mail still gets through.",
                        fix="Raise pct to 100 (or remove the pct tag).")]
    out = [passed("email.dmarc", CAT, f"DMARC policy is enforced (p={policy})", rec, **ev)]
    if "rua" not in tags:
        out.append(info("email.dmarc_rua", CAT, "DMARC reports are not being collected",
                        "Add rua=mailto:you@yourdomain to get daily reports on who sends mail as you."))
    return out


def analyze_dkim(found: dict[str, str]) -> list[Finding]:
    if found:
        return [passed("email.dkim", CAT, "DKIM signing key found",
                       "Selector(s): " + ", ".join(found), selectors=list(found))]
    return [info("email.dkim", CAT, "DKIM key not found on common selectors",
                 "DKIM selectors can't all be discovered from outside. Check your email provider's admin panel that DKIM "
                 "signing is turned on.")]


def run(ctx) -> list[Finding]:
    d = ctx.email_domain
    r = ctx.resolver
    mx = r.resolve(d, "MX")
    txt = r.resolve(d, "TXT")
    if txt.error and mx.error:
        return [error("email.dns", CAT, "Could not look up email DNS records", txt.error)]
    has_mx = bool(mx.records)
    out = []
    if not has_mx:
        out.append(info("email.mx", CAT, "Domain does not receive email (no MX record)",
                        "It should still publish SPF '-all' and DMARC p=reject so nobody can send mail as it."))
    out += analyze_spf(txt.records, has_mx)
    dmarc = r.resolve(f"_dmarc.{d}", "TXT")
    out += analyze_dmarc(dmarc.records, dmarc.nxdomain)
    found = {}
    if has_mx:
        for sel in DKIM_SELECTORS:
            res = r.resolve(f"{sel}._domainkey.{d}", "TXT")
            hit = [x for x in res.records if "p=" in x.lower()]
            if hit:
                found[sel] = hit[0]
        out += analyze_dkim(found)
    return out
