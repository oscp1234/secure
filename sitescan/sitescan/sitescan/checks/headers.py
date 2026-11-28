"""HTTPS redirect and HTTP security header checks."""
from __future__ import annotations

import re

from ..models import Finding, passed, error, info

CAT = "Security headers"
HSTS_MIN = 15552000  # 180 days


def analyze_redirect(http_page) -> list[Finding]:
    if http_page.error:
        return [info("https.redirect", "SSL / HTTPS", "Plain HTTP is not reachable",
                     "Port 80 didn't respond, so visitors typing the address without https:// may not reach you.")]
    if http_page.final_url.startswith("https://"):
        return [passed("https.redirect", "SSL / HTTPS", "HTTP redirects to HTTPS")]
    return [Finding("https.redirect", "SSL / HTTPS", "Site does not force HTTPS", "fail", "high",
                    detail=f"http:// stays on {http_page.final_url or http_page.url}",
                    impact="Visitors who type your address without https:// get an unencrypted page that can be read or altered on public Wi-Fi.",
                    fix="Redirect all HTTP traffic to HTTPS. cPanel: Domains → Force HTTPS Redirect. Cloudflare: SSL/TLS → Edge "
                        "Certificates → Always Use HTTPS. WordPress: set both site URLs to https:// in Settings → General.")]


def analyze_headers(h: dict[str, str]) -> list[Finding]:
    h = {k.lower(): v for k, v in h.items()}
    out: list[Finding] = []

    # HSTS
    hsts = h.get("strict-transport-security")
    if not hsts:
        out.append(Finding("hdr.hsts", CAT, "HSTS header is missing", "fail", "medium",
                           impact="Browsers may still try plain HTTP first, which allows downgrade attacks on public networks.",
                           fix="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Cloudflare: SSL/TLS → "
                               "Edge Certificates → HSTS. Only enable it once HTTPS works on every subdomain."))
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < HSTS_MIN:
            out.append(Finding("hdr.hsts", CAT, "HSTS max-age is too short", "warn", "low",
                               detail=f"max-age={age} seconds", evidence={"value": hsts},
                               impact="Protection lapses quickly between visits.",
                               fix="Raise max-age to at least 15552000 (180 days), ideally 31536000 (1 year)."))
        else:
            out.append(passed("hdr.hsts", CAT, "HSTS is enabled", value=hsts))

    # CSP
    csp = h.get("content-security-policy")
    if not csp:
        out.append(Finding("hdr.csp", CAT, "Content-Security-Policy is missing", "fail", "medium",
                           impact="If an attacker injects a script (via a vulnerable plugin, form or third-party tag), the browser will run it. "
                                  "CSP is also the main control for PCI DSS payment-page script requirements.",
                           fix="Start with a report-only policy to see what loads: `Content-Security-Policy-Report-Only: default-src 'self'; "
                               "report-uri /csp-report`, then allow your real sources and switch to enforcing."))
    else:
        directives = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                directives[bits[0].lower()] = [b.lower() for b in bits[1:]]
        script_src = directives.get("script-src", directives.get("default-src", []))
        # 'unsafe-inline' is ignored by browsers when a nonce or hash is present.
        has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script_src)
        weak = [t for t in ("'unsafe-eval'",) if t in script_src]
        if "'unsafe-inline'" in script_src and not has_nonce:
            weak.insert(0, "'unsafe-inline'")
        if weak:
            out.append(Finding("hdr.csp", CAT, "Content-Security-Policy allows unsafe scripts", "warn", "low",
                               detail="Script policy allows " + ", ".join(weak), evidence={"value": csp},
                               impact="Inline or eval'd scripts are allowed, which removes most of CSP's XSS protection.",
                               fix="Replace 'unsafe-inline' with nonces or hashes and remove 'unsafe-eval' where possible."))
        else:
            out.append(passed("hdr.csp", CAT, "Content-Security-Policy is set", value=csp))

    # Clickjacking
    xfo = h.get("x-frame-options", "")
    frame_anc = csp and "frame-ancestors" in csp
    if xfo.upper() in {"DENY", "SAMEORIGIN"} or frame_anc:
        out.append(passed("hdr.framing", CAT, "Clickjacking protection is set"))
    else:
        out.append(Finding("hdr.framing", CAT, "No clickjacking protection", "fail", "low",
                           impact="Another site can load yours in an invisible frame and trick users into clicking buttons.",
                           fix="Add `X-Frame-Options: SAMEORIGIN` or the CSP directive `frame-ancestors 'self'`."))

    # nosniff
    if h.get("x-content-type-options", "").lower() == "nosniff":
        out.append(passed("hdr.nosniff", CAT, "X-Content-Type-Options is set"))
    else:
        out.append(Finding("hdr.nosniff", CAT, "X-Content-Type-Options is missing", "fail", "low",
                           impact="Browsers may guess file types, which can turn an uploaded file into a running script.",
                           fix="Add `X-Content-Type-Options: nosniff`."))

    # Referrer-Policy
    if h.get("referrer-policy"):
        out.append(passed("hdr.referrer", CAT, "Referrer-Policy is set", value=h["referrer-policy"]))
    else:
        out.append(Finding("hdr.referrer", CAT, "Referrer-Policy is missing", "warn", "low",
                           impact="Full page addresses (which can contain search terms or tokens) may leak to other sites.",
                           fix="Add `Referrer-Policy: strict-origin-when-cross-origin`."))

    # Version disclosure
    leaks = {}
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        v = h.get(name)
        if v and re.search(r"\d", v):
            leaks[name] = v
    if leaks:
        out.append(Finding("hdr.disclosure", CAT, "Server software versions are exposed", "warn", "low",
                           detail="; ".join(f"{k}: {v}" for k, v in leaks.items()), evidence=leaks,
                           impact="Attackers can look up known vulnerabilities for these exact versions.",
                           fix="Hide version numbers: nginx `server_tokens off;`, Apache `ServerTokens Prod`, PHP `expose_php = Off`."))
    return out


def run(ctx) -> list[Finding]:
    out = analyze_redirect(ctx.http)
    if ctx.https.error or ctx.https.status is None:
        out.append(error("hdr.fetch", CAT, "Could not load the site over HTTPS", ctx.https.error or ""))
        return out
    return out + analyze_headers(ctx.https.headers)
