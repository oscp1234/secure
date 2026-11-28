"""SSL/TLS certificate and protocol checks (normal TLS handshakes only)."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..models import Finding, passed, error

CAT = "SSL / HTTPS"
PORT = 443
TIMEOUT = 8


def get_certificate(host: str) -> dict:
    """Verified handshake. Raises ssl.SSLCertVerificationError if the cert is bad."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, PORT), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            cert["_negotiated"] = tls.version()
            return cert


def supports_protocol(host: str, version: ssl.TLSVersion) -> bool | None:
    """True/False if the server accepts exactly this TLS version, None if we can't test it locally."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, PORT), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError as exc:
        # Our own OpenSSL refusing to even offer the version -> untestable.
        msg = str(exc).lower().replace("_", " ")
        if "no protocols available" in msg:
            return None
        return False
    except OSError:
        return False


def analyze_certificate(cert: dict, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    out: list[Finding] = []
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (not_after - now).days
    issuer = _name(cert.get("issuer", ()))
    ev = {"expires": not_after.date().isoformat(), "days_left": days, "issuer": issuer}

    if days < 0:
        out.append(Finding("tls.expired", CAT, "SSL certificate has expired", "fail", "critical",
                           detail=f"The certificate expired on {ev['expires']}.",
                           impact="Visitors see a full-page security warning and most will leave.",
                           fix="Renew the certificate now. On cPanel use SSL/TLS Status → Run AutoSSL; "
                               "with Let's Encrypt run `certbot renew`.", evidence=ev))
    elif days <= 14:
        out.append(Finding("tls.expiring", CAT, f"SSL certificate expires in {days} days", "fail", "high",
                           detail=f"Expires on {ev['expires']}.",
                           impact="When it expires, browsers will block visitors with a security warning.",
                           fix="Renew now and turn on automatic renewal (AutoSSL, certbot timer, or your host's auto-renew).",
                           evidence=ev))
    elif days <= 30:
        out.append(Finding("tls.expiring", CAT, f"SSL certificate expires in {days} days", "warn", "low",
                           detail=f"Expires on {ev['expires']}.",
                           impact="Fine for now, but make sure renewal is automatic.",
                           fix="Confirm auto-renewal is enabled with your host or certbot.", evidence=ev))
    else:
        out.append(passed("tls.valid", CAT, "SSL certificate is valid",
                          f"Issued by {issuer}, valid for {days} more days.", **ev))
    return out


def analyze_protocols(results: dict[str, bool | None]) -> list[Finding]:
    weak = [v for v, ok in results.items() if ok]
    if weak:
        return [Finding("tls.weak_protocols", CAT, "Old TLS versions are still accepted", "fail", "medium",
                        detail="Server accepts " + ", ".join(weak) + ".",
                        impact="These old versions have known weaknesses and are rejected by modern security standards (PCI DSS).",
                        fix="Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3. In Cloudflare: SSL/TLS → Edge Certificates → "
                            "Minimum TLS Version = 1.2. In nginx: `ssl_protocols TLSv1.2 TLSv1.3;`",
                        evidence={"accepted": weak})]
    if all(v is None for v in results.values()):
        return []  # couldn't test from this machine; say nothing rather than guess
    return [passed("tls.protocols", CAT, "Old TLS versions are disabled")]


def run(ctx) -> list[Finding]:
    host = ctx.domain
    try:
        cert = get_certificate(host)
    except ssl.SSLCertVerificationError as exc:
        return [Finding("tls.invalid", CAT, "SSL certificate is not trusted", "fail", "critical",
                        detail=getattr(exc, "verify_message", None) or str(exc),
                        impact="Browsers show a security warning, so visitors can't safely use the site.",
                        fix="Install a valid certificate for this exact domain (free from Let's Encrypt or your host's AutoSSL), "
                            "including the full intermediate chain.")]
    except (OSError, ssl.SSLError) as exc:
        return [Finding("tls.unavailable", CAT, "HTTPS is not available", "fail", "critical",
                        detail=f"Could not connect on port 443: {exc}",
                        impact="Without HTTPS, passwords, forms and payments travel unencrypted, and browsers label the site \"Not secure\".",
                        fix="Enable HTTPS: install a free certificate (Let's Encrypt / AutoSSL) or put the site behind Cloudflare.")]

    findings = analyze_certificate(cert)
    results = {}
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            results[label] = supports_protocol(host, ver)
        except Exception:
            results[label] = None
    findings += analyze_protocols(results)
    return findings


def _name(rdns) -> str:
    fields = {k: v for rdn in rdns for (k, v) in rdn}
    return fields.get("organizationName") or fields.get("commonName") or "unknown issuer"
