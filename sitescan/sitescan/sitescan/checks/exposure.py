"""Exposure and reputation from third-party data. Nothing is sent to the target.

- Shodan InternetDB (free, no key): open ports and CVEs Shodan has already seen.
- Google Safe Browsing (optional, needs a free API key): malware / phishing listing.
"""
from __future__ import annotations

import ipaddress

import requests

from ..models import Finding, passed, info, error

CAT = "Exposure"
INTERNETDB = "https://internetdb.shodan.io/{ip}"
SAFE_BROWSING = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"

RISKY_PORTS = {
    21: ("FTP", "high"), 23: ("Telnet", "high"), 445: ("Windows file sharing (SMB)", "critical"),
    3389: ("Remote Desktop (RDP)", "high"), 5900: ("VNC remote desktop", "high"),
    3306: ("MySQL database", "high"), 5432: ("PostgreSQL database", "high"), 1433: ("Microsoft SQL Server", "high"),
    27017: ("MongoDB database", "critical"), 6379: ("Redis", "critical"), 9200: ("Elasticsearch", "critical"),
    11211: ("Memcached", "high"), 2375: ("Docker API", "critical"),
    2082: ("cPanel login (HTTP)", "low"), 2083: ("cPanel login", "low"), 2086: ("WHM login (HTTP)", "low"),
    2087: ("WHM login", "low"), 8080: ("Alternate web / admin panel", "low"), 8443: ("Alternate HTTPS / admin panel", "low"),
}
# Shared hosting and CDNs expose these on every customer IP; don't blame the customer.
SHARED_HOSTING_PORTS = {21, 2082, 2083, 2086, 2087, 2095, 2096}


def analyze_internetdb(ip: str, data: dict | None, behind_cdn: bool) -> list[Finding]:
    if data is None:
        return [info("exposure.ports", CAT, f"Shodan has no record of {ip}",
                     "No open services have been seen on this IP by Shodan.")]
    ports = sorted(data.get("ports") or [])
    vulns = sorted(data.get("vulns") or [])
    out = []
    risky = []
    for p in ports:
        if p in RISKY_PORTS:
            name, sev = RISKY_PORTS[p]
            if behind_cdn:
                continue
            risky.append((p, name, sev))
    if risky:
        worst = min((s for _, _, s in risky), key=["critical", "high", "medium", "low"].index)
        shared_only = all(p in SHARED_HOSTING_PORTS for p, _, _ in risky)
        out.append(Finding("exposure.ports", CAT, "Sensitive services are open to the internet", "fail" if not shared_only else "warn",
                           "low" if shared_only else worst,
                           detail=", ".join(f"{p} ({n})" for p, n, _ in risky),
                           evidence={"ip": ip, "ports": ports},
                           impact=("These are normal on shared hosting, but make sure the logins use strong, unique passwords."
                                   if shared_only else
                                   "Databases and remote-access services facing the internet are a top target for ransomware and data theft."),
                           fix=("Ask your host whether FTP can be replaced with SFTP, and enable 2FA on cPanel."
                                if shared_only else
                                "Close these ports in your firewall or cloud security group, or allow only your office/VPN IP. "
                                "Databases should only listen on 127.0.0.1 or a private network.")))
    elif ports:
        out.append(passed("exposure.ports", CAT, "No sensitive services exposed",
                          f"Open ports seen by Shodan: {', '.join(map(str, ports))}", ip=ip, ports=ports))
    if vulns:
        out.append(Finding("exposure.cves", CAT, f"Shodan lists {len(vulns)} possible vulnerabilities for this server", "warn",
                           "medium" if not behind_cdn else "low",
                           detail=", ".join(vulns[:10]) + (" …" if len(vulns) > 10 else ""),
                           evidence={"ip": ip, "vulns": vulns},
                           impact="These are matched from software version banners and may be false positives, "
                                  "but they are what attackers see when they look up your server.",
                           fix="Update the server software (web server, OpenSSL, PHP) through your host or package manager, "
                               "then re-check in a few days."))
    return out


def is_cdn(headers: dict[str, str]) -> bool:
    h = {k.lower(): v.lower() for k, v in headers.items()}
    return ("cf-ray" in h or "x-amz-cf-id" in h or "x-akamai-transformed" in h or "x-fastly-request-id" in h
            or h.get("server", "") in {"cloudflare", "akamaighost", "sucuri/cloudproxy"} or "x-sucuri-id" in h)


def analyze_safe_browsing(matches: list[dict]) -> list[Finding]:
    if not matches:
        return [passed("exposure.blacklist", CAT, "Not on Google's malware or phishing list")]
    kinds = sorted({m.get("threatType", "UNKNOWN") for m in matches})
    return [Finding("exposure.blacklist", CAT, "Site is flagged by Google Safe Browsing", "fail", "critical",
                    detail=", ".join(kinds), evidence={"threats": kinds},
                    impact="Chrome, Firefox and Safari show a red warning page and most visitors will never reach you.",
                    fix="Clean the infection (restore a clean backup, update everything, change all passwords), then request a "
                        "review in Google Search Console → Security & Manual Actions.")]


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    cdn = is_cdn(ctx.https.headers or ctx.http.headers)
    if cdn:
        out.append(info("exposure.cdn", CAT, "Site is behind a CDN / firewall",
                        "Port results reflect the CDN, not your origin server."))
    for ip in ctx.ips[:2]:
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        try:
            resp = ctx.session.get(INTERNETDB.format(ip=ip), timeout=8)
            data = None if resp.status_code == 404 else resp.json()
            out += analyze_internetdb(ip, data, cdn)
        except (requests.RequestException, ValueError) as exc:
            out.append(error("exposure.ports", CAT, "Could not query Shodan InternetDB", str(exc)))

    if ctx.safe_browsing_key:
        body = {
            "client": {"clientId": "sitescan", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": f"https://{ctx.domain}/"}, {"url": f"http://{ctx.domain}/"}],
            },
        }
        try:
            resp = ctx.session.post(SAFE_BROWSING.format(key=ctx.safe_browsing_key), json=body, timeout=8)
            resp.raise_for_status()
            out += analyze_safe_browsing(resp.json().get("matches", []))
        except (requests.RequestException, ValueError) as exc:
            out.append(error("exposure.blacklist", CAT, "Could not query Google Safe Browsing", str(exc)))
    return out
