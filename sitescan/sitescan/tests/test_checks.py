from datetime import datetime, timezone

import pytest

from sitescan.checks import content, dns, email, exposure, headers, tls
from sitescan.context import normalize_domain, registrable_guess, host_is_public, PageFetch
from sitescan.dnsutil import parse_doh, _join_txt
from sitescan.models import Finding
from sitescan.scanner import compute_score


def ids(findings, status=None):
    return {f.id for f in findings if status is None or f.status == status}


# ---------------------------------------------------------------- context
@pytest.mark.parametrize("raw,want", [
    ("example.com", "example.com"),
    ("https://WWW.Example.com/path?q=1", "www.example.com"),
    ("http://user:pw@shop.example.com.pk:8443/", "shop.example.com.pk"),
    ("example.com.", "example.com"),
])
def test_normalize(raw, want):
    assert normalize_domain(raw) == want


@pytest.mark.parametrize("bad", ["", "localhost", "127.0.0.1", "10.0.0.5", "-bad.com", "a..com", "printer.local", "x.internal"])
def test_normalize_rejects(bad):
    with pytest.raises(ValueError):
        normalize_domain(bad)


def test_registrable():
    assert registrable_guess("www.shop.example.com") == "example.com"
    assert registrable_guess("www.daraz.com.pk") == "daraz.com.pk"
    assert registrable_guess("bbc.co.uk") == "bbc.co.uk"


def test_ssrf_guard_blocks_localhost():
    assert host_is_public("localhost") is False


# -------------------------------------------------------------------- dns
def test_doh_parsing():
    data = {"Status": 0, "Answer": [
        {"type": 5, "data": "alias.example.net."},
        {"type": 16, "data": '"v=spf1 include:_spf.google.com" " ~all"'},
    ]}
    assert parse_doh(data, "TXT").records == ["v=spf1 include:_spf.google.com ~all"]
    assert parse_doh({"Status": 3}, "A").nxdomain
    assert parse_doh({"Status": 2}, "A").error
    assert _join_txt('"a\\"b"') == 'a"b'


# -------------------------------------------------------------------- tls
def _cert(days):
    from datetime import timedelta
    exp = datetime.now(timezone.utc) + timedelta(days=days)
    return {"notAfter": exp.strftime("%b %d %H:%M:%S %Y GMT"),
            "issuer": ((("organizationName", "Let's Encrypt"),),)}


def test_cert_states():
    assert analyze_one(tls.analyze_certificate(_cert(-2)))[0] == ("tls.expired", "critical")
    assert analyze_one(tls.analyze_certificate(_cert(7)))[0] == ("tls.expiring", "high")
    assert analyze_one(tls.analyze_certificate(_cert(25)))[0] == ("tls.expiring", "low")
    assert tls.analyze_certificate(_cert(80))[0].status == "pass"


def analyze_one(fs):
    return [(f.id, f.severity) for f in fs]


def test_protocols():
    assert tls.analyze_protocols({"TLS 1.0": True, "TLS 1.1": False})[0].status == "fail"
    assert tls.analyze_protocols({"TLS 1.0": False, "TLS 1.1": False})[0].status == "pass"
    assert tls.analyze_protocols({"TLS 1.0": None, "TLS 1.1": None}) == []


# ---------------------------------------------------------------- headers
def test_headers_missing_everything():
    fs = headers.analyze_headers({"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"})
    failed = ids(fs, "fail") | ids(fs, "warn")
    assert {"hdr.hsts", "hdr.csp", "hdr.framing", "hdr.nosniff", "hdr.referrer", "hdr.disclosure"} <= failed


def test_headers_good():
    fs = headers.analyze_headers({
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Server": "nginx",
    })
    assert all(f.status == "pass" for f in fs), [(f.id, f.status) for f in fs]


def test_csp_unsafe():
    fs = headers.analyze_headers({"Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'"})
    csp = next(f for f in fs if f.id == "hdr.csp")
    assert csp.status == "warn" and "'unsafe-inline'" in csp.detail


def test_short_hsts():
    fs = headers.analyze_headers({"Strict-Transport-Security": "max-age=300"})
    assert next(f for f in fs if f.id == "hdr.hsts").status == "warn"


def test_redirect():
    assert headers.analyze_redirect(PageFetch(url="http://x.com/", final_url="https://x.com/"))[0].status == "pass"
    assert headers.analyze_redirect(PageFetch(url="http://x.com/", final_url="http://x.com/"))[0].severity == "high"


# ---------------------------------------------------------------- content
HTML = """<html><head><meta name="generator" content="WordPress 6.2.1">
<link rel="stylesheet" href="http://cdn.example.com/a.css">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.4.1"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/4.1.0/js/bootstrap.min.js"></script>
<script src="https://code.jquery.com/ui/1.13.2/jquery-ui.min.js"></script>
<script src="/js/lodash-4.17.21.min.js"></script>
<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js"></script>
</head><body><img src="/wp-content/uploads/x.png"><form action="http://example.com/contact"></form></body></html>"""


def test_detect_libraries():
    page = content.parse_page(HTML)
    libs = content.detect_libraries(page.scripts)
    assert libs == {"jquery": "3.4.1", "bootstrap": "4.1.0", "jquery-ui": "1.13.2", "lodash": "4.17.21", "angularjs": "1.8.2"}
    fs = {f.id: f for f in content.analyze_libraries(libs)}
    assert fs["lib.jquery"].status == "fail"
    assert fs["lib.bootstrap"].status == "fail"
    assert fs["lib.jquery-ui"].status == "pass"
    assert fs["lib.lodash"].status == "pass"
    assert fs["lib.angularjs"].status == "warn"


def test_bootstrap_versions():
    assert content.analyze_libraries({"bootstrap": "4.3.1"})[0].status == "pass"
    assert content.analyze_libraries({"bootstrap": "3.3.7"})[0].status == "fail"
    assert content.analyze_libraries({"bootstrap": "5.3.2"})[0].status == "pass"


def test_jquery_migrate_not_mistaken():
    assert content.detect_libraries(["/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1"]) == {}


def test_mixed_and_cms():
    page = content.parse_page(HTML)
    fs = content.analyze_mixed_content(page, "https://example.com/")
    assert ids(fs) == {"content.mixed", "content.form_http"}
    cms = content.detect_cms(page, HTML, {})
    assert cms == {"WordPress": "6.2.1"}
    assert content.analyze_cms(cms)[0].id == "cms.version_exposed"


def test_cookies():
    fs = content.analyze_cookies(["PHPSESSID=abc; path=/", "pref=1; Secure; HttpOnly; SameSite=Lax"], True)
    assert fs[0].status == "fail" and "PHPSESSID" in fs[0].detail and "pref" not in fs[0].detail
    assert content.analyze_cookies(["a=1; Secure; HttpOnly; SameSite=Lax"], True)[0].status == "pass"
    assert content.analyze_cookies(["theme=dark; Secure"], True)[0].status == "warn"


# ------------------------------------------------------------------ email
def test_spf():
    assert email.analyze_spf([], True)[0].severity == "high"
    assert "-all" in email.analyze_spf([], False)[0].fix
    assert email.analyze_spf(["v=spf1 +all"], True)[0].severity == "high"
    assert email.analyze_spf(["v=spf1 a mx all"], True)[0].severity == "high"
    assert email.analyze_spf(["v=spf1 ?all"], True)[0].status == "warn"
    assert email.analyze_spf(["v=spf1 include:_spf.google.com ~all"], True)[0].status == "pass"
    assert email.analyze_spf(["v=spf1 -all", "v=spf1 ~all"], True)[0].id == "email.spf"
    many = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " ~all"
    assert "email.spf_lookups" in ids(email.analyze_spf([many], True))


def test_dmarc():
    assert email.analyze_dmarc([])[0].severity == "high"
    assert email.analyze_dmarc(["v=DMARC1; p=none; rua=mailto:a@b.com"])[0].status == "warn"
    assert email.analyze_dmarc(["v=DMARC1; p=reject; pct=50"])[0].status == "warn"
    fs = email.analyze_dmarc(["v=DMARC1; p=quarantine"])
    assert fs[0].status == "pass" and fs[1].id == "email.dmarc_rua"


# -------------------------------------------------------------------- dns
def test_dangling_cname():
    assert dns.analyze_cname("blog.x.com", "x-old.github.io", True)[0].severity == "critical"
    assert dns.analyze_cname("www.x.com", "x.com", True)[0].status == "warn"
    assert dns.analyze_cname("www.x.com", "x.netlify.app", False)[0].status == "info"
    assert dns.analyze_caa([])[0].status == "warn"


# --------------------------------------------------------------- exposure
def test_internetdb():
    fs = exposure.analyze_internetdb("1.2.3.4", {"ports": [22, 80, 443, 3306], "vulns": ["CVE-2021-1"]}, False)
    ports = next(f for f in fs if f.id == "exposure.ports")
    assert ports.status == "fail" and ports.severity == "high" and "3306" in ports.detail
    assert "exposure.cves" in ids(fs)
    shared = exposure.analyze_internetdb("1.2.3.4", {"ports": [21, 80, 443, 2083], "vulns": []}, False)
    assert shared[0].status == "warn" and shared[0].severity == "low"
    assert exposure.analyze_internetdb("1.2.3.4", {"ports": [80, 443, 3306]}, True)[0].status == "pass"
    assert exposure.analyze_internetdb("1.2.3.4", None, False)[0].status == "info"
    assert exposure.analyze_safe_browsing([{"threatType": "MALWARE"}])[0].severity == "critical"


# ---------------------------------------------------------------- scoring
def F(sev, cat="X", status="fail"):
    return Finding(id=f"t.{sev}", category=cat, title="t", status=status, severity=sev)


def test_score():
    assert compute_score([])[:2] == (100, "A")
    assert compute_score([F("high"), F("medium")])[0] == 77
    # category cap: 5 highs in one category = 75, capped at 35
    assert compute_score([F("high")] * 5)[0] == 65
    # critical ceiling
    assert compute_score([F("critical")])[0] == 49
    assert compute_score([F("critical")])[1] == "F"
    # passes and info never cost points
    assert compute_score([F("high", status="pass"), F("info", status="info")])[0] == 100
