import pytest

import sitescan.web as web
from sitescan.checks import content, email, headers
from sitescan.context import BlockedTarget
from sitescan.report import render_standalone
from sitescan.scanner import ScanResult, compute_score


def fake_result(domain="example.com"):
    page = content.parse_page('<script src="/js/jquery-1.12.4.min.js"></script>')
    fs = (headers.analyze_headers({"Server": "Apache/2.4.1"}) + email.analyze_spf([], True)
          + email.analyze_dmarc(["v=DMARC1; p=reject"]) + content.analyze_libraries(content.detect_libraries(page.scripts)))
    score, grade, cats = compute_score(fs)
    return ScanResult(target=domain, domain=domain, started="2026-11-28T13:00:00+00:00", duration_s=12.3,
                      score=score, grade=grade, findings=fs, category_penalties=cats)


@pytest.fixture
def client(monkeypatch):
    calls = []

    def fake_scan(domain, safe_browsing_key=None):
        calls.append(domain)
        if domain == "internal.example.com":
            raise BlockedTarget("private")
        return fake_result(domain)

    monkeypatch.setattr(web, "scan", fake_scan)
    app = web.create_app()
    c = app.test_client()
    c.calls = calls
    return c


def test_home(client):
    r = client.get("/")
    assert r.status_code == 200 and b"How secure is your website?" in r.data
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_scan_redirects_to_canonical(client):
    r = client.get("/scan?domain=https://Example.com/about")
    assert r.status_code == 302 and r.headers["Location"].endswith("/scan?domain=example.com")


def test_scan_page_and_cache(client):
    r = client.get("/scan?domain=example.com")
    html = r.data.decode()
    assert r.status_code == 200
    assert "Grade" in html and "No SPF record" in html and "Outdated jquery 1.12.4" in html
    assert "<code>X-Content-Type-Options: nosniff</code>" in html
    client.get("/scan?domain=example.com")
    assert client.calls == ["example.com"]  # second request served from cache


def test_invalid_and_blocked(client):
    assert client.get("/scan?domain=127.0.0.1").status_code == 400
    r = client.get("/scan?domain=internal.example.com")
    assert r.status_code == 400 and b"private or internal" in r.data


def test_rate_limit(client):
    codes = [client.get(f"/scan?domain=site{i}.com").status_code for i in range(web.RATE_LIMIT + 1)]
    assert codes[:-1] == [200] * web.RATE_LIMIT and codes[-1] == 429


def test_api(client):
    j = client.get("/api/scan?domain=example.com").get_json()
    assert j["domain"] == "example.com" and 0 <= j["score"] <= 100 and j["findings"]


def test_xss_escaped():
    r = fake_result()
    r.findings[0].detail = "<script>alert(1)</script>"
    html = render_standalone(r)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
