# SiteScan: website security score calculator

Type a domain, get a security score out of 100 with plain-language fixes.
All checks are **passive**: SiteScan only does what a normal visitor or a public
database does (DNS lookups, loading the home page, a TLS handshake, Shodan
InternetDB). It never guesses URLs, logs in or sends attack payloads.

## Run it on Windows

1. Install Python 3.10+ from python.org (tick "Add Python to PATH").
2. Double-click `run_website.bat` (the first run installs the packages).
3. Open http://127.0.0.1:5000

Or by hand in Command Prompt:

```cmd
cd sitescan
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m sitescan.web
```

Command-line scan with an HTML report:

```cmd
python -m sitescan example.com --html report.html --json report.json
```

Optional: set a free Google Safe Browsing API key to add the malware/phishing blacklist check:
`set GSB_API_KEY=your-key` (Command Prompt) before starting.

## What it checks

| Category | Checks |
|---|---|
| SSL / HTTPS | certificate trusted and not expiring, TLS 1.0/1.1 disabled, HTTP→HTTPS redirect |
| Security headers | HSTS, CSP (and unsafe-inline/eval), clickjacking, nosniff, Referrer-Policy, version disclosure |
| Page content | cookie flags, mixed content, forms posting over HTTP |
| Outdated software | CMS detection, exposed WordPress version, vulnerable jQuery / jQuery UI / Bootstrap / AngularJS / Moment / Lodash |
| Email security | SPF (missing, +all, ?all, duplicates, >10 lookups), DMARC policy, DKIM on common selectors |
| DNS | CAA, dangling CNAMEs to GitHub Pages / Heroku / Azure / S3 etc. (subdomain takeover) |
| Exposure | open database / RDP / Redis / Docker ports and CVEs from Shodan InternetDB, Google Safe Browsing |

## Scoring

Start at 100. Each problem subtracts points by severity: critical 25, high 15,
medium 8, low 3. One category can lose at most 35 points. Any critical problem
caps the score at 49. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, F below.
Tune these in `sitescan/scanner.py` and `sitescan/models.py`.

## Safety for a public website

- **SSRF protection:** domains (and every redirect hop) that resolve to private,
  loopback, link-local or cloud-metadata addresses are refused; IP addresses and
  `.local` / `.internal` names are rejected.
- **Rate limiting:** 6 scans per IP per 10 minutes, max 4 scans at once,
  results cached for 15 minutes per domain.
- The site sends its own security headers (CSP, nosniff, frame-ancestors).

Before going public: put it behind a reverse proxy (nginx or Cloudflare) with
HTTPS, use werkzeug's `ProxyFix` so rate limiting sees real client IPs, and add
a CAPTCHA (e.g. Cloudflare Turnstile) on the scan form. The in-memory cache and
rate limiter only work with a single process; use Redis for several workers.
One DNS rebinding gap remains (a domain could resolve to a public IP at check
time and a private one at fetch time); for full protection, pin the checked IP
in the connection or run the scanner on an isolated network.

Linux hosting: `gunicorn -w 1 --threads 8 -t 90 "sitescan.web:create_app()"`

## Project layout

```
sitescan/
  web.py          Flask website + JSON API (/api/scan?domain=)
  __main__.py     command line
  scanner.py      runs checks in parallel, computes score
  context.py      domain validation, SSRF guard, page fetch
  dnsutil.py      dnspython, or DNS-over-HTTPS fallback
  checks/         tls, headers, content, email, dns, exposure
  templates/      home page and report
tests/            pytest suite (no network needed)
```

Run the tests: `pip install pytest` then `python -m pytest`.

## Ideas for the paid version

Monitoring with email/WhatsApp alerts, PDF export, white-label reports for
agencies, Urdu report text, ownership-verified deeper checks, and payment-page
script monitoring (PCI DSS 6.4.3 / 11.6.1).
