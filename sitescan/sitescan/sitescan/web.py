"""SiteScan website: type a domain, get a security score.

Run locally:   python -m sitescan.web          (then open http://127.0.0.1:5000)
Production:    gunicorn -w 4 -t 90 "sitescan.web:create_app()"
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque

from flask import Flask, jsonify, redirect, render_template, request, url_for

from .context import BlockedTarget, normalize_domain
from .report import register_filters, template_context
from .scanner import ScanResult, scan

CACHE_SECONDS = 15 * 60     # re-use a result for the same domain for 15 minutes
RATE_LIMIT = 6              # scans per IP...
RATE_WINDOW = 10 * 60       # ...per 10 minutes
MAX_CONCURRENT = 4          # scans running at the same time across all users


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cache: dict[str, tuple[float, ScanResult]] = {}
        self.hits: dict[str, deque] = {}
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    def cached(self, domain: str) -> ScanResult | None:
        with self.lock:
            item = self.cache.get(domain)
            if item and time.time() - item[0] < CACHE_SECONDS:
                return item[1]
            self.cache.pop(domain, None)
            return None

    def store(self, domain: str, result: ScanResult) -> None:
        with self.lock:
            if len(self.cache) > 2000:  # crude memory bound
                self.cache.clear()
            self.cache[domain] = (time.time(), result)

    def allow(self, ip: str) -> bool:
        now = time.time()
        with self.lock:
            q = self.hits.setdefault(ip, deque())
            while q and now - q[0] > RATE_WINDOW:
                q.popleft()
            if len(q) >= RATE_LIMIT:
                return False
            q.append(now)
            return True


def create_app() -> Flask:
    app = Flask(__name__)
    # Behind nginx / Cloudflare, set TRUST_PROXY=1 so rate limiting sees the real visitor IP.
    # Only enable this when the app is NOT reachable directly, or visitors could fake their IP.
    if os.environ.get("TRUST_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    register_filters(app.jinja_env)
    state = _State()
    sb_key = os.environ.get("GSB_API_KEY")  # optional Google Safe Browsing key

    def client_ip() -> str:
        return request.remote_addr or "unknown"  # real client IP when TRUST_PROXY=1

    def run_scan(domain: str) -> tuple[ScanResult | None, str | None, int]:
        hit = state.cached(domain)
        if hit:
            return hit, None, 200
        if not state.allow(client_ip()):
            return None, "You've run several scans in a short time. Please wait a few minutes and try again.", 429
        if not state.slots.acquire(timeout=30):
            return None, "The scanner is busy right now. Please try again in a minute.", 503
        try:
            result = scan(domain, safe_browsing_key=sb_key)
        except BlockedTarget:
            return None, "That address points to a private or internal network, so it can't be scanned.", 400
        finally:
            state.slots.release()
        state.store(domain, result)
        return result, None, 200

    @app.after_request
    def security_headers(resp):
        # Practise what we preach.
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                                "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        if request.is_secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", domain=request.args.get("domain", ""), error=request.args.get("error"),
                               home_url=url_for("index"))

    @app.get("/scan")
    def scan_page():
        raw = request.args.get("domain", "")
        try:
            domain = normalize_domain(raw)
        except ValueError:
            return render_template("index.html", domain=raw, home_url=url_for("index"),
                                   error="Please enter a website address like example.com."), 400
        if raw != domain:  # canonical URL, so results are shareable and cacheable
            return redirect(url_for("scan_page", domain=domain))
        result, err, code = run_scan(domain)
        if err:
            return render_template("index.html", domain=domain, error=err, home_url=url_for("index")), code
        return render_template("result.html", **template_context(
            result, standalone=False, home_url=url_for("index"), json_url=url_for("api_scan", domain=domain)))

    @app.get("/api/scan")
    def api_scan():
        try:
            domain = normalize_domain(request.args.get("domain", ""))
        except ValueError:
            return jsonify(error="invalid domain"), 400
        result, err, code = run_scan(domain)
        if err:
            return jsonify(error=err), code
        return jsonify(result.to_dict())

    @app.get("/healthz")
    def health():
        return "ok"

    return app


if __name__ == "__main__":  # pragma: no cover
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
