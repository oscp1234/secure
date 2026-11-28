"""Checks on the home page itself: cookies, mixed content, CMS and JS library versions."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..models import Finding, passed, info

CAT_COOKIE = "Cookies"
CAT_CONTENT = "Page content"
CAT_SOFTWARE = "Outdated software"

# Library -> (first safe version, reason). Versions below this have public CVEs.
JS_LIBS = {
    "jquery": ((3, 5, 0), "XSS in HTML handling (CVE-2020-11022, CVE-2020-11023)"),
    "jquery-ui": ((1, 13, 2), "XSS in several widgets (CVE-2021-41182/41183/41184, CVE-2022-31160)"),
    "bootstrap": ((3, 4, 1), "XSS in tooltip/popover data attributes (CVE-2019-8331, CVE-2018-14042)"),
    "angularjs": (None, "AngularJS 1.x is end-of-life since January 2022 and gets no security fixes"),
    "moment": ((2, 29, 4), "ReDoS in date parsing (CVE-2022-31129)"),
    "lodash": ((4, 17, 21), "command injection and prototype pollution (CVE-2021-23337, CVE-2020-8203)"),
}
# Bootstrap 4.x has its own fixed version (4.3.1); 5.x is fine.
BOOTSTRAP_4_SAFE = (4, 3, 1)

_LIB_PATTERNS = [
    ("jquery-ui", re.compile(r"jquery[-.]ui(?:[-.]min)?[-.]?(\d+\.\d+(?:\.\d+)?)?(?:[-.]min)?\.js(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("jquery", re.compile(r"jquery(?:[-.]min)?[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.slim)?(?:[-.]min)?\.js(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("bootstrap", re.compile(r"bootstrap(?:[-.]bundle)?(?:[-.]min)?[-.]?(\d+\.\d+(?:\.\d+)?)?(?:[-.]min)?\.js(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("angularjs", re.compile(r"angular(?:[-.]min)?[-.]?(1\.\d+(?:\.\d+)?)?(?:[-.]min)?\.js", re.I)),
    ("moment", re.compile(r"moment(?:[-.]min)?[-.]?(\d+\.\d+(?:\.\d+)?)?(?:[-.]min)?\.js(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("lodash", re.compile(r"lodash(?:[-.]min)?[-.]?(\d+\.\d+(?:\.\d+)?)?(?:[-.]min)?\.js(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", re.I)),
]
# CDN paths put the version in a directory: /jquery/3.4.1/jquery.min.js, /npm/bootstrap@4.1.0/...
_CDN_VERSION = re.compile(r"[/@](\d+\.\d+(?:\.\d+)?)/")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.resources: list[tuple[str, str]] = []  # (tag, url) of things the browser loads
        self.forms: list[str] = []
        self.generator: str | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
            self.resources.append(("script", a["src"]))
        elif tag in {"img", "iframe", "audio", "video", "source", "embed"} and a.get("src"):
            self.resources.append((tag, a["src"]))
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.resources.append(("stylesheet", a["href"]))
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content")


def parse_page(html: str) -> _PageParser:
    p = _PageParser()
    try:
        p.feed(html)
    except Exception:
        pass  # broken HTML: keep whatever we parsed
    return p


# --------------------------------------------------------------- cookies
def analyze_cookies(set_cookies: list[str], is_https: bool) -> list[Finding]:
    if not set_cookies:
        return [info("cookie.none", CAT_COOKIE, "No cookies set on the home page")]
    problems: dict[str, list[str]] = {}
    for raw in set_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = [p.strip().lower() for p in raw.split(";")[1:]]
        names = {p.split("=", 1)[0] for p in attrs}
        missing = []
        if is_https and "secure" not in names:
            missing.append("Secure")
        if "httponly" not in names and _looks_like_session(name):
            missing.append("HttpOnly")
        if "samesite" not in names:
            missing.append("SameSite")
        if missing:
            problems[name] = missing
    if not problems:
        return [passed("cookie.flags", CAT_COOKIE, "Cookies use secure flags", count=len(set_cookies))]
    session_issue = any("HttpOnly" in m or "Secure" in m for m in problems.values())
    return [Finding("cookie.flags", CAT_COOKIE, "Some cookies are missing security flags",
                    "fail" if session_issue else "warn", "medium" if session_issue else "low",
                    detail="; ".join(f"{n}: missing {', '.join(m)}" for n, m in problems.items()),
                    evidence=problems,
                    impact="Login or session cookies without these flags can be stolen over insecure connections or by injected scripts.",
                    fix="Set `Secure; HttpOnly; SameSite=Lax` on session cookies. PHP: session.cookie_secure=1, session.cookie_httponly=1, "
                        "session.cookie_samesite=Lax. Most frameworks have a matching setting.")]


def _looks_like_session(name: str) -> bool:
    n = name.lower()
    return any(k in n for k in ("sess", "sid", "auth", "token", "login", "wordpress_logged_in", "jwt", "remember"))


# ---------------------------------------------------------- mixed content
def analyze_mixed_content(page: _PageParser, base_url: str) -> list[Finding]:
    if not base_url.startswith("https://"):
        return []
    insecure = []
    for tag, url in page.resources:
        full = urljoin(base_url, url)
        if full.startswith("http://"):
            insecure.append(f"{tag}: {full}")
    insecure_forms = [urljoin(base_url, a) for a in page.forms if a and urljoin(base_url, a).startswith("http://")]
    out = []
    if insecure:
        active = any(i.startswith(("script", "iframe", "stylesheet")) for i in insecure)
        out.append(Finding("content.mixed", CAT_CONTENT, "Page loads files over insecure HTTP", "fail",
                           "medium" if active else "low",
                           detail=f"{len(insecure)} insecure resource(s), e.g. {insecure[0]}",
                           evidence={"resources": insecure[:20]},
                           impact="Browsers block or warn about these files, which can break the page; insecure scripts can be swapped by an attacker.",
                           fix="Change these URLs to https://. In WordPress, a search-and-replace of http://yourdomain to https://yourdomain "
                               "in the database (e.g. the Better Search Replace plugin) usually fixes it."))
    if insecure_forms:
        out.append(Finding("content.form_http", CAT_CONTENT, "A form submits over insecure HTTP", "fail", "high",
                           detail=insecure_forms[0], evidence={"forms": insecure_forms},
                           impact="Whatever visitors type into this form (names, phone numbers, passwords) is sent unencrypted.",
                           fix="Change the form's action URL to https://."))
    if not out:
        out.append(passed("content.mixed", CAT_CONTENT, "No insecure HTTP content on the page"))
    return out


# --------------------------------------------------------- tech detection
def detect_libraries(scripts: list[str]) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for src in scripts:
        path = urlparse(src).path.lower()
        tail = path.rsplit("/", 1)[-1]
        query = urlparse(src).query
        for lib, pat in _LIB_PATTERNS:
            m = pat.search(tail + ("?" + query if query else ""))
            if not m:
                continue
            # file name version > ?ver= > CDN directory version
            version = m.group(1) or (m.group(2) if m.lastindex and m.lastindex >= 2 else None)
            if not version:
                cdn = _CDN_VERSION.search(path)
                version = cdn.group(1) if cdn else None
            if lib not in found or (found[lib] is None and version):
                found[lib] = version
            break
    return found


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".")[:3]) + (0,) * (3 - len(v.split(".")[:3]))


def analyze_libraries(libs: dict[str, str | None]) -> list[Finding]:
    out = []
    for lib, version in libs.items():
        safe, reason = JS_LIBS[lib]
        if lib == "angularjs":
            out.append(Finding(f"lib.{lib}", CAT_SOFTWARE, "AngularJS 1.x is in use", "warn", "medium",
                               detail=f"Version {version or 'unknown'}. {reason}.",
                               impact="Any new vulnerability in it will never be patched.",
                               fix="Plan a migration to a maintained framework, or buy extended support (e.g. HeroDevs).",
                               evidence={"version": version}))
            continue
        if not version:
            out.append(info(f"lib.{lib}", CAT_SOFTWARE, f"{lib} detected (version unknown)",
                            "Check that it is the latest version.", version=None))
            continue
        v = _ver(version)
        if lib == "bootstrap" and v[0] == 4:
            safe = BOOTSTRAP_4_SAFE
        if v < safe:
            out.append(Finding(f"lib.{lib}", CAT_SOFTWARE, f"Outdated {lib} {version}", "fail", "medium",
                               detail=f"Versions before {'.'.join(map(str, safe))} have known issues: {reason}.",
                               evidence={"version": version},
                               impact="Attackers scan for these versions automatically; the known flaws can let them run scripts in your visitors' browsers.",
                               fix=f"Update {lib} to the latest release. In WordPress, update themes and plugins; if the theme bundles an old copy, "
                                   "ask the theme developer or replace the theme."))
        else:
            out.append(passed(f"lib.{lib}", CAT_SOFTWARE, f"{lib} {version} has no known major issues", version=version))
    return out


def detect_cms(page: _PageParser, html: str, headers: dict[str, str]) -> dict[str, str | None]:
    cms: dict[str, str | None] = {}
    gen = (page.generator or "").strip()
    m = re.match(r"wordpress\s*([\d.]+)?", gen, re.I)
    if m or "/wp-content/" in html or "/wp-includes/" in html:
        cms["WordPress"] = m.group(1) if m and m.group(1) else None
    m = re.match(r"joomla!?\s*-?\s*.*?([\d.]+)?$", gen, re.I)
    if gen.lower().startswith("joomla"):
        cms["Joomla"] = m.group(1) if m else None
    if gen.lower().startswith("drupal"):
        dm = re.search(r"([\d.]+)", gen)
        cms["Drupal"] = dm.group(1) if dm else None
    if "cdn.shopify.com" in html:
        cms["Shopify"] = None
    if "static.wixstatic.com" in html or headers.get("x-wix-request-id"):
        cms["Wix"] = None
    if "magento" in html.lower() and ("mage/" in html or "Magento_" in html):
        cms["Magento"] = None
    return cms


def analyze_cms(cms: dict[str, str | None]) -> list[Finding]:
    out = []
    for name, version in cms.items():
        if name == "WordPress" and version:
            out.append(Finding("cms.version_exposed", CAT_SOFTWARE, f"WordPress version {version} is publicly visible", "warn", "low",
                               detail="Found in the page's generator tag.", evidence={"version": version},
                               impact="Attackers use the exact version to pick exploits. Check it is the latest release.",
                               fix="Keep WordPress core on the latest version (Dashboard → Updates) and remove the generator tag "
                                   "with a security plugin or `remove_action('wp_head', 'wp_generator');`."))
        else:
            detail = f"version {version}" if version else ""
            out.append(info(f"cms.{name.lower()}", CAT_SOFTWARE, f"Built with {name}", detail, version=version))
    return out


# ------------------------------------------------------------------- run
def run(ctx) -> list[Finding]:
    page_fetch = ctx.https if not ctx.https.error else ctx.http
    if page_fetch.error or not page_fetch.status:
        return []
    page = parse_page(page_fetch.html)
    base = page_fetch.final_url or page_fetch.url
    out = analyze_cookies(page_fetch.set_cookies, base.startswith("https://"))
    out += analyze_mixed_content(page, base)
    out += analyze_cms(detect_cms(page, page_fetch.html, page_fetch.headers))
    out += analyze_libraries(detect_libraries(page.scripts))
    return out
