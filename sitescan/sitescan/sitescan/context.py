"""Scan context: the target plus data fetched once and shared by all checks.

Everything here is what a normal visitor's browser would do: resolve DNS,
load the home page over HTTP and HTTPS, and follow redirects. No paths are
guessed and nothing is submitted.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests

from .dnsutil import Resolver

USER_AGENT = "SiteScan/1.0 (passive website health check)"
TIMEOUT = 10
MAX_BODY = 2 * 1024 * 1024  # 2 MB is plenty for a home page

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def normalize_domain(target: str) -> str:
    """'https://www.Example.com/path' -> 'www.example.com'"""
    t = target.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    t = t.rsplit("@", 1)[-1]          # drop any user:pass@
    t = t.split(":", 1)[0].rstrip(".")  # drop port
    try:
        t = t.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if not _DOMAIN_RE.match(t) or re.fullmatch(r"[\d.]+", t):
        raise ValueError(f"not a valid domain name: {target!r}")
    if t.endswith((".local", ".internal", ".localhost", ".lan", ".home.arpa", ".corp")):
        raise ValueError(f"internal domain names can't be scanned: {target!r}")
    return t


def registrable_guess(domain: str) -> str:
    """Best-effort 'www.shop.example.com' -> 'example.com' for email checks.

    Handles common two-part public suffixes such as .com.pk and .co.uk. For
    exact results install `tldextract` and swap this out.
    """
    parts = domain.split(".")
    two_part = {"com", "net", "org", "edu", "gov", "co", "ac", "web", "biz", "gob", "or", "ne"}
    if len(parts) >= 3 and parts[-2] in two_part and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@dataclass
class PageFetch:
    url: str = ""
    final_url: str = ""
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    html: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class ScanContext:
    target: str
    domain: str
    email_domain: str
    resolver: Resolver
    session: requests.Session
    https: PageFetch = field(default_factory=PageFetch)
    http: PageFetch = field(default_factory=PageFetch)
    ips: list[str] = field(default_factory=list)
    safe_browsing_key: str | None = None

    @classmethod
    def create(cls, target: str, resolver: Resolver | None = None,
               session: requests.Session | None = None,
               safe_browsing_key: str | None = None) -> "ScanContext":
        domain = normalize_domain(target)
        sess = session or requests.Session()
        sess.headers["User-Agent"] = USER_AGENT
        return cls(target=target, domain=domain, email_domain=registrable_guess(domain),
                   resolver=resolver or Resolver(), session=sess,
                   safe_browsing_key=safe_browsing_key)

    def load(self) -> None:
        if not host_is_public(self.domain):
            raise BlockedTarget(f"{self.domain} points to a private or internal address")
        a = self.resolver.resolve(self.domain, "A")
        self.ips = a.records
        self.https = fetch(self.session, f"https://{self.domain}/")
        self.http = fetch(self.session, f"http://{self.domain}/")


class BlockedTarget(ValueError):
    """The target (or a redirect) points at a private/internal address."""


def host_is_public(host: str) -> bool:
    """True only if every address the host resolves to is a public internet address.

    Stops the scanner being used to reach localhost, cloud metadata
    (169.254.169.254) or private networks behind the server it runs on.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return True  # doesn't resolve: the request will simply fail
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True


MAX_REDIRECTS = 6


def fetch(session: requests.Session, url: str) -> PageFetch:
    """GET a page, following redirects manually so every hop is checked as public."""
    page = PageFetch(url=url)
    history: list[requests.Response] = []
    current = url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            host = urlparse(current).hostname or ""
            if not host_is_public(host):
                raise BlockedTarget(f"refusing to fetch private address via {current}")
            resp = session.get(current, timeout=TIMEOUT, allow_redirects=False, stream=True)
            if resp.is_redirect and resp.headers.get("location"):
                history.append(resp)
                current = urljoin(current, resp.headers["location"])
                resp.close()
                continue
            break
        else:
            page.error = "too many redirects"
            return page
    except BlockedTarget as exc:
        page.error = str(exc)
        return page
    except requests.exceptions.SSLError as exc:
        page.error = f"TLS error: {exc}"
        return page
    except requests.RequestException as exc:
        page.error = str(exc)
        return page
    try:
        page.final_url = resp.url
        page.status = resp.status_code
        page.headers = {k.lower(): v for k, v in resp.headers.items()}
        page.redirect_chain = [r.url for r in history] + [resp.url]
        page.set_cookies = [c for r in [*history, resp] for c in _raw_set_cookies(r)]
        ctype = page.headers.get("content-type", "")
        if "html" in ctype or not ctype:
            raw = resp.raw.read(MAX_BODY, decode_content=True) or b""
            page.html = raw.decode(resp.encoding or "utf-8", "replace")
    except Exception as exc:  # body read problems shouldn't kill the scan
        page.error = page.error or f"could not read page body: {exc}"
    finally:
        resp.close()
    return page


def _raw_set_cookies(resp: requests.Response) -> list[str]:
    """Every Set-Cookie header from one response, unmerged."""
    headers = getattr(resp.raw, "headers", None)
    if headers is not None and hasattr(headers, "getlist"):
        return list(headers.getlist("Set-Cookie"))
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []
