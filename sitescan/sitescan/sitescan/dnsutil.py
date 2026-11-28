"""Small DNS helper.

Uses dnspython when it is installed. Otherwise falls back to DNS-over-HTTPS
(Cloudflare's JSON API) through `requests`, so the scanner still works on a
machine where only `requests` is available.
"""
from __future__ import annotations

from dataclasses import dataclass

import requests

try:  # pragma: no cover - depends on environment
    import dns.resolver  # type: ignore
    import dns.exception  # type: ignore
    HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover
    HAVE_DNSPYTHON = False

DOH_URL = "https://cloudflare-dns.com/dns-query"
TIMEOUT = 6


@dataclass
class DNSResult:
    records: list[str]
    nxdomain: bool = False      # the name does not exist at all
    error: str | None = None    # lookup failed (timeout, SERVFAIL, ...)


class Resolver:
    """resolve(name, rtype) -> DNSResult. Swap in a fake in tests."""

    def resolve(self, name: str, rtype: str) -> DNSResult:
        if HAVE_DNSPYTHON:
            return self._resolve_dnspython(name, rtype)
        return self._resolve_doh(name, rtype)

    # -- dnspython ---------------------------------------------------------
    def _resolve_dnspython(self, name: str, rtype: str) -> DNSResult:  # pragma: no cover
        r = dns.resolver.Resolver()
        r.lifetime = TIMEOUT
        try:
            answer = r.resolve(name, rtype)
        except dns.resolver.NXDOMAIN:
            return DNSResult([], nxdomain=True)
        except dns.resolver.NoAnswer:
            return DNSResult([])
        except (dns.exception.DNSException, OSError) as exc:
            return DNSResult([], error=str(exc) or exc.__class__.__name__)
        out = []
        for rdata in answer:
            if rtype == "TXT":
                out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
            else:
                out.append(rdata.to_text().rstrip("."))
        return DNSResult(out)

    # -- DNS over HTTPS ----------------------------------------------------
    def _resolve_doh(self, name: str, rtype: str) -> DNSResult:
        try:
            resp = requests.get(
                DOH_URL,
                params={"name": name, "type": rtype},
                headers={"accept": "application/dns-json"},
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except (requests.RequestException, ValueError) as exc:
            return DNSResult([], error=str(exc))
        return parse_doh(data, rtype)


# Numeric DNS record types used in DoH JSON answers.
_TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def parse_doh(data: dict, rtype: str) -> DNSResult:
    status = data.get("Status", 2)
    if status == 3:
        return DNSResult([], nxdomain=True)
    if status != 0:
        return DNSResult([], error=f"DNS status {status}")
    want = _TYPE_CODES.get(rtype)
    out = []
    for ans in data.get("Answer", []) or []:
        if want is not None and ans.get("type") != want:
            continue  # e.g. CNAME hops returned while asking for A
        value = str(ans.get("data", ""))
        if rtype == "TXT":
            value = _join_txt(value)
        else:
            value = value.rstrip(".")
        out.append(value)
    return DNSResult(out)


def _join_txt(value: str) -> str:
    """'"v=spf1 include:a" " -all"' -> 'v=spf1 include:a -all'"""
    value = value.strip()
    if not value.startswith('"'):
        return value
    parts, buf, in_q, esc = [], [], False, False
    for ch in value:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            if in_q:
                parts.append("".join(buf))
                buf = []
            in_q = not in_q
        elif in_q:
            buf.append(ch)
    return "".join(parts)
