"""Run every check against a target and compute the score."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .checks import ALL_CHECKS
from .context import ScanContext
from .models import Finding, SEVERITY_ORDER, error

# A single category can't take more than this many points, so one bad area
# (e.g. six missing headers) doesn't drown out everything else.
CATEGORY_CAP = 35
# Any critical problem caps the score here, so a site with an expired certificate
# or malware listing can never look "fine".
CRITICAL_CEILING = 49

GRADES = [(90, "A"), (80, "B"), (65, "C"), (50, "D"), (0, "F")]


@dataclass
class ScanResult:
    target: str
    domain: str
    started: str
    duration_s: float
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    category_penalties: dict[str, int] = field(default_factory=dict)

    @property
    def problems(self) -> list[Finding]:
        bad = [f for f in self.findings if f.status in {"fail", "warn"}]
        return sorted(bad, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.status != "fail"))

    @property
    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITY_ORDER}
        for f in self.problems:
            c[f.severity] += 1
        c["passed"] = sum(1 for f in self.findings if f.status == "pass")
        return c

    def to_dict(self) -> dict:
        return {
            "target": self.target, "domain": self.domain, "started": self.started,
            "duration_s": round(self.duration_s, 1), "score": self.score, "grade": self.grade,
            "counts": self.counts, "category_penalties": self.category_penalties,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score(findings: list[Finding]) -> tuple[int, str, dict[str, int]]:
    per_cat: dict[str, int] = {}
    for f in findings:
        if f.penalty:
            per_cat[f.category] = per_cat.get(f.category, 0) + f.penalty
    capped = {c: min(p, CATEGORY_CAP) for c, p in per_cat.items()}
    score = max(0, 100 - sum(capped.values()))
    if any(f.status == "fail" and f.severity == "critical" for f in findings):
        score = min(score, CRITICAL_CEILING)
    grade = next(g for floor, g in GRADES if score >= floor)
    return score, grade, capped


def scan(target: str, safe_browsing_key: str | None = None, ctx: ScanContext | None = None,
         progress=None) -> ScanResult:
    t0 = time.monotonic()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ctx = ctx or ScanContext.create(target, safe_browsing_key=safe_browsing_key)
    if progress:
        progress("Loading the site")
    ctx.load()

    findings: list[Finding] = []
    if not ctx.ips and ctx.https.error and ctx.http.error:
        findings.append(Finding("site.unreachable", "SSL / HTTPS", "Domain does not resolve or respond", "fail", "critical",
                                detail=ctx.https.error or "",
                                impact="Visitors can't reach the site at all.",
                                fix="Check the domain hasn't expired and that its DNS A record points to your hosting."))

    def _run(item):
        name, fn = item
        try:
            return fn(ctx)
        except Exception as exc:  # one broken check must never kill the scan
            return [error(f"{name}.crash", name, f"{name} check failed to run", f"{exc.__class__.__name__}: {exc}")]

    with ThreadPoolExecutor(max_workers=len(ALL_CHECKS)) as pool:
        for name_fn, result in zip(ALL_CHECKS, pool.map(_run, ALL_CHECKS)):
            if progress:
                progress(f"Finished {name_fn[0]}")
            findings.extend(result)

    score, grade, cats = compute_score(findings)
    return ScanResult(target=target, domain=ctx.domain, started=started, duration_s=time.monotonic() - t0,
                      score=score, grade=grade, findings=findings, category_penalties=cats)
