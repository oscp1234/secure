"""Core data model shared by every check."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

# Points deducted from 100 for each failed finding, by severity.
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# status: "fail" (problem found), "warn" (weakness), "pass" (good), "info", "error" (check could not run)
STATUSES = {"fail", "warn", "pass", "info", "error"}


@dataclass
class Finding:
    id: str
    category: str
    title: str
    status: str
    severity: str = "info"
    detail: str = ""
    impact: str = ""          # plain-language "what this means for your business"
    fix: str = ""             # step-by-step fix guidance
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status!r}")
        if self.severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"bad severity {self.severity!r}")
        # Informational / errored checks never carry a severity.
        if self.status in {"info", "error"}:
            self.severity = "info"

    @property
    def penalty(self) -> int:
        if self.status in {"fail", "warn"}:
            return SEVERITY_WEIGHTS[self.severity]
        return 0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["penalty"] = self.penalty
        return d


def passed(id: str, category: str, title: str, detail: str = "", **evidence: Any) -> Finding:
    return Finding(id=id, category=category, title=title, status="pass", detail=detail, evidence=evidence)


def info(id: str, category: str, title: str, detail: str = "", **evidence: Any) -> Finding:
    return Finding(id=id, category=category, title=title, status="info", detail=detail, evidence=evidence)


def error(id: str, category: str, title: str, detail: str = "") -> Finding:
    return Finding(id=id, category=category, title=title, status="error", detail=detail)
