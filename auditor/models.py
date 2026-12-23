"""Core data models for atlas-host-auditor posture checks and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_STATUSES = ("PASS", "WARN", "FAIL", "SKIP")
VALID_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class CheckResult:
    """Single posture check outcome."""

    check_id: str
    category: str
    title: str
    status: str
    severity: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {self.status!r}")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditReport:
    """Collection of posture check results and report metadata."""

    host: str
    generated_at: str
    mode: str
    redaction_applied: bool
    results: list[CheckResult]
    tool_version: str = "0.1.0"

    @property
    def summary_counts(self) -> dict[str, int]:
        counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0, "TOTAL": len(self.results)}
        for item in self.results:
            counts[item.status] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": "atlas-host-auditor",
            "tool_version": self.tool_version,
            "host": self.host,
            "generated_at": self.generated_at,
            "mode": self.mode,
            "redaction_applied": self.redaction_applied,
            "summary": self.summary_counts,
            "results": [r.to_dict() for r in self.results],
        }
