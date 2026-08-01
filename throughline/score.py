"""Severity-weighted scoring, letter grade, and CI gate decision.

Mirrors the scoring contract the rest of this experiment series uses so results
are comparable: start at 100, subtract each finding's severity weight, clamp to
[0, 100], map to a letter grade, and derive an exit code from a configurable
gate.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Finding, Severity

_GRADE_BANDS = [
    (95, "A"),
    (85, "B"),
    (70, "C"),
    (50, "D"),
    (0, "F"),
]


@dataclass(frozen=True)
class Score:
    value: int
    grade: str
    total_findings: int
    by_severity: dict[str, int]
    worst: Severity | None

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.value,
            "grade": self.grade,
            "total_findings": self.total_findings,
            "by_severity": self.by_severity,
            "worst": self.worst.label if self.worst else None,
        }


def score_findings(findings: list[Finding]) -> Score:
    penalty = sum(f.severity.weight for f in findings)
    value = max(0, min(100, 100 - penalty))
    grade = next(g for threshold, g in _GRADE_BANDS if value >= threshold)

    by_sev: dict[str, int] = {}
    worst: Severity | None = None
    for f in findings:
        by_sev[f.severity.label] = by_sev.get(f.severity.label, 0) + 1
        if worst is None or f.severity.weight > worst.weight:
            worst = f.severity
    return Score(
        value=value,
        grade=grade,
        total_findings=len(findings),
        by_severity=by_sev,
        worst=worst,
    )


# Order used by the CI gate threshold comparison.
_GATE_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def gate_exit_code(findings: list[Finding], fail_on: Severity = Severity.HIGH) -> int:
    """Return a nonzero exit code when any finding meets or exceeds ``fail_on``.

    Default gate is HIGH: a build fails on any HIGH or CRITICAL cross-channel
    flow but passes with only MEDIUM/LOW advisories.
    """
    threshold = _GATE_ORDER[fail_on]
    for f in findings:
        if _GATE_ORDER[f.severity] >= threshold:
            return 1
    return 0
