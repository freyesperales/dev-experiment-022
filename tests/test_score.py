"""Tests for scoring and the CI gate."""

from __future__ import annotations

from throughline.model import Finding, Severity
from throughline.score import gate_exit_code, score_findings


def _f(sev):
    return Finding(rule_id="X", title="t", severity=sev, detail="d",
                   seq_from=1, seq_to=2, evidence="e", family="F")


def test_clean_scores_100_a():
    s = score_findings([])
    assert s.value == 100
    assert s.grade == "A"


def test_critical_drops_score():
    s = score_findings([_f(Severity.CRITICAL)])
    assert s.value == 60
    assert s.worst == Severity.CRITICAL


def test_score_clamped_at_zero():
    s = score_findings([_f(Severity.CRITICAL)] * 10)
    assert s.value == 0
    assert s.grade == "F"


def test_gate_fails_on_high_by_default():
    assert gate_exit_code([_f(Severity.HIGH)]) == 1
    assert gate_exit_code([_f(Severity.MEDIUM)]) == 0


def test_gate_threshold_is_configurable():
    assert gate_exit_code([_f(Severity.MEDIUM)], fail_on=Severity.MEDIUM) == 1
    assert gate_exit_code([_f(Severity.LOW)], fail_on=Severity.MEDIUM) == 0


def test_by_severity_counts():
    s = score_findings([_f(Severity.CRITICAL), _f(Severity.HIGH), _f(Severity.HIGH)])
    assert s.by_severity == {"CRITICAL": 1, "HIGH": 2}
