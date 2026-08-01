"""throughline — offline, LLM-free cross-channel taint-flow auditor for
captured Model Context Protocol (MCP) sessions.

Public API::

    from throughline import audit_text
    result = audit_text(open("capture.json").read())
    print(result.score.value, result.score.grade)
    for finding in result.findings:
        print(finding.rule_id, finding.severity.label)
"""

from __future__ import annotations

from .audit import audit_text
from .model import Finding, Flow, Severity
from .parse import CaptureError
from .report import AuditResult, render_json, render_text
from .score import Score, gate_exit_code, score_findings

__all__ = [
    "audit_text",
    "AuditResult",
    "Finding",
    "Flow",
    "Severity",
    "Score",
    "CaptureError",
    "render_json",
    "render_text",
    "score_findings",
    "gate_exit_code",
]

__version__ = "0.1.0"
