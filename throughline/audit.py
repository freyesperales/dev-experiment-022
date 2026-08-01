"""End-to-end orchestration: capture text -> AuditResult.

This is the one function most callers (CLI, tests, other tools) use. It wires
the pipeline together and does no I/O of its own so it is trivial to test.
"""

from __future__ import annotations

from .extract import extract_nodes
from .parse import load_capture
from .report import AuditResult
from .rules import evaluate
from .score import score_findings
from .taint import build_flows


def audit_text(text: str) -> AuditResult:
    """Audit a capture given as a JSON string."""
    meta, events = load_capture(text)
    sources, sinks = extract_nodes(events)
    flows = build_flows(sources, sinks)
    findings = evaluate(flows)
    score = score_findings(findings)
    title = str(meta.get("title") or "(untitled capture)")
    return AuditResult(
        title=title,
        findings=findings,
        flows=flows,
        score=score,
        n_sources=len(sources),
        n_sinks=len(sinks),
    )
