"""Render an audit result as a human-readable text report or as JSON."""

from __future__ import annotations

import json
from dataclasses import dataclass

from .model import Finding, Flow
from .score import Score


@dataclass(frozen=True)
class AuditResult:
    title: str
    findings: list[Finding]
    flows: list[Flow]
    score: Score
    n_sources: int
    n_sinks: int

    def as_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "summary": {
                "sources": self.n_sources,
                "sinks": self.n_sinks,
                "flows": len(self.flows),
                **self.score.as_dict(),
            },
            "findings": [f.as_dict() for f in self.findings],
        }


def render_json(result: AuditResult) -> str:
    return json.dumps(result.as_dict(), indent=2, ensure_ascii=False)


_BAR = "=" * 68


def render_text(result: AuditResult) -> str:
    s = result.score
    lines: list[str] = []
    lines.append(_BAR)
    lines.append(f"throughline — cross-channel MCP taint audit")
    lines.append(f"capture: {result.title}")
    lines.append(_BAR)
    lines.append(
        f"sources={result.n_sources}  sinks={result.n_sinks}  "
        f"flows={len(result.flows)}"
    )
    lines.append(f"score={s.value}/100  grade={s.grade}  findings={s.total_findings}")
    if s.by_severity:
        bits = "  ".join(f"{k}={v}" for k, v in sorted(s.by_severity.items()))
        lines.append(f"severity: {bits}")
    lines.append("")

    if not result.findings:
        lines.append("No cross-channel flows into sensitive sinks. Clean. ✔")
        lines.append(_BAR)
        return "\n".join(lines)

    for i, f in enumerate(result.findings, 1):
        lines.append(f"[{i}] {f.severity.label:8} {f.rule_id}  {f.title}")
        lines.append(f"      family : {f.family}")
        lines.append(f"      span   : seq {f.seq_from} -> seq {f.seq_to}")
        lines.append(f"      flow   : {f.evidence}")
        lines.append(f"      detail : {f.detail}")
        lines.append("")

    lines.append(_BAR)
    return "\n".join(lines)
