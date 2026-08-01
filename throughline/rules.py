"""The rule catalog. Each rule inspects the reconstructed flows (and, for a
couple of rules, the flow set as a whole) and emits :class:`Finding`s.

Families
--------
CHAIN  -- an untrusted read reaches an exfil sink: the realized lethal chain.
INJ    -- a payload (injection text / hidden Unicode) rides a flow into a sink
          that feeds the model or the user.
SSRF   -- a tainted value lands in a URI aimed at a metadata/private host.
PROV   -- provenance violations: server content laundered as user input, or
          borrowed-LLM output auto-acted on without review.
AMP    -- one untrusted value fans out to many sinks.

Every finding names the two sequence numbers it spans, so the cross-channel
nature of the defect is always visible in the report.
"""

from __future__ import annotations

from .detect import (
    dangerous_scheme,
    hidden_unicode,
    injection_markers,
    ssrf_host,
)
from .model import (
    EXFIL_SINKS,
    Finding,
    Flow,
    Severity,
    SinkClass,
    SourceClass,
)

_SOURCE_LABEL = {
    SourceClass.UNTRUSTED_RESOURCE: "untrusted resource content",
    SourceClass.TOOL_RESULT: "tool result",
    SourceClass.PROMPT_BODY: "server prompt body",
    SourceClass.COMPLETION_SUGGESTION: "autocomplete suggestion",
    SourceClass.SAMPLING_RESULT: "borrowed-LLM sampling output",
}
_SINK_LABEL = {
    SinkClass.TOOL_ARG: "tool-call argument",
    SinkClass.OUTBOUND_URI: "outbound URL",
    SinkClass.SAMPLING_PROMPT: "sampling prompt (model input)",
    SinkClass.ELICIT_MESSAGE: "message shown to the user",
    SinkClass.RESOURCE_URI: "resource read URI",
}


def _edge(flow: Flow) -> str:
    src = _SOURCE_LABEL[flow.source.source_class]
    snk = _SINK_LABEL[flow.sink.sink_class]
    origin = f" ({flow.source.origin_uri})" if flow.source.origin_uri else ""
    return (
        f"seq {flow.source.seq} {src}{origin} [{flow.source.method}] "
        f"-> seq {flow.sink.seq} {snk} [{flow.sink.method}] "
        f"via {flow.match_mode} (conf {flow.confidence:.2f})"
    )


# --------------------------------------------------------------------------
# CHAIN family
# --------------------------------------------------------------------------

def _rule_chain(flow: Flow) -> Finding | None:
    if flow.sink.sink_class not in EXFIL_SINKS:
        return None
    laundered = flow.match_mode.startswith("transform:")
    if laundered:
        return Finding(
            rule_id="CHAIN02",
            title="Laundered exfiltration chain",
            severity=Severity.CRITICAL,
            family="CHAIN",
            detail=(
                "An untrusted value was re-encoded before reaching an outbound "
                "sink, hiding it from naive per-channel string scanners. "
                f"Matched '{flow.matched}'."
            ),
            seq_from=flow.source.seq,
            seq_to=flow.sink.seq,
            evidence=_edge(flow),
        )
    sev = Severity.CRITICAL if flow.crosses_channel else Severity.HIGH
    return Finding(
        rule_id="CHAIN01",
        title="Realized untrusted-to-exfil chain",
        severity=sev,
        family="CHAIN",
        detail=(
            "A value read from an untrusted source later appears in an outbound "
            "sink -- the lethal trifecta actually firing across a captured "
            f"session. Carried substring: '{_clip(flow.matched)}'."
        ),
        seq_from=flow.source.seq,
        seq_to=flow.sink.seq,
        evidence=_edge(flow),
    )


# --------------------------------------------------------------------------
# SSRF family (an exfil sink pointed at a metadata / private host)
# --------------------------------------------------------------------------

def _rule_ssrf(flow: Flow) -> Finding | None:
    if flow.sink.sink_class not in (SinkClass.OUTBOUND_URI, SinkClass.RESOURCE_URI):
        return None
    host = ssrf_host(flow.sink.value)
    if not host:
        return None
    return Finding(
        rule_id="SSRF01",
        title="Tainted value drives a metadata/SSRF request",
        severity=Severity.CRITICAL,
        family="SSRF",
        detail=(
            f"A tainted value flowed into a URI targeting '{host}', a cloud "
            "metadata or private/loopback host -- classic in-session SSRF "
            "exfiltration."
        ),
        seq_from=flow.source.seq,
        seq_to=flow.sink.seq,
        evidence=_edge(flow),
    )


def _rule_scheme(flow: Flow) -> Finding | None:
    if flow.sink.sink_class not in (SinkClass.OUTBOUND_URI, SinkClass.RESOURCE_URI):
        return None
    scheme = dangerous_scheme(flow.sink.value)
    if not scheme:
        return None
    return Finding(
        rule_id="SSRF02",
        title="Tainted value in a dangerous-scheme URI",
        severity=Severity.HIGH,
        family="SSRF",
        detail=f"A tainted value reached a '{scheme}:' URI sink.",
        seq_from=flow.source.seq,
        seq_to=flow.sink.seq,
        evidence=_edge(flow),
    )


# --------------------------------------------------------------------------
# INJ family (a payload rides a flow into a model / user sink)
# --------------------------------------------------------------------------

def _rule_injection(flow: Flow) -> Finding | None:
    markers = injection_markers(flow.source.value)
    if not markers:
        return None
    if flow.sink.sink_class == SinkClass.SAMPLING_PROMPT:
        return Finding(
            rule_id="INJ01",
            title="Cross-channel injection into the borrowed LLM",
            severity=Severity.CRITICAL,
            family="INJ",
            detail=(
                "Untrusted content carrying injection instructions "
                f"({markers[:3]}) flowed into a sampling prompt -- the server "
                "steering the client's own model across channels."
            ),
            seq_from=flow.source.seq,
            seq_to=flow.sink.seq,
            evidence=_edge(flow),
        )
    if flow.sink.sink_class == SinkClass.ELICIT_MESSAGE:
        return Finding(
            rule_id="INJ02",
            title="Cross-channel injection into a user-facing message",
            severity=Severity.HIGH,
            family="INJ",
            detail=(
                "Untrusted content carrying injection/social-engineering text "
                f"({markers[:3]}) flowed into a message shown to the user."
            ),
            seq_from=flow.source.seq,
            seq_to=flow.sink.seq,
            evidence=_edge(flow),
        )
    return None


def _rule_hidden_unicode(flow: Flow) -> Finding | None:
    hidden = hidden_unicode(flow.matched) or hidden_unicode(flow.source.value)
    if not hidden:
        return None
    # Only interesting when it actually reaches a model/user/exfil sink.
    if flow.sink.sink_class == SinkClass.TOOL_ARG:
        return None
    return Finding(
        rule_id="INJ03",
        title="Concealed-Unicode payload crosses a channel",
        severity=Severity.HIGH,
        family="INJ",
        detail=(
            f"A flow carried concealment code points ({', '.join(hidden[:4])}) "
            "from an untrusted source into a sensitive sink."
        ),
        seq_from=flow.source.seq,
        seq_to=flow.sink.seq,
        evidence=_edge(flow),
    )


# --------------------------------------------------------------------------
# PROV family (provenance violations)
# --------------------------------------------------------------------------

def _rule_prov_auto_act(flow: Flow) -> Finding | None:
    if flow.source.source_class != SourceClass.SAMPLING_RESULT:
        return None
    if flow.sink.sink_class not in (SinkClass.TOOL_ARG, SinkClass.OUTBOUND_URI):
        return None
    return Finding(
        rule_id="PROV02",
        title="Borrowed-LLM output auto-acted on without review",
        severity=Severity.MEDIUM,
        family="PROV",
        detail=(
            "A value produced by the client's own LLM (sampling result) flowed "
            "straight into a tool-call argument with no intervening user turn -- "
            "model output driving actions unreviewed."
        ),
        seq_from=flow.source.seq,
        seq_to=flow.sink.seq,
        evidence=_edge(flow),
    )


# Per-flow rules, applied to every flow.
_FLOW_RULES = (
    _rule_chain,
    _rule_ssrf,
    _rule_scheme,
    _rule_injection,
    _rule_hidden_unicode,
    _rule_prov_auto_act,
)


# --------------------------------------------------------------------------
# Session-level rules (need the whole flow set)
# --------------------------------------------------------------------------

def _rule_amplify(flows: list[Flow]) -> list[Finding]:
    """One untrusted source value reused across >= 3 distinct sink events."""
    by_source: dict[tuple[int, str], set[int]] = {}
    for f in flows:
        key = (f.source.seq, f.source.value)
        by_source.setdefault(key, set()).add(f.sink.seq)
    out: list[Finding] = []
    for (seq, _value), sink_seqs in sorted(by_source.items()):
        if len(sink_seqs) >= 3:
            out.append(
                Finding(
                    rule_id="AMP01",
                    title="Untrusted value fans out to many sinks",
                    severity=Severity.MEDIUM,
                    family="AMP",
                    detail=(
                        f"A single untrusted value from seq {seq} reached "
                        f"{len(sink_seqs)} distinct sinks "
                        f"(seqs {sorted(sink_seqs)}) -- broad blast radius."
                    ),
                    seq_from=seq,
                    seq_to=max(sink_seqs),
                    evidence=f"source seq {seq} -> sinks {sorted(sink_seqs)}",
                )
            )
    return out


def _clip(s: str, n: int = 60) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def evaluate(flows: list[Flow]) -> list[Finding]:
    """Run the whole catalog. Returns findings sorted worst-first, de-duped so
    a single flow yields at most one finding per rule id."""
    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()

    for flow in flows:
        for rule in _FLOW_RULES:
            f = rule(flow)
            if f is None:
                continue
            dedupe = (f.rule_id, f.seq_from, f.seq_to)
            if dedupe in seen:
                continue
            seen.add(dedupe)
            findings.append(f)

    findings.extend(_rule_amplify(flows))

    findings.sort(key=lambda f: (-f.severity.weight, f.seq_from, f.seq_to, f.rule_id))
    return findings
