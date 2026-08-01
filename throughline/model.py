"""Core data model for throughline.

throughline audits a *captured* MCP session for cross-channel information
flows: cases where an untrusted value read from one channel (a resource, a
tool result, a prompt body, an autocomplete suggestion, borrowed-LLM sampling
output) later reaches a dangerous sink in *another* channel (a tool-call
argument, an outbound URL, a sampling prompt, a message shown to the user).

Every prior auditor in this series inspects a single channel in isolation.
throughline is deliberately the opposite: it only cares about the *edges*
between channels. The types below describe that edge graph.

All types are plain, hashable-where-useful dataclasses with explicit fields so
the taint engine, rules, and report layers never guess at shapes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(Enum):
    """Ordered severity levels. Higher ``weight`` == worse."""

    CRITICAL = ("CRITICAL", 40)
    HIGH = ("HIGH", 15)
    MEDIUM = ("MEDIUM", 6)
    LOW = ("LOW", 2)
    INFO = ("INFO", 0)

    def __init__(self, label: str, weight: int) -> None:
        self.label = label
        self.weight = weight

    def __lt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.weight < other.weight


class SourceClass(Enum):
    """Where a value entered the session from. All are server/external origin,
    i.e. *not* authored by the trusted user or host application."""

    UNTRUSTED_RESOURCE = "untrusted-resource"      # resources/read result content
    TOOL_RESULT = "tool-result"                    # tools/call result content
    PROMPT_BODY = "prompt-body"                     # prompts/get message content
    COMPLETION_SUGGESTION = "completion-suggestion"  # completion/complete values
    SAMPLING_RESULT = "sampling-result"            # sampling/createMessage result (borrowed LLM output)


class SinkClass(Enum):
    """Where a value can cause harm if a tainted value reaches it."""

    TOOL_ARG = "tool-arg"                # generic tool-call argument
    OUTBOUND_URI = "outbound-uri"        # a URL/URI-valued argument (exfil/SSRF)
    SAMPLING_PROMPT = "sampling-prompt"  # text fed into the borrowed LLM (injection)
    ELICIT_MESSAGE = "elicit-message"    # message shown to the human (phishing/UI injection)
    RESOURCE_URI = "resource-uri"        # a resources/read target URI (SSRF/exfil)


# The trifecta leg a source/sink participates in (see experiment-009).
# A realized chain that touches an untrusted read AND an exfil sink is the
# lethal pattern this tool exists to surface.
UNTRUSTED_SOURCES = frozenset(SourceClass)  # every modeled source is externally controlled
EXFIL_SINKS = frozenset({SinkClass.OUTBOUND_URI, SinkClass.RESOURCE_URI})
MODEL_SINKS = frozenset({SinkClass.SAMPLING_PROMPT})
HUMAN_SINKS = frozenset({SinkClass.ELICIT_MESSAGE})


@dataclass(frozen=True)
class Event:
    """One JSON-RPC message from the capture, normalized."""

    seq: int
    direction: str            # "c2s" (client->server) or "s2c"
    kind: str                 # "request" | "response" | "notification"
    method: Optional[str]     # e.g. "resources/read"; None for bare responses
    msg_id: Optional[Any]     # JSON-RPC id (correlates request/response)
    params: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Node:
    """A single string value pulled from an event, tagged as a source and/or
    a sink. ``path`` is a human-readable JSON path for the report."""

    seq: int
    value: str
    path: str                       # e.g. "result.contents[0].text"
    key: Optional[str]              # last path segment / argument name, if any
    source_class: Optional[SourceClass] = None
    sink_class: Optional[SinkClass] = None
    origin_uri: Optional[str] = None   # resource/tool label the value came from
    method: Optional[str] = None

    @property
    def is_source(self) -> bool:
        return self.source_class is not None

    @property
    def is_sink(self) -> bool:
        return self.sink_class is not None


@dataclass(frozen=True)
class Flow:
    """A realized information flow: ``source`` (earlier) reused inside
    ``sink`` (later). This is the fundamental unit throughline reasons over."""

    source: Node
    sink: Node
    match_mode: str          # "exact" | "contains" | "token" | "transform:<name>"
    matched: str             # the concrete substring that carried the flow
    confidence: float        # 0..1

    @property
    def crosses_channel(self) -> bool:
        """True when the source and sink came from different MCP methods."""
        return (self.source.method or "") != (self.sink.method or "")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    detail: str
    seq_from: int
    seq_to: int
    evidence: str
    family: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "family": self.family,
            "detail": self.detail,
            "seq_from": self.seq_from,
            "seq_to": self.seq_to,
            "evidence": self.evidence,
        }
