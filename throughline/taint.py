"""The taint engine -- throughline's core contribution.

Given the source nodes (values that entered the session from an untrusted
origin) and the sink nodes (places a value would cause harm), reconstruct the
:class:`Flow`s: source values that reappear inside a *later* sink, possibly
after being laundered through an encoding transform.

Design choices, and why:

* **Time-ordered.** A flow only exists source-before-sink (``sink.seq >
  source.seq``). A value cannot flow backwards in a recorded session.

* **Significance-gated.** Coincidental shared words ("the", "error") must not
  manufacture flows. We only accept a match anchored by a *significant* token
  (long / secret-shaped) or by whole-value equality. This is the single most
  important knob for keeping false positives near zero, and it is tunable.

* **Transform-aware.** Real exfiltration base64s or percent-encodes the secret
  before putting it on the wire. We enumerate a small set of reversible
  transforms of each source and match those too, so laundering *raises*
  suspicion instead of hiding the flow.

* **Best-match-per-pair.** For any (source, sink) pair we keep only the single
  strongest match, so one embedded secret is one flow, not fifty.

The engine is deterministic and offline: same capture in, same flows out.
"""

from __future__ import annotations

from .detect import normalize, significant_tokens, transforms
from .model import Flow, Node

# A match must clear this confidence floor to count as a flow.
_MIN_CONFIDENCE = 0.55
# Whole-value equality is trusted down to this length; below it, a value is too
# short to be distinctive on its own and needs token/transform evidence.
_MIN_EXACT_LEN = 8


def _best_match(source: Node, sink: Node) -> Flow | None:
    """Return the strongest flow from ``source`` into ``sink``, or ``None``."""
    s_norm = normalize(source.value)
    k_norm = normalize(sink.value)
    if not s_norm or not k_norm:
        return None

    candidates: list[tuple[float, str, str]] = []  # (confidence, mode, matched)

    # 1) Exact whole-value reuse -- strongest signal.
    if len(s_norm) >= _MIN_EXACT_LEN and s_norm == k_norm:
        candidates.append((1.0, "exact", source.value.strip()))

    # 2) Whole source embedded verbatim in a larger sink value.
    if len(s_norm) >= _MIN_EXACT_LEN and s_norm in k_norm:
        candidates.append((0.9, "contains", source.value.strip()))

    # 3) Sink value embedded in the source (a fragment was extracted out).
    if len(k_norm) >= _MIN_EXACT_LEN and k_norm in s_norm:
        candidates.append((0.72, "contains", sink.value.strip()))

    # 4) A significant token of the source appears in the sink. This catches a
    #    secret embedded among other text on either side.
    for tok in significant_tokens(source.value):
        if tok and tok in k_norm:
            conf = min(0.85, 0.5 + len(tok) / 64.0)
            candidates.append((conf, "token", tok))
            break  # tokens are longest-first; first hit is the strongest

    # 5) Laundered reuse: a transform of the source appears in the sink.
    for name, transformed in transforms(source.value):
        t_norm = normalize(transformed)
        if len(t_norm) < _MIN_EXACT_LEN:
            continue
        if t_norm in k_norm or k_norm in t_norm:
            candidates.append((0.8, f"transform:{name}", transformed[:80]))
            break

    if not candidates:
        return None
    conf, mode, matched = max(candidates, key=lambda c: c[0])
    if conf < _MIN_CONFIDENCE:
        return None
    return Flow(source=source, sink=sink, match_mode=mode, matched=matched, confidence=conf)


def build_flows(sources: list[Node], sinks: list[Node]) -> list[Flow]:
    """Reconstruct every significant source->sink flow in the session.

    O(|sources| x |sinks|) with cheap per-pair work; captures are small
    (hundreds of messages) so this is comfortably fast and, crucially,
    explainable -- every flow points at the exact substring that carried it.
    """
    flows: list[Flow] = []
    for source in sources:
        for sink in sinks:
            if sink.seq <= source.seq:
                continue  # a value cannot flow backwards in time
            if source.value.strip() == "" or sink.value.strip() == "":
                continue
            flow = _best_match(source, sink)
            if flow is not None:
                flows.append(flow)
    # Stable, useful ordering for the report: strongest / earliest first.
    flows.sort(key=lambda f: (-f.confidence, f.source.seq, f.sink.seq))
    return flows
