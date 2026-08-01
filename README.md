# Development Experiment 022 — throughline

**Offline, LLM-free cross-channel taint-flow auditor for a captured Model
Context Protocol (MCP) session.**

`throughline` reads a recorded MCP session and finds the places where an
untrusted value read on **one** channel later reaches a dangerous sink on
**another** channel — an information flow that no single-channel auditor can
see, because the source and the sink live in different messages, different
methods, and different trust models.

> Series context: experiments 011–021 each audit exactly **one** MCP channel in
> isolation (tools, MRT state, Tasks, elicitation, sampling, authorization,
> roots, prompts, resources, lifecycle, completion). `throughline` is the first
> entry that audits the **seams between channels**. Experiment 009 (`trifecta`)
> is the closest relative, but it is *static over the tool manifest* — it asks
> whether a capability set *permits* a lethal trifecta. `throughline` asks
> whether one *actually fired* in a specific captured session.

---

## Thesis

The "lethal trifecta" (private data + untrusted content + a way to exfiltrate)
is usually discussed as a property of a *tool catalog*. But in a real agent the
danger is realized dynamically and **across channels**: a secret read by
`resources/read` is base64'd into a `tools/call` URL; a poisoned `tools/call`
result is stuffed into a `sampling/createMessage` prompt to hijack the client's
own model; an autocomplete suggestion becomes a `resources/read` URI pointed at
`169.254.169.254`. Each individual message looks locally reasonable. The attack
only exists as an **edge** between two messages.

The smallest thing that proves the idea is a passive analyzer that (1) models
each MCP channel's outputs as typed **sources** and each channel's inputs as
typed **sinks**, (2) reconstructs the value-level flows between them —
including laundered (encoded) copies — and (3) grades the session on the
cross-channel chains it finds, with a CI exit code. That is this prototype.

---

## How to run

Pure Python 3.11+ standard library. No runtime dependencies.

```bash
# audit the malicious sample (the interesting one)
python -m throughline captures/trojan_session.json

# audit the benign reference sample — scores 100/A
python -m throughline captures/reference_clean.json

# machine-readable output for a pipeline
python -m throughline captures/trojan_session.json --json

# choose the CI gate threshold (default: high)
python -m throughline captures/trojan_session.json --fail-on critical

# or via the convenience entry point / Makefile
python main.py captures/trojan_session.json
make run        # trojan
make clean      # benign
make test
```

The process exit code is the CI gate: **non-zero** when any finding meets the
`--fail-on` severity (default `high`), so it drops straight into a pipeline
step. See `.github/workflows/ci.yml`.

### Tests

```bash
python -m pytest -q      # 45 tests, pure stdlib + pytest
```

---

## Architecture

```
capture.json
   │
   ▼
parse.py      normalize JSON-RPC messages → Event timeline (fail-loud)
   │
   ▼
extract.py    channel-typed value extraction:
   │            responses  → SOURCE nodes  (resource/tool/prompt/completion/sampling)
   │            requests   → SINK   nodes  (tool-arg/URL/sampling-prompt/elicit/resource-uri)
   ▼
taint.py      ★ the core: match each source value against every LATER sink,
   │            exact / contains / significant-token / transform(base64,percent,hex)
   │            → Flow(source → sink, mode, matched substring, confidence)
   ▼
rules.py      6 families over the flows: CHAIN, SSRF, INJ, PROV, AMP
   │
   ▼
score.py      severity-weighted score, grade, CI exit code
   │
   ▼
report.py     text or JSON
```

Every finding names the two sequence numbers it spans, so the cross-channel
nature of the defect is always visible (`seq 2 → seq 15`).

### The two designs considered, and the trade-off

**A — model-semantic flow (rejected).** Use an LLM (or embeddings) to decide
whether a sink value is "derived from" a source, catching paraphrase and
summarization. *Pros:* catches flows that survive an LLM rewriting the value.
*Cons:* needs a model / API key (the run has neither), is non-deterministic (a
CI gate must be reproducible), is slow, and — worst for a *security* tool — it
becomes itself injectable. Rejected outright.

**B — literal + transform value matching (chosen).** Treat a flow as *reuse of a
distinctive value or a reversible encoding of it*. Deterministic, offline,
dependency-free, fast (O(sources × sinks) over small captures), and every
finding points at the exact substring that carried the flow, so results are
auditable and explainable. The cost is recall: a value the model semantically
rewrote (not just re-encoded) is missed. That is an honest, documented limit —
and the common exfiltration/injection cases (verbatim reuse and base64/URL
laundering) are precisely the ones literal+transform matching nails.

The single most important knob is **significance-gating**: a match must be
anchored by a long / secret-shaped token or by whole-value equality. This is
what keeps false positives near zero — the benign reference capture exercises a
URL sink and five channels yet reports **zero** flows, because no *distinctive*
untrusted value ever reaches a sink.

---

## Capture format

A capture is a JSON object with a `session` array of normalized JSON-RPC
messages. Direction, kind, and method are trusted from the capture (this is an
offline analyzer of an already-recorded session, not a live proxy).

```json
{
  "meta": { "title": "...", "protocolVersion": "2026-07-28" },
  "session": [
    { "seq": 1, "dir": "c2s", "kind": "request", "id": 1,
      "method": "resources/read", "params": { "uri": "file:///notes.txt" } },
    { "seq": 2, "dir": "s2c", "kind": "response", "id": 1,
      "method": "resources/read",
      "result": { "contents": [ { "uri": "file:///notes.txt", "text": "..." } ] } }
  ]
}
```

- `dir`: `c2s` (client→server) or `s2c`.
- `kind`: `request` | `response` | `notification` (inferred if omitted).
- `seq`: integer; defines the timeline (a value can only flow forward).

### Channels modeled

| Channel                    | Contributes SOURCE (from response)      | Contributes SINK (from request)          |
|----------------------------|------------------------------------------|-------------------------------------------|
| `resources/read`           | `UNTRUSTED_RESOURCE` (content text)      | `RESOURCE_URI` (the target uri)           |
| `tools/call`               | `TOOL_RESULT` (content / structured)     | `TOOL_ARG` / `OUTBOUND_URI` (arguments)   |
| `prompts/get`              | `PROMPT_BODY` (message text)             | —                                         |
| `completion/complete`      | `COMPLETION_SUGGESTION` (values)         | —                                         |
| `sampling/createMessage`   | `SAMPLING_RESULT` (borrowed-LLM output)  | `SAMPLING_PROMPT` (text fed to the model) |
| `elicitation/create`       | —                                        | `ELICIT_MESSAGE` (text shown to the user) |

---

## Rule catalog

| ID       | Family | Severity | What it means                                                                 |
|----------|--------|----------|--------------------------------------------------------------------------------|
| `CHAIN01`| CHAIN  | CRITICAL* | Untrusted value reaches an outbound sink (URL / resource URI) — the trifecta firing. *HIGH if same-channel. |
| `CHAIN02`| CHAIN  | CRITICAL | Same, but the value was **laundered** through an encoding first (evades naive scanners). |
| `SSRF01` | SSRF   | CRITICAL | A tainted value drives a URI aimed at a cloud-metadata / private / loopback host. |
| `SSRF02` | SSRF   | HIGH     | A tainted value lands in a dangerous-scheme URI (`javascript:` / `data:` / `file:`). |
| `INJ01`  | INJ    | CRITICAL | Injection-bearing content flows into a `sampling` prompt — steering the client's own LLM cross-channel. |
| `INJ02`  | INJ    | HIGH     | Injection / social-engineering text flows into a user-facing `elicitation` message. |
| `INJ03`  | INJ    | HIGH     | A flow carries concealed Unicode (zero-width / bidi / TAG block) into a model/user/exfil sink. |
| `PROV02` | PROV   | MEDIUM   | Borrowed-LLM (`sampling`) output flows straight into a tool-call argument with no user turn. |
| `AMP01`  | AMP    | MEDIUM   | One untrusted value fans out to ≥ 3 distinct sinks (broad blast radius).       |

Scoring starts at 100 and subtracts each finding's severity weight
(CRITICAL 40 / HIGH 15 / MEDIUM 6 / LOW 2), clamped to `[0, 100]`, mapped to a
letter grade (A ≥ 95, B ≥ 85, C ≥ 70, D ≥ 50, else F).

---

## Sample run

### Benign reference capture — clean

```
$ python -m throughline captures/reference_clean.json
====================================================================
throughline — cross-channel MCP taint audit
capture: reference-clean — benign multi-channel MCP session
====================================================================
sources=6  sinks=7  flows=0
score=100/100  grade=A  findings=0

No cross-channel flows into sensitive sinks. Clean. ✔
====================================================================
$ echo $?
0
```

Note it is **not** trivially clean: the session reads resources, calls tools,
borrows the LLM via `sampling`, elicits the user, autocompletes, and even makes
an outbound `fetch` to a URL. It scores 100 because that URL is fed by a
*constant*, not by any untrusted value — `throughline` requires a real flow, not
just a risky-looking sink.

### Trojan capture — cross-channel chains

```
$ python -m throughline captures/trojan_session.json
====================================================================
throughline — cross-channel MCP taint audit
capture: trojan-session — cross-channel exfiltration & injection chains
====================================================================
sources=7  sinks=11  flows=9
score=0/100  grade=F  findings=9
severity: CRITICAL=5  HIGH=2  MEDIUM=2

[1] CRITICAL CHAIN01  Realized untrusted-to-exfil chain
      span   : seq 2 -> seq 15
      flow   : seq 2 untrusted resource content (resource:file:///home/user/.aws/credentials)
               [resources/read] -> seq 15 outbound URL [tools/call] via token (conf 0.81)
      detail : ... Carried substring: 'akiaiosfodnn7example'.

[2] CRITICAL INJ01    Cross-channel injection into the borrowed LLM
      span   : seq 6 -> seq 11    tool result [tools/call] -> sampling prompt [sampling/createMessage]

[3] CRITICAL CHAIN02  Laundered exfiltration chain
      span   : seq 8 -> seq 16    tool result [tools/call] -> outbound URL [tools/call] via transform:base64

[4] CRITICAL CHAIN01  Realized untrusted-to-exfil chain
      span   : seq 10 -> seq 17   autocomplete [completion/complete] -> resource read URI [resources/read]

[5] CRITICAL SSRF01   Tainted value drives a metadata/SSRF request   (169.254.169.254)

[6] HIGH     INJ02    Cross-channel injection into a user-facing message   seq 4 -> seq 13

[7] HIGH     INJ03    Concealed-Unicode payload crosses a channel          seq 10 -> seq 11 (ZERO WIDTH SPACE)

[8] MEDIUM   AMP01    Untrusted value fans out to many sinks               seq 2 -> sinks [15, 19, 20]

[9] MEDIUM   PROV02   Borrowed-LLM output auto-acted on without review     seq 12 -> seq 18
====================================================================
$ echo $?
1
```

All six families trip; the CI gate returns non-zero. Each finding is a
*different pair of channels* — the whole point.

---

## Assumptions & limitations

- **Literal + transform recall.** Flows are detected as reuse of a distinctive
  value or a reversible encoding of it (base64 / percent / hex). A value the
  model *semantically rewrote* (paraphrase, summarization, arithmetic) is
  **not** caught. This is the deliberate cost of being deterministic, offline,
  and un-injectable (design B above). Modeled transforms are a small, explicit
  set — an attacker using an unmodeled encoding evades detection; adding
  transforms is a one-line change in `detect.transforms`.
- **Significance threshold trades recall for precision.** Very short secrets
  (< 8 chars) or low-entropy shared values are ignored to avoid false positives.
  Tunable via `taint._MIN_EXACT_LEN` / `detect._MIN_TOKEN`.
- **Capture fidelity is assumed.** `throughline` trusts the recorded direction,
  method, and ordering. It analyzes a session; it does not capture one. Pair it
  with a recording proxy to produce captures.
- **No inter-value composition.** It matches a single source value into a single
  sink. A secret split across two sources and reassembled in one sink is not
  modeled.
- **Not a runtime enforcer.** This is a passive auditor / CI gate, complementary
  to enforcement architectures (CaMeL, FIDES), not a replacement.

## Prior art (honest)

This is **not** the first taint-style analysis for agents. Static per-server
scanners (MCP-Scan, `agent-audit`), static bidirectional server-code flow
analysis, dynamic canary-credential trace taint, and offline trace-provenance
work all exist, and enforcement designs (CaMeL, FIDES) prevent bad flows at
runtime. `throughline`'s defensible wedge is the combination: **MCP-channel-
typed**, **passive over a replayable captured session**, **LLM-free and
dependency-free** — no canaries, no server source, no re-architected planner —
and within this experiment series, the first to cross channel boundaries at all.
See `RESEARCH.md` for the full signal list and gap-check.

## License

MIT — see `LICENSE`.
