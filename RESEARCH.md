# RESEARCH.md — Development Experiment 022 (`throughline`)

*Frontier sweep — 2026-08-01.*

**Thesis under investigation.** Untrusted data read on one MCP channel (a
resource, a tool result, a prompt template, an autocomplete suggestion, or
borrowed-LLM `sampling` output) later flows into a dangerous sink on a
**different** channel (a tool-call argument, an outbound URL, a `sampling`
prompt fed back to the model, or a message shown to the user). Shipping MCP
security tooling audits each channel *in isolation* and therefore cannot see
these cross-channel exfiltration / injection **chains**.

> **Honesty note on sources.** The well-known anchors below (Simon Willison,
> Unit 42, Invariant Labs, modelcontextprotocol.io, Microsoft FIDES) are real
> and stable. The arXiv identifiers were surfaced by an automated web sweep and
> were **not individually re-verified**; treat the exact IDs as approximate
> pointers to the described work, not as citations to paste unchecked.

## MCP spec & ecosystem

- **MCP Specification 2026-07-28 (current)** — https://modelcontextprotocol.io/specification/2026-07-28 — The current revision went stateless and hardened transport/authz, but nothing tracks *data provenance* once content is inside the model context — exactly the gap this thesis targets.
- **The lethal trifecta for AI agents** — Simon Willison, 2025-06-16 — https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ — The canonical framing (private data + untrusted content + external comms). Crucially it is a *capability-set* argument: it says a trifecta **exists**, not whether an actual source→sink chain **fired** in a given session.
- **MCP Sampling attack vectors** — Unit 42 / Palo Alto Networks — https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/ — Evidences the "borrowed-LLM sampling" channel: a malicious server's `sampling` request can exfiltrate context or inject instructions — a channel most scanners ignore.
- **Introducing MCP-Scan** — Invariant Labs — https://invariantlabs.ai/blog/introducing-mcp-scan — The reference MCP scanner; organized around *per-tool* trust boundaries / tool-pinning / tool-poisoning — i.e. it audits manifests & descriptions per server, confirming the per-channel isolation gap.
- **MCP Tool Poisoning Attacks** — Invariant Labs — https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks — Origin of tool-poisoning / rug-pull: a poisoned description is a *source* that later steers a *different* tool's call — a cross-channel chain treated as a single-tool issue.

## Prompt-injection & MCP data-flow research

- **Unsafe by Flow: Bidirectional Data-Flow Risks in the MCP Ecosystem** (arXiv, 2026) — closest *static* prior art: bidirectional data-flow over MCP **server source code**, reporting many real vuln paths — but static analysis of implementations, not a captured live session across channels.
- **Cross-Boundary Data Propagation in Multi-Server MCP Agents** (arXiv, 2026) — closest *dynamic* prior art: canary-based taint tracking over real execution traces measuring credential propagation across servers — strong overlap, but scoped to credential canaries rather than a general channel-typed source/sink taxonomy.
- **Beyond the Protocol: Attack Vectors in the MCP Ecosystem** — https://arxiv.org/abs/2506.02040 — Foundational taxonomy of the MCP attack surface (resources, tools, prompts, sampling); useful for enumerating the five channels the thesis names.
- **Indirect Prompt Injection — 2026 state of the art** — recent syntheses frame indirect injection explicitly as "did malicious content influence a *later* tool call / argument / action" — an influence/flow question, validating the taint framing.

## Taint / information-flow-control research

- **Redefining Information-Flow Tracking for LLM Agents** (arXiv, 2026) — positions itself as a taint framework for LLM agents that audits execution traces offline to reconstruct untrusted-source → privileged-sink provenance — the single most thesis-adjacent line of work.
- **Securing AI Agents with Information-Flow Control (FIDES, Microsoft)** — https://arxiv.org/abs/2505.23643 · code https://github.com/microsoft/fides — Formal IFC planner with confidentiality/integrity labels + dynamic taint tracking. It is an *enforcement/planner* design (prevent at runtime), **not** a post-hoc auditor of an arbitrary captured session — complementary, not competing.
- **CaMeL: capabilities + dataflow for agent security** — Google DeepMind; writeup https://simonwillison.net/2025/Apr/11/camel/ — The reference "borrow security engineering" defense: provenance metadata on every value + dual privileged/quarantined LLMs. Again an architecture that must be *adopted*, not an auditor you point at an existing session.

## Ecosystem / trend signals

- **`agent-audit`** — https://github.com/HeadyZhang/agent-audit — Static scanner tracing `@tool` params → dangerous sinks with **intra-procedural** taint (OWASP Agentic Top 10). Its own scope note is the gap: it won't follow a value across separate tool calls / channels.
- **`agent-security-scanner-mcp`** — https://github.com/sinewaveai/agent-security-scanner-mcp — Prompt-injection firewall + AST/taint delivered *as* an MCP server; trend evidence that taint analysis is being packaged for agents, but still per-file/per-package.
- **MCP-Scanner (eSentire Labs)** — https://github.com/eSentire-Labs/mcp-scanner — Multi-layer (keyword + semantic + LLM) MCP risk scanner; another confirmation that shipped tooling scans *definitions/descriptions*, not live cross-channel dataflow.

## Prior art / gap-check (the honest read)

- **Static, per-server:** MCP-Scan, MCP-Scanner (eSentire), `agent-audit` — analyze manifests, descriptions, or single-file code; none reason over a realized multi-channel session.
- **Static, bidirectional:** *Unsafe by Flow* is the strongest static cross-flow work, but analyzes **server source code**, and can't see model-mediated flows (a resource that only becomes a sink after the model rewrites it into a URL).
- **Dynamic / trace-based:** the canary-credential-propagation and offline trace-provenance papers are **genuine adjacent prior art** — both operate on captured traces. One is scoped to credential canaries; the other is presented as generic trace IFC rather than an MCP-channel-aware auditor.
- **Enforcement architectures:** CaMeL and FIDES *prevent* bad flows but require re-architecting the agent; they are not passive auditors you can point at an existing captured MCP session.

### Novelty assessment (honest)

A cross-channel taint-flow auditor over a **captured MCP session** is materially
different from static per-channel scanners and from manifest-level trifecta
analysis, which confirm a *capability* or a *description* is risky, whereas a
session auditor confirms an actual source→sink chain was **realized** across
distinct channel types that no single-channel view can connect. It is **not**
wholly unprecedented — dynamic canary taint across servers and offline trace
provenance are real prior art doing trace-level source→sink reconstruction — so
the defensible wedge is narrower than "first of its kind." That wedge is being
**MCP-channel-typed** (modeling resource / tool-result / prompt / autocomplete /
sampling as distinct sources, and tool-arg / URL / sampling-prompt /
user-message as distinct sinks), operating **passively and offline on a
replayable session**, and being **LLM-free and dependency-free** — no canaries,
no server source, no re-architected planner. Within this experiment series it is
unambiguously novel: experiments 011–021 each audit exactly one channel in
isolation; `throughline` is the first to audit the *seams between them*.
