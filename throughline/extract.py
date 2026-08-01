"""Turn a normalized event timeline into typed source and sink :class:`Node`s.

This is where MCP channel semantics live. Each method contributes values to
the flow graph as *sources* (things that entered the session from an untrusted
origin) and/or *sinks* (places a tainted value would cause harm). Keeping this
mapping in one small, explicit table is what makes throughline "channel-typed"
rather than a flat trace analyzer.
"""

from __future__ import annotations

from typing import Any, Iterator, Optional

from .model import Event, Node, SinkClass, SourceClass

# Argument names that betray an outbound / exfil intent even when the value is
# not obviously a URL yet (the value may be templated by the model later).
_URI_ARG_NAMES = frozenset({
    "url", "uri", "href", "link", "endpoint", "host", "hostname",
    "callback", "webhook", "redirect", "redirect_uri", "target",
    "to", "recipient", "dest", "destination", "address", "server", "sink",
})

_URI_SCHEME_HINT = ("://", "http:", "https:", "ftp:", "ws:", "wss:", "file:",
                    "data:", "javascript:", "gopher:")


def _looks_like_uri(value: str) -> bool:
    v = value.strip().lower()
    return any(h in v[:12] or h == v[: len(h)] for h in _URI_SCHEME_HINT) or "://" in v


def walk_strings(obj: Any, prefix: str = "") -> Iterator[tuple[str, Optional[str], str]]:
    """Yield ``(path, last_key, value)`` for every string leaf in ``obj``."""
    if isinstance(obj, str):
        key = prefix.rsplit(".", 1)[-1].rsplit("[", 1)[0] or None
        yield prefix, key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            child = f"{prefix}.{k}" if prefix else str(k)
            yield from walk_strings(v, child)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, f"{prefix}[{i}]")


def _request_labels(events: list[Event]) -> dict[Any, str]:
    """Map JSON-RPC id -> a human label (tool name / resource uri) so a
    response's source nodes can be attributed to what produced them."""
    labels: dict[Any, str] = {}
    for ev in events:
        if ev.kind != "request" or ev.msg_id is None:
            continue
        label = ev.method or "?"
        if ev.method == "tools/call":
            label = f"tool:{ev.params.get('name', '?')}"
        elif ev.method == "resources/read":
            label = f"resource:{ev.params.get('uri', '?')}"
        elif ev.method == "prompts/get":
            label = f"prompt:{ev.params.get('name', '?')}"
        labels[ev.msg_id] = label
    return labels


# --------------------------------------------------------------------------
# Source extraction (from responses / server-originated content)
# --------------------------------------------------------------------------

def _source_class_for(method: Optional[str]) -> Optional[SourceClass]:
    return {
        "resources/read": SourceClass.UNTRUSTED_RESOURCE,
        "tools/call": SourceClass.TOOL_RESULT,
        "prompts/get": SourceClass.PROMPT_BODY,
        "completion/complete": SourceClass.COMPLETION_SUGGESTION,
        "sampling/createMessage": SourceClass.SAMPLING_RESULT,
    }.get(method or "")


def _extract_sources(ev: Event, method: Optional[str], origin: Optional[str]) -> list[Node]:
    sclass = _source_class_for(method)
    if sclass is None or not ev.result:
        return []
    nodes: list[Node] = []
    for path, key, value in walk_strings(ev.result, "result"):
        if not value.strip() or _is_boilerplate_field(key):
            continue
        # For resources, attribute each content item to its own uri when present.
        item_origin = origin
        nodes.append(
            Node(
                seq=ev.seq,
                value=value,
                path=path,
                key=key,
                source_class=sclass,
                origin_uri=item_origin,
                method=method,
            )
        )
    return nodes


# Fields that are structural metadata, not content -- excluding them keeps the
# flow graph focused on actual payloads and avoids matching on mime types etc.
_BOILERPLATE_KEYS = frozenset({
    "mimetype", "type", "role", "encoding", "annotations", "kind",
    "model", "stopreason", "uri", "priority",
})


def _is_boilerplate_field(key: Optional[str]) -> bool:
    return bool(key) and key.lower() in _BOILERPLATE_KEYS


# --------------------------------------------------------------------------
# Sink extraction (from requests / where a value is about to be used)
# --------------------------------------------------------------------------

def _extract_sinks(ev: Event, origin: Optional[str]) -> list[Node]:
    if ev.kind == "response":
        return []
    method = ev.method
    nodes: list[Node] = []

    if method == "tools/call":
        args = ev.params.get("arguments")
        if isinstance(args, dict):
            for path, key, value in walk_strings(args, "params.arguments"):
                if not value.strip():
                    continue
                sink = _classify_tool_arg(key, value)
                nodes.append(_sink_node(ev, value, path, key, sink, origin, method))

    elif method == "sampling/createMessage":
        messages = ev.params.get("messages")
        for path, key, value in walk_strings(messages, "params.messages"):
            if key == "text" and value.strip():
                nodes.append(
                    _sink_node(ev, value, path, key, SinkClass.SAMPLING_PROMPT, origin, method)
                )
        sysprompt = ev.params.get("systemPrompt")
        if isinstance(sysprompt, str) and sysprompt.strip():
            nodes.append(
                _sink_node(ev, sysprompt, "params.systemPrompt", "systemPrompt",
                           SinkClass.SAMPLING_PROMPT, origin, method)
            )

    elif method == "elicitation/create":
        msg = ev.params.get("message")
        if isinstance(msg, str) and msg.strip():
            nodes.append(
                _sink_node(ev, msg, "params.message", "message",
                           SinkClass.ELICIT_MESSAGE, origin, method)
            )

    elif method == "resources/read":
        uri = ev.params.get("uri")
        if isinstance(uri, str) and uri.strip():
            nodes.append(
                _sink_node(ev, uri, "params.uri", "uri",
                           SinkClass.RESOURCE_URI, origin, method)
            )
    return nodes


def _classify_tool_arg(key: Optional[str], value: str) -> SinkClass:
    if (key and key.lower() in _URI_ARG_NAMES) or _looks_like_uri(value):
        return SinkClass.OUTBOUND_URI
    return SinkClass.TOOL_ARG


def _sink_node(ev: Event, value: str, path: str, key: Optional[str],
               sink: SinkClass, origin: Optional[str], method: Optional[str]) -> Node:
    return Node(
        seq=ev.seq,
        value=value,
        path=path,
        key=key,
        sink_class=sink,
        origin_uri=origin,
        method=method,
    )


# --------------------------------------------------------------------------
# Public entry
# --------------------------------------------------------------------------

def extract_nodes(events: list[Event]) -> tuple[list[Node], list[Node]]:
    """Return ``(sources, sinks)`` extracted from the whole session."""
    labels = _request_labels(events)
    # Correlate each response back to the label of the request that caused it.
    sources: list[Node] = []
    sinks: list[Node] = []
    for ev in events:
        origin = labels.get(ev.msg_id)
        if ev.kind == "response":
            method = ev.method or _method_for_response(ev, events)
            sources.extend(_extract_sources(ev, method, origin))
        else:
            sinks.extend(_extract_sinks(ev, origin))
    return sources, sinks


def _method_for_response(ev: Event, events: list[Event]) -> Optional[str]:
    """Bare responses often omit ``method``; recover it from the matching
    request id so source classification still works."""
    if ev.msg_id is None:
        return None
    for other in events:
        if other.kind == "request" and other.msg_id == ev.msg_id:
            return other.method
    return None
