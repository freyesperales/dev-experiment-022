"""Load a captured MCP session into a normalized list of :class:`Event`.

Capture format (documented in the README). A capture is a JSON object::

    {
      "meta":    {"title": "...", "protocolVersion": "2026-07-28"},
      "session": [
        {"seq": 1, "dir": "c2s", "kind": "request",
         "id": 1, "method": "resources/read",
         "params": {"uri": "file:///notes.txt"}},
        {"seq": 2, "dir": "s2c", "kind": "response", "id": 1,
         "result": {"contents": [{"uri": "file:///notes.txt",
                                  "text": "..."}]}}
      ]
    }

Direction, kind, and method are trusted from the capture: throughline is an
offline analyzer of an already-recorded session, not a live proxy.
"""

from __future__ import annotations

import json
from typing import Any

from .model import Event


class CaptureError(ValueError):
    """Raised when a capture is structurally unusable. Never swallowed: a bad
    capture must fail loudly rather than silently score 100."""


_VALID_DIR = {"c2s", "s2c"}
_VALID_KIND = {"request", "response", "notification"}


def load_capture(text: str) -> tuple[dict[str, Any], list[Event]]:
    """Parse capture ``text`` -> (meta, events). Raises :class:`CaptureError`
    on any structural problem."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CaptureError(f"capture is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise CaptureError("capture root must be a JSON object")
    session = doc.get("session")
    if not isinstance(session, list):
        raise CaptureError("capture.session must be a list of messages")

    meta = doc.get("meta") or {}
    if not isinstance(meta, dict):
        raise CaptureError("capture.meta must be an object when present")

    events: list[Event] = []
    for i, msg in enumerate(session):
        if not isinstance(msg, dict):
            raise CaptureError(f"session[{i}] must be an object")
        events.append(_to_event(msg, i))
    return meta, events


def _to_event(msg: dict[str, Any], index: int) -> Event:
    seq = msg.get("seq", index + 1)
    if not isinstance(seq, int):
        raise CaptureError(f"session[{index}].seq must be an integer")

    direction = msg.get("dir", "")
    if direction not in _VALID_DIR:
        raise CaptureError(
            f"session[{index}].dir must be one of {sorted(_VALID_DIR)}, got {direction!r}"
        )

    kind = msg.get("kind")
    if kind is None:
        # infer: presence of result => response, method => request/notification
        if "result" in msg or "error" in msg:
            kind = "response"
        elif "id" in msg:
            kind = "request"
        else:
            kind = "notification"
    if kind not in _VALID_KIND:
        raise CaptureError(
            f"session[{index}].kind must be one of {sorted(_VALID_KIND)}, got {kind!r}"
        )

    params = msg.get("params") or {}
    result = msg.get("result") or {}
    if not isinstance(params, dict):
        raise CaptureError(f"session[{index}].params must be an object")
    if not isinstance(result, dict):
        raise CaptureError(f"session[{index}].result must be an object")

    return Event(
        seq=seq,
        direction=direction,
        kind=kind,
        method=msg.get("method"),
        msg_id=msg.get("id"),
        params=params,
        result=result,
        raw=msg,
    )
