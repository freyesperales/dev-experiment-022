"""Tests for capture parsing and its fail-loud contract."""

from __future__ import annotations

import json

import pytest

from throughline.parse import CaptureError, load_capture


def _cap(session, meta=None):
    return json.dumps({"meta": meta or {}, "session": session})


def test_load_minimal_request_response():
    meta, events = load_capture(_cap([
        {"seq": 1, "dir": "c2s", "kind": "request", "id": 1,
         "method": "resources/read", "params": {"uri": "file:///x"}},
        {"seq": 2, "dir": "s2c", "kind": "response", "id": 1,
         "result": {"contents": []}},
    ]))
    assert len(events) == 2
    assert events[0].method == "resources/read"
    assert events[1].kind == "response"


def test_kind_is_inferred_when_missing():
    _meta, events = load_capture(_cap([
        {"seq": 1, "dir": "c2s", "id": 5, "method": "tools/call", "params": {}},
        {"seq": 2, "dir": "s2c", "id": 5, "result": {"content": []}},
    ]))
    assert events[0].kind == "request"
    assert events[1].kind == "response"


def test_bad_json_raises():
    with pytest.raises(CaptureError):
        load_capture("{not json")


def test_non_object_root_raises():
    with pytest.raises(CaptureError):
        load_capture("[]")


def test_missing_session_raises():
    with pytest.raises(CaptureError):
        load_capture(json.dumps({"meta": {}}))


def test_bad_direction_raises():
    with pytest.raises(CaptureError):
        load_capture(_cap([{"seq": 1, "dir": "sideways", "kind": "request"}]))


def test_non_int_seq_raises():
    with pytest.raises(CaptureError):
        load_capture(_cap([{"seq": "one", "dir": "c2s", "kind": "request"}]))
