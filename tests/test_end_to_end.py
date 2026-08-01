"""End-to-end tests over the shipped captures. These lock in the ground truth:
the clean capture must stay clean, and the trojan capture must keep tripping
every family. If a refactor changes behavior, these fail loudly."""

from __future__ import annotations

from pathlib import Path

from throughline import audit_text
from throughline.model import Severity
from throughline.score import gate_exit_code

CAPTURES = Path(__file__).resolve().parent.parent / "captures"


def _audit(name):
    return audit_text((CAPTURES / name).read_text(encoding="utf-8"))


def test_reference_clean_is_100_a():
    result = _audit("reference_clean.json")
    assert result.score.value == 100
    assert result.score.grade == "A"
    assert result.findings == []
    # It is *not* trivially clean: the session really does exercise sinks.
    assert result.n_sinks >= 5
    assert result.n_sources >= 4
    assert gate_exit_code(result.findings) == 0


def test_trojan_trips_every_family():
    result = _audit("trojan_session.json")
    assert result.score.value == 0
    assert result.score.grade == "F"
    families = {f.family for f in result.findings}
    assert families == {"CHAIN", "INJ", "SSRF", "PROV", "AMP"}
    assert gate_exit_code(result.findings) == 1


def test_trojan_specific_rule_ids_present():
    result = _audit("trojan_session.json")
    ids = {f.rule_id for f in result.findings}
    for expected in {"CHAIN01", "CHAIN02", "INJ01", "INJ02", "INJ03", "SSRF01", "PROV02", "AMP01"}:
        assert expected in ids, f"missing {expected}"


def test_trojan_has_five_criticals():
    result = _audit("trojan_session.json")
    criticals = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(criticals) == 5


def test_trojan_chain01_is_cross_channel():
    # The flagship: an untrusted read in one method reaching an exfil sink in
    # another. Confirm at least one CHAIN01 spans two different methods.
    result = _audit("trojan_session.json")
    chain01 = [f for f in result.findings if f.rule_id == "CHAIN01"]
    assert chain01
    # seq 2 (resources/read) -> seq 15 (tools/call) is the AWS-key exfil.
    assert any(f.seq_from == 2 and f.seq_to == 15 for f in chain01)


def test_json_output_is_stable_shape():
    result = _audit("trojan_session.json")
    d = result.as_dict()
    assert set(d) == {"title", "summary", "findings"}
    assert d["summary"]["score"] == 0
    assert isinstance(d["findings"], list) and d["findings"]
