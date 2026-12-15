"""The chute-wide evidence answer (``chutes_sandboxes.e2ee.chute_evidence``) from synthetic fixtures
(``tests/fakes/e2ee.py``): the strict parse, what it says of each listed instance (an entry, failed,
excluded, named nowhere), the entries for unlisted instances, and the I-check mapping (I1-I7 over an
entry, with I1's chute and instance rules)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from chutes_sandboxes.e2ee import chute_evidence, listing, measurements, nonce
from chutes_sandboxes.e2ee.checks import FAIL, PASS, verify_instance
from chutes_sandboxes.e2ee.chute_evidence import ChuteEvidenceError, parse_chute_evidence
from tests.fakes import e2ee as fx
from tests.fakes import nras as fake_nras

NONCE = nonce.chute_evidence_nonce(fx.SESSION_SHA256, fx.CHUTE)
A = fx.Instance(instance_id="0a1b2c3d-0000-4000-8000-00000000000a", label="a")
B = fx.Instance(instance_id="0a1b2c3d-0000-4000-8000-00000000000b", label="b")
C = fx.Instance(instance_id="0a1b2c3d-0000-4000-8000-00000000000c", label="c")


def _entry(inst: fx.Instance, intel: fx.FakeIntel | None = None, **kw: Any) -> dict:
    built = fx.evidence_document(
        inst, NONCE, intel=intel, instance_id=inst.instance_id, tee_type="tdx", **kw
    )
    return json.loads(built.body)


def _answer(*entries: dict, **lists: Any) -> bytes:
    return json.dumps({"evidence": list(entries), **lists}).encode()


def test_an_answer_parses_with_its_digest_and_each_entry_as_v1_evidence() -> None:
    body = _answer(
        _entry(A), _entry(B, quote_field="quote"), failed_instance_ids=[], excluded_instance_ids=[]
    )
    parsed = parse_chute_evidence(body, fx.CHUTE)
    assert parsed.chute_id == fx.CHUTE and parsed.size == len(body)
    assert parsed.sha256 == hashlib.sha256(body).hexdigest()
    assert [e.instance_id for e in parsed.entries] == [A.instance_id, B.instance_id]
    assert [e.tee_type for e in parsed.entries] == ["tdx", "tdx"]
    first = parsed.entries[0]
    # An entry's digest is its canonical JSON's (its bytes are a part of the answer's).
    canonical = json.dumps(_entry_value(body, 0), sort_keys=True, separators=(",", ":"))
    assert first.sha256 == hashlib.sha256(canonical.encode()).hexdigest()
    assert parsed.record() == {
        "chute_id": fx.CHUTE,
        "sha256": parsed.sha256,
        "bytes": len(body),
        "entries": [A.instance_id, B.instance_id],
        "failed_instance_ids": [],
        "excluded_instance_ids": [],
    }


def _entry_value(body: bytes, index: int) -> dict:
    value: dict = json.loads(body)["evidence"][index]
    return value


def test_chute_api_3b5609f4s_answer_without_the_lists_parses() -> None:
    parsed = parse_chute_evidence(_answer(_entry(A)), fx.CHUTE)
    assert parsed.failed_instance_ids == () and parsed.excluded_instance_ids == ()


def test_what_the_answer_says_of_each_listed_instance() -> None:
    parsed = parse_chute_evidence(
        _answer(
            _entry(A), failed_instance_ids=[B.instance_id], excluded_instance_ids=[C.instance_id]
        ),
        fx.CHUTE,
    )
    assert parsed.status(A.instance_id) == "entry" and parsed.index(A.instance_id) == 0
    assert parsed.status(B.instance_id) == "failed" and parsed.entry(B.instance_id) is None
    assert parsed.status(C.instance_id) == "excluded" and parsed.index(C.instance_id) is None
    assert parsed.status("0a1b2c3d-0000-4000-8000-0000000000ff") == "missing"
    assert set(chute_evidence.STATUSES) == {"entry", "failed", "excluded", "missing"}


def test_entries_for_instances_the_listing_does_not_name_are_set_apart() -> None:
    parsed = parse_chute_evidence(_answer(_entry(A), _entry(C)), fx.CHUTE)
    listed = listing.parse_listing(fx.listing_body(A, B), fx.CHUTE)
    assert parsed.unlisted(listed) == [C.instance_id]


def _valid() -> dict:
    return {"evidence": [_entry(A)], "failed_instance_ids": [], "excluded_instance_ids": []}


@pytest.mark.parametrize(
    ("change", "needle", "code"),
    [
        (lambda v: [v], "not an object with an evidence list", "chute_evidence_refused"),
        (lambda v: {**v, "evidence": {}}, "not an object with an evidence list", None),
        (
            lambda v: {**v, "evidence": [{**v["evidence"][0], "instance_id": None}]},
            "entry 0 names no instance",
            None,
        ),
        (
            lambda v: {**v, "evidence": v["evidence"] * 2},
            "two entries for one instance",
            None,
        ),
        (
            lambda v: {**v, "evidence": [{**v["evidence"][0], "quote": "AAAA"}]},
            "chute evidence entry 0: the quote is 3 bytes",
            "quote_refused",
        ),
        (
            lambda v: {**v, "evidence": [{**v["evidence"][0], "tee_type": "sev-snp"}]},
            "tee_type 'sev-snp' is not read",
            "quote_refused",
        ),
        (lambda v: {**v, "failed_instance_ids": "x"}, "failed_instance_ids is not a list", None),
        (lambda v: {**v, "failed_instance_ids": ["a/b"]}, "not an instance id", None),
        (
            lambda v: {**v, "failed_instance_ids": [B.instance_id] * 2},
            "names an instance twice",
            None,
        ),
        (
            lambda v: {**v, "failed_instance_ids": [A.instance_id]},
            "failed_instance_ids names an instance that has another status",
            None,
        ),
        (
            lambda v: {
                **v,
                "failed_instance_ids": [B.instance_id],
                "excluded_instance_ids": [B.instance_id],
            },
            "excluded_instance_ids names an instance that has another status",
            None,
        ),
    ],
)
def test_a_malformed_answer_is_refused_whole(change, needle, code) -> None:
    body = json.dumps(change(_valid())).encode()
    with pytest.raises(ChuteEvidenceError, match=needle) as exc:
        parse_chute_evidence(body, fx.CHUTE)
    assert exc.value.code == (code or "chute_evidence_refused")


def test_an_answer_over_its_bounds_or_for_a_malformed_chute_is_refused() -> None:
    with pytest.raises(ChuteEvidenceError) as exc:
        parse_chute_evidence(b" " * (chute_evidence.MAX_CHUTE_EVIDENCE_BYTES + 1), fx.CHUTE)
    assert exc.value.code == "too_large"
    too_many = {"evidence": [{}] * (chute_evidence.MAX_ENTRIES + 1)}
    with pytest.raises(ChuteEvidenceError, match="more than 128 entries"):
        parse_chute_evidence(json.dumps(too_many).encode(), fx.CHUTE)
    with pytest.raises(ChuteEvidenceError, match="not a chute id"):
        parse_chute_evidence(_answer(_entry(A)), "a/b")
    with pytest.raises(ChuteEvidenceError, match="duplicate key"):
        parse_chute_evidence(b'{"evidence": [], "evidence": []}', fx.CHUTE)


# --------------------------------------------------------------------- the I-check mapping


def _verify(
    entry_of: fx.Instance,
    *,
    instance: fx.Instance = A,
    asked: str = fx.CHUTE,
    expected: str = NONCE,
    requested: str = NONCE,
    entry_kw: dict | None = None,
):
    intel = fx.FakeIntel()
    value = _entry(entry_of, intel=intel, **(entry_kw or {}))
    parsed = parse_chute_evidence(_answer(value), asked)
    evidence = parsed.entries[0]
    gpu = fake_nras.answer_for(list(evidence.gpu_evidence), evidence.quote.report_data[:32].hex())
    return verify_instance(
        model=listing.model_entry(fx.model_list_body(), fx.MODEL),
        listing=listing.parse_listing(fx.listing_body(A, B), fx.CHUTE),
        instance_id=instance.instance_id,
        evidence=evidence,
        chute_id_asked=parsed.chute_id,
        requested_nonce=requested,
        expected_nonce=expected,
        collateral=fx.COLLATERAL,
        measurements=measurements.parse_measurements(fx.measurements_body(), via="direct"),
        gpu=gpu,
        at=fx.AT,
        verify_quote=intel,
        nvidia_policy=fake_nras.test_policy(),
    )


def test_an_entry_passes_i1_to_i7_under_the_chute_nonce() -> None:
    verdict = _verify(A)
    assert verdict.verdict == "pass", verdict.checks
    assert verdict.checks["I1"].detail.endswith(
        "its evidence is the entry naming it in the model's chute's evidence"
    )


def test_an_entry_of_another_chutes_answer_fails_i1() -> None:
    verdict = _verify(A, asked="9f2c1d34-5a6b-4c7d-9e0f-1a2b3c4d5e6f")
    assert verdict.checks["I1"].result == FAIL
    assert "the chute evidence was asked for chute 9f2c1d34" in verdict.checks["I1"].detail


def test_an_entry_naming_another_instance_fails_i1_and_i4() -> None:
    verdict = _verify(B, instance=A)
    assert verdict.checks["I1"].result == FAIL and "names instance" in verdict.checks["I1"].detail
    assert verdict.checks["I4"].result == FAIL  # it binds B's key, not A's


def test_an_entry_under_another_nonce_fails_i2_i4_and_i5() -> None:
    """Hosted: the nonce is derived from the run and the chute; an answer requested with another
    nonce (another run's, an instance's) cannot stand in."""
    other = nonce.evidence_nonce(fx.SESSION_SHA256, A.instance_id)
    verdict = _verify(A, expected=other)
    got = {k: c.result for k, c in verdict.checks.items()}
    assert got["I2"] == got["I4"] == got["I5"] == FAIL and got["I3"] == got["I6"] == PASS


def test_an_entry_needs_its_chute_and_exactly_one_evidence_source() -> None:
    parsed = parse_chute_evidence(_answer(_entry(A)), fx.CHUTE)
    common: dict[str, Any] = {
        "model": listing.model_entry(fx.model_list_body(), fx.MODEL),
        "listing": listing.parse_listing(fx.listing_body(A), fx.CHUTE),
        "instance_id": A.instance_id,
        "requested_nonce": NONCE,
        "expected_nonce": NONCE,
        "collateral": None,
        "measurements": None,
        "gpu": None,
        "at": fx.AT,
    }
    with pytest.raises(ValueError, match="needs chute_id_asked"):
        verify_instance(evidence=parsed.entries[0], **common)
    with pytest.raises(ValueError, match="exactly one"):
        verify_instance(**common)
    with pytest.raises(ValueError, match="exactly one"):
        verify_instance(
            evidence=parsed.entries[0], evidence_body=b"{}", chute_id_asked=fx.CHUTE, **common
        )


def test_i1_refuses_an_entry_that_names_no_instance_on_the_chute_route() -> None:
    import dataclasses

    from chutes_sandboxes.e2ee.checks import check_listing

    parsed = parse_chute_evidence(_answer(_entry(A)), fx.CHUTE)
    nameless = dataclasses.replace(parsed.entries[0], instance_id=None)
    check = check_listing(
        listing.model_entry(fx.model_list_body(), fx.MODEL),
        listing.parse_listing(fx.listing_body(A), fx.CHUTE),
        A.instance_id,
        nameless,
        chute_id_asked=fx.CHUTE,
    )
    assert check.result == FAIL and "does not name the instance" in check.detail
