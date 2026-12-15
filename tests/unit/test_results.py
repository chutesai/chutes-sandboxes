"""The claim table, reward conversion, schema and fixtures (SL-05)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_runner.results import (
    PATCH_TRANSFER_LABEL,
    SHARED_LABEL,
    ClaimInputs,
    compute_claim,
    detail,
    model_calls_aggregate,
    unstarted_kind,
    validate_result,
)

from chutes_sandboxes.errors import UNSET
from chutes_sandboxes.rewards import (
    RewardParseError,
    parse_reward_json,
    parse_reward_text,
    to_micros,
)
from tests.conftest import REPO_ROOT

FIX = REPO_ROOT / "tests/fixtures/trial_result_v1"
BINDING = {
    "sandbox_id": "sbx-a",
    "seq": 9,
    "op": "file_get",
    "path": "/logs/verifier/reward.txt",
    "stream": None,
    "sha256": "0" * 64,
    "bytes": 2,
}


def harbor_ok(**kw) -> ClaimInputs:
    base = dict(
        harness="harbor",
        agent_created=True,
        agent_candidate_started=True,
        binding=BINDING,
        bound_name="reward.txt",
        bound_bytes=b"1\n",
        harbor_verifier_rewards={"reward": 1.0},
        all_deleted=True,
    )
    base.update(kw)
    return ClaimInputs(**base)


@pytest.mark.parametrize(
    ("text", "micros"),
    [
        ("1", 1_000_000),
        ("0.5", 500_000),
        ("1e-7", 0),
        ("0.0000005", 0),
        ("0.0000015", 2),
        ("-0.25", -250_000),
        (" 0.75\n", 750_000),
    ],
)
def test_reward_text_conversion(text: str, micros: int) -> None:
    assert parse_reward_text(text.encode()) == {"reward": micros}


@pytest.mark.parametrize("bad", [b"", b"nan", b"inf", b"-Infinity", b"abc", b"\xff"])
def test_reward_text_refusals(bad: bytes) -> None:
    with pytest.raises(RewardParseError):
        parse_reward_text(bad)


def test_reward_json_mapping_with_reward() -> None:
    assert parse_reward_json(b'{"reward": 0.5, "pass_rate": 0.25}') == {
        "reward": 500_000,
        "pass_rate": 250_000,
    }


@pytest.mark.parametrize(
    "bad",
    [
        b'{"reward": NaN}',
        b'{"reward": Infinity}',
        b"0.5",
        b'{"reward": "1"}',
        b'{"reward": true}',
        b"{",
        b"",
    ],
)
def test_reward_json_refusals(bad: bytes) -> None:
    with pytest.raises(RewardParseError):
        parse_reward_json(bad)


def test_to_micros_half_even_and_bool() -> None:
    assert to_micros("0.0000025") == 2
    assert to_micros("0.0000035") == 4
    with pytest.raises(RewardParseError):
        to_micros(True)


def test_claim_cancelled_first() -> None:
    assert compute_claim(harbor_ok(cancelled=True)).cls == "cancelled"


@pytest.mark.parametrize("flag", [False])
def test_claim_platform_fault_agent_known_false(flag) -> None:
    assert compute_claim(harbor_ok(agent_candidate_started=flag)).cls == "platform_fault"


def test_claim_platform_fault_no_agent_sandbox() -> None:
    assert compute_claim(ClaimInputs(harness="harbor")).cls == "platform_fault"


def test_claim_no_agent_sandbox_names_the_failure_kind() -> None:
    """A trial that ended before its agent sandbox existed names why: one runner
    ``harness_error`` whose message is the failure's kind (class and code)."""
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            harbor_error="harbor_policy_unsupported: refused before any create",
            harbor_error_kind="ChutesRequestError harbor_policy_unsupported",
        )
    )
    assert claim.cls == "platform_fault" and claim.reward_micros is None
    assert claim.detail == [
        detail(
            "runner",
            "harness_error",
            message="no agent sandbox: ChutesRequestError harbor_policy_unsupported",
        )
    ]


def test_claim_no_agent_sandbox_never_carries_the_error_message() -> None:
    """The kind only: an exception's message (which may quote a task file) never reaches the
    claim of a trial without an agent sandbox (negative)."""
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            harbor_error="ValueError: line 3 of a task file quoted here",
            harbor_error_kind="ValueError",
        )
    )
    assert [d["message"] for d in claim.detail] == ["no agent sandbox: ValueError"]


def test_claim_no_agent_sandbox_keeps_the_details_it_was_given() -> None:
    """The kind's detail follows the runner's earlier details; without a kind nothing is added."""
    first = detail("runner", "harness_error", message="task_unsupported: refused")
    with_kind = compute_claim(
        ClaimInputs(harness="harbor", harbor_error_kind="RuntimeError", extra_detail=[first])
    )
    assert [d["message"] for d in with_kind.detail] == [
        "task_unsupported: refused",
        "no agent sandbox: RuntimeError",
    ]
    without = compute_claim(ClaimInputs(harness="harbor", extra_detail=[first]))
    assert without.detail == [first]


UNADMITTED = {
    "reason": "not_running",
    "state": "failed",
    "error_code": "sandbox_start_failed",
    "td_code": "session_failed",
    "td_reason": "openshell_release",
}


def test_claim_agent_not_started_names_its_kind() -> None:
    """A created agent sandbox whose candidate never started: rule 2's ``platform_fault`` with one
    runner harness_error naming why, from codes and the failure's class only."""
    kind = unstarted_kind(UNADMITTED, "ChutesPlatformFault", "sandbox_start_failed")
    claim = compute_claim(harbor_ok(agent_candidate_started=False, agent_unstarted_kind=kind))
    assert claim.cls == "platform_fault" and claim.reward_micros is None
    (item,) = claim.detail
    assert (item["source"], item["code"], item["sandbox_id"], item["seq"]) == (
        "runner",
        "harness_error",
        None,
        None,
    )
    assert item["message"] == (
        "agent sandbox created, candidate never started: sandbox_unadmitted not_running, state "
        "failed, sandbox_start_failed, td_code session_failed, reason openshell_release; "
        "ChutesPlatformFault sandbox_start_failed"
    )


def test_claim_agent_not_started_without_a_kind_adds_nothing() -> None:
    """Without a kind (nothing known) rule 2's claim is unchanged; the class Harbor named for a
    trial with a created agent sandbox is the caller's to pass (``unstarted_kind``)."""
    claim = compute_claim(
        harbor_ok(agent_candidate_started=False, harbor_error_kind="RuntimeError")
    )
    assert claim.cls == "platform_fault" and claim.detail == []


def test_claim_agent_not_started_keeps_the_details_it_was_given() -> None:
    first = detail("runner", "harness_error", message="task_unsupported: refused")
    claim = compute_claim(
        harbor_ok(
            agent_candidate_started=False,
            agent_unstarted_kind="ChutesPlatformFault start_timeout",
            extra_detail=[first],
        )
    )
    assert [d["message"] for d in claim.detail] == [
        "task_unsupported: refused",
        "agent sandbox created, candidate never started: ChutesPlatformFault start_timeout",
    ]


def test_claim_unknown_candidate_started_ignores_an_unstarted_kind() -> None:
    """The kind is named only on rule 2's path: an unknown flag never makes the claim a fault."""
    claim = compute_claim(harbor_ok(agent_candidate_started=UNSET, agent_unstarted_kind="X y"))
    assert claim.cls == "completed" and claim.detail == []


@pytest.mark.parametrize(
    ("seen", "cls", "code", "expected"),
    [
        (
            UNADMITTED,
            None,
            None,
            "sandbox_unadmitted not_running, state failed, "
            "sandbox_start_failed, td_code session_failed, reason openshell_release",
        ),
        (
            {
                "reason": "not_running",
                "state": "failed",
                "error_code": "start_timeout",
                "td_code": None,
                "td_reason": None,
            },
            "ChutesPlatformFault",
            "start_timeout",
            "sandbox_unadmitted not_running, state failed, start_timeout; "
            "ChutesPlatformFault start_timeout",
        ),
        (
            {
                "reason": "binding_mismatch",
                "state": "running",
                "error_code": None,
                "td_code": None,
                "td_reason": None,
            },
            "BindingRefused",
            None,
            "sandbox_unadmitted binding_mismatch, state running; BindingRefused",
        ),
        (
            None,
            "ChutesPlatformFault",
            "attestation_failed",
            "ChutesPlatformFault attestation_failed",
        ),
        (None, None, None, None),
        ({}, None, None, None),
    ],
    ids=["record", "timeout", "binding", "class-only", "nothing", "empty"],
)
def test_unstarted_kind_joins_codes_and_the_class(seen, cls, code, expected) -> None:
    assert unstarted_kind(seen, cls, code) == expected


@pytest.mark.parametrize("flag", [None, UNSET])
def test_claim_unknown_candidate_started_is_never_platform_fault(flag) -> None:
    claim = compute_claim(harbor_ok(agent_candidate_started=flag))
    assert claim.cls == "completed"  # the verdict holds; the sandbox API validates
    claim = compute_claim(harbor_ok(agent_candidate_started=flag, binding=None))
    assert claim.cls == "failed"


def test_claim_completed_harbor() -> None:
    claim = compute_claim(harbor_ok())
    assert (claim.cls, claim.reward_micros, claim.rewards_micros) == (
        "completed",
        1_000_000,
        {"reward": 1_000_000},
    )


def test_claim_mapping_without_reward_fails() -> None:
    claim = compute_claim(
        harbor_ok(
            bound_name="reward.json",
            bound_bytes=b'{"score": 1}',
            harbor_verifier_rewards={"score": 1},
        )
    )
    assert claim.cls == "failed"
    assert claim.detail[-1]["code"] == "harness_error"


def test_claim_non_finite_fails() -> None:
    assert compute_claim(harbor_ok(bound_bytes=b"nan")).cls == "failed"


def test_claim_latched_gate_fails() -> None:
    claim = compute_claim(harbor_ok(gate_latched=True, gate_detail="model_provider_error"))
    assert claim.cls == "failed"
    assert [d["code"] for d in claim.detail] == ["model_provider_error"]


def test_claim_latched_by_the_model_attestation_names_its_cause() -> None:
    """The detail code stays SL-05's ``model_provider_error``; its message names the attestation's
    cause."""
    claim = compute_claim(
        harbor_ok(
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_note="model_attestation_failed",
        )
    )
    assert claim.cls == "failed"
    (item,) = claim.detail
    assert item["code"] == "model_provider_error"
    assert item["message"] == "the model gate latched: model_attestation_failed"
    plain = compute_claim(harbor_ok(gate_latched=True, gate_detail="model_provider_error"))
    assert plain.detail[0]["message"] == "the model gate latched"


@pytest.mark.parametrize(
    "cause", ["upstream 529 after 6", "upstream 529; the trial ended during the retry wait"]
)
def test_claim_latched_by_chutes_529_names_it(cause) -> None:
    """A trial the gate latched because Chutes still answered 529 at the call's deadline (or the
    trial ended during a 529's retry wait) says so in its message, so the campaign can tell it from
    any other end. The code stays SL-05's ``model_provider_error``; an attestation note comes
    first."""
    claim = compute_claim(
        harbor_ok(gate_latched=True, gate_detail="model_provider_error", gate_cause=cause)
    )
    assert claim.cls == "failed"
    (item,) = claim.detail
    assert item["code"] == "model_provider_error"
    assert item["message"] == f"the model gate latched: {cause}"
    noted = compute_claim(
        harbor_ok(
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_note="model_attestation_unavailable",
            gate_cause=cause,
        )
    )
    assert noted.detail[0]["message"] == (
        f"the model gate latched: model_attestation_unavailable; {cause}"
    )


@pytest.mark.parametrize(
    "cause, note, message",
    [
        (
            "instance failure: no reply by the call's deadline",
            None,
            "the model gate latched: instance failure: no reply by the call's deadline",
        ),
        (
            "instance failure: upstream 500 after 1; no other attested instance",
            None,
            "the model gate latched: instance failure: upstream 500 after 1; no other attested "
            "instance",
        ),
        (
            "instance failure: upstream 500 after 2; the call's deadline passed before an instance",
            "model_attestation_unavailable",
            "the model gate latched: model_attestation_unavailable; instance failure: upstream 500 "
            "after 2; the call's deadline passed before an instance",
        ),
    ],
    ids=["no-reply", "no-other", "noted"],
)
def test_claim_latched_on_an_instance_failure_names_it(cause, note, message) -> None:
    """A trial latched while its call stood on an instance failure says so in its
    message, in the fixed form "instance failure: ..." after the attestation note if any, so the
    campaign's selector can tell it from any other end; the code stays ``model_provider_error``."""
    claim = compute_claim(
        harbor_ok(
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_note=note,
            gate_cause=cause,
        )
    )
    assert claim.cls == "failed"
    (item,) = claim.detail
    assert item["code"] == "model_provider_error" and item["message"] == message


@pytest.mark.parametrize(
    "cause, note, message",
    [
        ("upstream 503 after 12", None, "the model gate latched: upstream 503 after 12"),
        (
            "upstream 429 after 1; the deadline passed before the send",
            None,
            "the model gate latched: upstream 429 after 1; the deadline passed before the send",
        ),
        (
            "upstream 504 after 7; the call's deadline passed before an instance",
            "model_attestation_unavailable",
            "the model gate latched: model_attestation_unavailable; upstream 504 after 7; the "
            "call's deadline passed before an instance",
        ),
    ],
    ids=["deadline", "before-send", "noted"],
)
def test_claim_latched_on_a_resent_refusal_names_it(cause, note, message) -> None:
    """A trial latched while its call still stood on a 429, 502, 503 or 504 says so in the 529's
    forms, after the attestation note if any; the code stays ``model_provider_error``."""
    claim = compute_claim(
        harbor_ok(
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_note=note,
            gate_cause=cause,
        )
    )
    assert claim.cls == "failed"
    (item,) = claim.detail
    assert item["code"] == "model_provider_error" and item["message"] == message


def test_claim_not_deleted_fails() -> None:
    assert compute_claim(harbor_ok(all_deleted=False)).cls == "failed"


def test_claim_harbor_without_verifier_result_fails_n7() -> None:
    claim = compute_claim(
        harbor_ok(
            harbor_verifier_rewards=None,
            harbor_error="DownloadVerifierDirError: transcript_incomplete",
        )
    )
    assert claim.cls == "failed"
    assert claim.detail[0]["code"] == "harness_error"
    assert "transcript_incomplete" in claim.detail[0]["message"]
    assert compute_claim(harbor_ok(harbor_verifier_rewards=None)).cls == "failed"


def test_claim_bound_bytes_must_match_harbor_parse() -> None:
    assert compute_claim(harbor_ok(harbor_verifier_rewards={"reward": 0.0})).cls == "failed"


def test_fixtures_validate_and_are_current() -> None:
    for path in sorted(FIX.glob("*.json")):
        doc = json.loads(path.read_text())
        validate_result(doc["claim"] if "claim" in doc else doc)
    proc = subprocess.run(
        [sys.executable, "tools/make_result_fixtures.py", "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout


def test_completed_without_integer_reward_fails_schema() -> None:
    doc = json.loads((FIX / "completed_harbor_shared.json").read_text())
    for bad in (None, 1.0, "1000000"):
        broken = copy.deepcopy(doc)
        broken["reward_micros"] = bad
        with pytest.raises(jsonschema.ValidationError):
            validate_result(broken)
    broken = copy.deepcopy(doc)
    broken["verdict"] = None
    with pytest.raises(jsonschema.ValidationError):
        validate_result(broken)


def test_schema_refuses_unknown_fields_and_patch_on_shared() -> None:
    doc = json.loads((FIX / "completed_harbor_shared.json").read_text())
    with pytest.raises(jsonschema.ValidationError):
        validate_result(dict(doc, extra=1))
    with pytest.raises(jsonschema.ValidationError):
        validate_result(
            dict(doc, patch={"agent_exec_seq": 1, "grader_file_put_seq": 2, "sha256": "2" * 64})
        )


def test_grading_labels() -> None:
    assert SHARED_LABEL == "graded in the agent's sandbox"
    assert PATCH_TRANSFER_LABEL == (
        "patch graded in a clean grader TD by the benchmark's own evaluation"
    )
    doc = json.loads((FIX / "completed_patch_transfer.json").read_text())
    assert doc["grading"] == {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL}


def _summary(results: list[dict], threshold: int) -> dict:
    """SL-06's summary formula, as the sandbox API applies it to validated final attempts."""
    classes = [r["class"] for r in results]
    n_completed = classes.count("completed")
    n_failed = classes.count("failed")
    n_scored = n_completed + n_failed
    passed = sum(
        1 for r in results if r["class"] == "completed" and r["reward_micros"] >= threshold
    )
    total = sum(r["reward_micros"] for r in results if r["class"] == "completed")
    return {
        "n_tasks": len(results),
        "n_completed": n_completed,
        "n_failed": n_failed,
        "n_platform_fault": classes.count("platform_fault"),
        "n_cancelled": classes.count("cancelled"),
        "n_scored": n_scored,
        "n_passed": passed,
        "score_micros": total // n_scored if n_scored else None,
        "pass_rate_ppm": passed * 10**6 // n_scored if n_scored else None,
    }


def test_downgraded_positive_counts_no_pass() -> None:
    vec = json.loads((FIX / "downgraded_positive.json").read_text())
    assert vec["claim"]["class"] == "completed"
    assert vec["claim"]["reward_micros"] == 1_000_000
    validated = dict(vec["claim"], **{"class": vec["validated"]["class"]})
    assert _summary([validated], vec["pass_threshold_micros"]) == vec["expected_summary"]


def test_model_calls_aggregate() -> None:
    recs = [
        {"status": "ok", "prompt_tokens": 10, "completion_tokens": 2},
        {"status": "error", "prompt_tokens": 0, "completion_tokens": 0},
    ]
    assert model_calls_aggregate("openrouter", "m", recs) == {
        "provider": "openrouter",
        "model": "m",
        "calls": 2,
        "failed_calls": 1,
        "prompt_tokens": 10,
        "completion_tokens": 2,
    }


def test_fixture_dir_exists() -> None:
    assert Path(FIX / "downgraded_positive.json").is_file()


# ------------------------------------------------------------------------ reward parsing limits


@pytest.mark.parametrize("value", ["1e1000", "-1e1000", "1e19", "9" * 40, "1e999999999", "1E+400"])
def test_out_of_range_rewards_are_parse_errors(value: str) -> None:
    with pytest.raises(RewardParseError):
        to_micros(value)
    with pytest.raises(RewardParseError):
        parse_reward_text(value.encode())


def test_extreme_small_rewards_round_to_zero() -> None:
    assert to_micros("1e-1000") == 0 and to_micros("-1e-999999999") == 0


@pytest.mark.parametrize(
    ("name", "data"),
    [("reward.txt", b"1e1000"), ("reward.json", b'{"reward": 1e1000}')],
)
def test_out_of_range_bound_reward_gives_failed_claim(name: str, data: bytes) -> None:
    claim = compute_claim(harbor_ok(bound_name=name, bound_bytes=data))
    assert claim.cls == "failed" and claim.reward_micros is None


NESTED = b'{"reward": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"


def test_deeply_nested_reward_json_is_a_parse_error() -> None:
    """A deeply nested reward.json raises RewardParseError, never RecursionError."""
    with pytest.raises(RewardParseError):
        parse_reward_json(NESTED)


def test_deeply_nested_bound_reward_gives_failed_claim() -> None:
    """The claim is failed instead of crashing the child."""
    claim = compute_claim(
        harbor_ok(bound_name="reward.json", bound_bytes=NESTED, harbor_verifier_rewards=None)
    )
    assert claim.cls == "failed" and claim.reward_micros is None


def test_unexpected_parser_exception_gives_failed_claim(monkeypatch) -> None:
    """Any other exception while parsing bound bytes fails the claim."""
    from chutes_sandboxes_runner import results as results_mod

    def boom(name, data):
        raise MemoryError("synthetic")

    monkeypatch.setattr(results_mod, "parse_harbor_reward", boom)
    claim = compute_claim(harbor_ok())
    assert claim.cls == "failed" and claim.reward_micros is None


def test_binding_without_seq_is_dropped_and_completed_becomes_failed() -> None:
    """A schema-invalid binding never crashes result assembly."""
    from chutes_sandboxes_runner.results import build_result

    claim = compute_claim(harbor_ok())
    assert claim.cls == "completed"
    doc = build_result(
        run_id="run-1",
        trial_id="trial-1",
        task_id="t",
        set_id="terminal-bench-2",
        attempt=1,
        harness={"name": "harbor", "version": "0.24.0"},
        grading={"mode": "shared", "label": SHARED_LABEL},
        sandboxes=[{"sandbox_id": "sbx-a", "role": "agent"}],
        claim=claim,
        binding=dict(BINDING, seq=None),
        parser=None,
        patch=None,
        model_calls=model_calls_aggregate("none", "", []),
        started_at="2026-10-09T00:00:00Z",
        ended_at="2026-10-09T00:00:01Z",
    )
    assert doc["class"] == "failed" and doc["verdict"] is None and doc["reward_micros"] is None
    assert doc["detail"][-1]["code"] == "harness_error"


# ----------------------------------------------------------------------------- round once, exactly


def _exact_micros(text: str) -> int:
    """The reference: exact rational arithmetic, one half-even rounding."""
    from decimal import Decimal
    from fractions import Fraction

    value = Fraction(Decimal(text)) * 1_000_000
    quotient, remainder = divmod(value.numerator, value.denominator)
    if 2 * remainder > value.denominator or (
        2 * remainder == value.denominator and quotient % 2 == 1
    ):
        quotient += 1
    return quotient


# The sandbox API's long-decimal cases (chutes-api tests/unit/test_sandbox_rewards.py
# test_long_decimals_round_once_half_even): just below, at and just above a half micro, around
# the pass threshold and at a small value. The ambient 28-digit context would round the first one
# up to an exact half before the half-even step.
LONG = "9" * 35
LONG_DECIMALS = [
    ("0.9999994" + LONG, 999_999),
    ("0.99999949999999999999999999999999999999999", 999_999),
    ("0.9999995", 1_000_000),
    ("0.99999950000000000000000000000000000000001", 1_000_000),
    ("0.0000025", 2),
    ("0.00000250000000000000000000000000000001", 3),
    ("0.0000014" + LONG, 1),
    ("-0.99999949999999999999999999999999999999999", -999_999),
    ("123456789012.3456785" + "0" * 40 + "1", 123_456_789_012_345_679),
]


@pytest.mark.parametrize(("text", "expected"), LONG_DECIMALS)
@pytest.mark.parametrize("name", ["txt", "json"])
def test_long_decimals_round_once_half_even(text, expected, name) -> None:
    """The client converts exactly as the sandbox API does: one half-even rounding of the exact
    value."""
    from decimal import Decimal

    assert _exact_micros(text) == expected
    if name == "txt":
        assert parse_reward_text(text.encode()) == {"reward": expected}
    else:
        assert parse_reward_json(b'{"reward": ' + text.encode() + b"}") == {"reward": expected}
    assert to_micros(Decimal(text)) == expected


def test_to_micros_matches_the_exact_reference() -> None:
    """A deterministic sweep of long decimals near half-micro boundaries and of random
    lengths and exponents agrees with the exact Fraction reference on every input."""
    import random

    rng = random.Random(20261009)
    texts = []
    for _ in range(3000):
        whole = rng.choice(["0", "1", "-0", "-1", str(rng.randrange(10**12))])
        head = "".join(rng.choice("0123456789") for _ in range(6))
        tail = rng.choice(["5", "4" + "9" * rng.randrange(1, 60), "5" + "0" * rng.randrange(60)])
        tail += rng.choice(["", "1", "0" * rng.randrange(1, 40) + "1"])
        texts.append(f"{whole}.{head}{tail}")
        digits = "".join(rng.choice("0123456789") for _ in range(rng.randrange(1, 80)))
        exponent = rng.randrange(-100, 13 - len(digits))  # below 10^12: inside the range
        texts.append(f"{rng.choice(['', '-'])}{digits}e{exponent}")
    for text in texts:
        assert to_micros(text) == _exact_micros(text), text


@pytest.mark.parametrize("bad", ["1e19", "-1e19", "9223372036854.775808", "1e400", "NaN", "-inf"])
def test_to_micros_refusals_are_unchanged(bad: str) -> None:
    """Negative: the refusal and range rules hold."""
    with pytest.raises(RewardParseError):
        to_micros(bad)


# ------------------------------------------------------------------ results with null model_calls


def _api_finalized() -> dict:
    """A result the API finalizes itself (runner lost): no runner result, detail source api,
    `model_calls` null."""
    doc = json.loads((FIX / "platform_fault_pre_start.json").read_text())
    doc = copy.deepcopy(doc)
    doc.update(
        {
            "class": "failed",
            "model_calls": None,
            "detail": [
                {
                    "source": "api",
                    "code": "runner_lost",
                    "sandbox_id": None,
                    "seq": None,
                    "message": None,
                }
            ],
        }
    )
    return doc


def test_a_result_with_null_model_calls_is_read() -> None:
    """The client accepts `model_calls: null` wherever it reads a result."""
    validate_result(_api_finalized())


@pytest.mark.parametrize("bad", [{}, [], "none", 0, {"provider": "none"}])
def test_model_calls_is_still_null_or_the_full_object(bad) -> None:
    """Negative: only null or the complete object; the key itself stays required."""
    doc = _api_finalized()
    doc["model_calls"] = bad
    with pytest.raises(jsonschema.ValidationError):
        validate_result(doc)
    del doc["model_calls"]
    with pytest.raises(jsonschema.ValidationError):
        validate_result(doc)


def test_the_runner_never_builds_a_result_without_model_calls() -> None:
    """Negative: null is the API's form only; the runner's builder refuses it."""
    from chutes_sandboxes_runner.results import build_result

    with pytest.raises(ValueError):
        build_result(
            run_id="run-1",
            trial_id="trial-1",
            task_id="t",
            set_id="terminal-bench-2",
            attempt=1,
            harness={"name": "harbor", "version": "0.24.0"},
            grading={"mode": "shared", "label": SHARED_LABEL},
            sandboxes=[],
            claim=compute_claim(ClaimInputs(harness="harbor")),
            binding=None,
            parser=None,
            patch=None,
            model_calls=None,  # type: ignore[arg-type]
            started_at="2026-10-09T00:00:00Z",
            ended_at="2026-10-09T00:00:01Z",
        )


# ---------------------------------------------------------- the detail codes and the new schemas

from chutes_sandboxes_runner import budgets  # noqa: E402
from chutes_sandboxes_runner import results as res  # noqa: E402
from chutes_sandboxes_runner import sandbox_session as ss  # noqa: E402

RUN_DETAIL_CODES = {
    "runner": {"run_deadline"},
    "api": {"runner_unbound", "api_refused", "run_deadline"},
}
HEX = "ab" * 32
DIGEST = "sha256:" + "cd" * 32


@pytest.mark.parametrize(
    ("source", "code"), [(s, c) for s, codes in RUN_DETAIL_CODES.items() for c in sorted(codes)]
)
def test_run_detail_codes_join_their_sources(source: str, code: str) -> None:
    """``runner_unbound`` and ``api_refused`` under source ``api``, ``run_deadline`` under
    ``runner`` and ``api``; the Detail object keeps its five keys."""
    item = res.detail(source, code, sandbox_id="sbx-runner", seq=7)
    assert set(item) == {"source", "code", "sandbox_id", "seq", "message"}
    doc = res.build_result(**_result_args(res.Claim("failed", None, {}, [item])))
    validate_result(doc)


@pytest.mark.parametrize(
    ("source", "code"),
    [("runner", "runner_unbound"), ("runner", "api_refused"), ("td", "run_deadline")],
)
def test_run_detail_codes_are_refused_under_other_sources(source: str, code: str) -> None:
    with pytest.raises(ValueError):
        res.detail(source, code)


def test_agent_timeout_is_an_api_code_only() -> None:
    """The sandbox API's rule 3a detail ``agent_timeout`` (Harbor's agent-timeout cut, decided by
    the verifier's reward) is an SL-05 code under source ``api`` only, so a result the sandbox API
    publishes with it validates; the runner never writes it."""
    item = res.detail("api", "agent_timeout", sandbox_id="sbx-runner", seq=5190)
    doc = res.build_result(**_result_args(res.Claim("failed", None, {}, [item])))
    validate_result(doc)
    for source in ("runner", "td"):
        with pytest.raises(ValueError):
            res.detail(source, "agent_timeout")


def test_schema_detail_codes_equal_the_code_sets() -> None:
    schema = res.trial_result_schema()
    codes = schema["properties"]["detail"]["items"]["properties"]["code"]["enum"]
    assert set(codes) == res.TD_CODES | res.RUNNER_CODES | res.API_CODES
    assert len(codes) == len(set(codes))
    assert "run_deadline" in res.RUNNER_CODES


def _result_args(claim) -> dict:
    return dict(
        run_id="run-1",
        trial_id="trial-1",
        task_id="regex-log",
        set_id="terminal-bench-2",
        attempt=1,
        harness={"name": "harbor", "version": "0.24.0"},
        grading={"mode": "shared", "label": SHARED_LABEL},
        sandboxes=[{"sandbox_id": "sbx-a", "role": "agent"}],
        claim=claim,
        binding=None,
        parser=None,
        patch=None,
        model_calls={
            "provider": "chutes",
            "model": "moonshotai/Kimi-K2.6-TEE",
            "calls": 3,
            "failed_calls": 0,
            "prompt_tokens": 10,
            "completion_tokens": 5,
        },
        started_at="2026-10-13T12:00:00Z",
        ended_at="2026-10-13T12:05:00Z",
    )


def test_deadline_cut_claim_is_rule_2a_platform_fault() -> None:
    """SL-06 rule 2a, claim path: ``platform_fault`` with runner detail ``run_deadline`` first,
    unscored; its ``trial_result`` record lists the detail codes in order."""
    from chutes_sandboxes_runner import records
    from chutes_sandboxes_runner import sandbox_session as ss

    extra = [res.detail("runner", "harness_error", message="cut during the verifier")]
    claim = res.deadline_cut_claim(extra)
    assert claim.cls == "platform_fault" and claim.reward_micros is None
    assert [d["code"] for d in claim.detail] == ["run_deadline", "harness_error"]
    assert claim.detail[0]["source"] == "runner"
    doc = res.build_result(**_result_args(claim))
    validate_result(doc)
    kind, stage, data = records.trial_result(claim=doc)
    assert data["detail_codes"] == ["run_deadline", "harness_error"]
    assert data["class"] == "platform_fault" and data["reward_micros"] is None
    ss.validate_runner_record(records.runner_record(kind, stage, data))
    assert res.deadline_cut_claim().detail == [res.detail("runner", "run_deadline")]


# --- the run spec schema


def _identity(kind: str = "build") -> dict:
    if kind == "build":
        return {
            "kind": "build",
            "repository": "sandbox/tasks/terminal_bench_2/regex-log",
            "manifest_digest": DIGEST,
            "build_record_sha256": HEX,
        }
    return {
        "kind": "import",
        "repository": "sandbox/imports/swesmith/x",
        "manifest_digest": DIGEST,
        "source_reference": "docker.io/swebench/sweb.eval.x86_64.x:latest",
        "import_id": "imp-1",
    }


def _plan() -> dict:
    return {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": []},
        "grading": None,
    }


def run_spec(agent: str = "terminus-2", harness: str = "harbor", mode: str = "shared") -> dict:
    """A run spec v8 (run spec v2's shape: the requested and resolved TEE and the catalog
    statement in force) whose budgets come from ``budgets.py`` (the one definition)."""
    timeouts = {"build": 600, "setup": 360, "agent": 3600, "verifier": 900}
    rows = [
        {"task_id": task, "timeouts": dict(timeouts), "attempts_allowed": 2}
        for task in ("regex-log", "fix-code")
    ]
    bound = budgets.run_bound(rows, agent=agent, harness=harness, grading_mode=mode)
    tasks = []
    for order, (row, budget) in enumerate(zip(rows, bound.tasks, strict=True)):
        tasks.append(
            {
                "task_id": row["task_id"],
                "order": order,
                "attempts_allowed": 2,
                "timeouts": row["timeouts"],
                "budget": {
                    "attempt_seconds": budget.attempt_seconds,
                    "failed_attempt_seconds": budget.failed_attempt_seconds,
                },
                "tree_sha256": HEX,
                "images": {
                    "agent": _identity(),
                    "grader": _identity("import") if mode == "patch_transfer" else None,
                },
            }
        )
    model = None
    budget = None
    if agent != "oracle":
        model = {
            "provider": "chutes",
            "model": "moonshotai/Kimi-K2.6-TEE",
            "max_turns": None,
            "max_output_tokens": 16384,
            "max_input_tokens": None,
        }
        budget = {
            "trial": {"requests": 500, "tokens": 20_000_000},
            "run": {"requests": 20_000, "tokens": 400_000_000},
        }
    return {
        "schema": ss.RUN_SPEC_SCHEMA_V8,
        "run_id": "run-1",
        "created_at": "2026-10-13T12:00:00.000000Z",
        "client_nonce": "0f" * 16,
        "set": {
            "set_id": "terminal-bench-2",
            "harness": harness,
            "grading_mode": mode,
            "catalog_sha256": HEX,
            "candidate_catalog_sha256": HEX if agent == "oracle" else None,
            "catalog_statement_sha256": "5" * 64,
        },
        "agent": agent,
        "tasks": tasks,
        "egress": {
            "allow": [{"host": "pypi.org", "ports": [443]}],
            "plans": {"agent": _plan(), "grader": _plan() if mode == "patch_transfer" else None},
        },
        "model": model,
        "budget": budget,
        "parallel_trials": bound.parallel_trials,
        "limits": {
            "max_sandbox_members": 4 if agent == "oracle" else 6,
            "lifetime_seconds": budgets.LIFETIME_SECONDS,
            "worst_case_seconds": bound.worst_case_seconds,
            "run_deadline_seconds": bound.run_deadline_seconds,
        },
        "phase_budgets": budgets.phase_budgets(),
        "runner_image": {
            "repository": "sandbox/runner/harbor",
            "manifest_digest": DIGEST,
            "build_record_sha256": HEX,
        },
        "tee_requested": "any",
        "tee_type": "tdx",
    }


@pytest.mark.parametrize(
    ("agent", "harness", "mode"),
    [
        ("terminus-2", "harbor", "shared"),
        ("terminus-2", "harbor", "patch_transfer"),
        ("oracle", "harbor", "patch_transfer"),
        ("oracle", "harbor", "shared"),
    ],
)
def test_run_spec_schema_accepts_budget_computed_specs(agent, harness, mode) -> None:
    res.validate_run_spec(run_spec(agent, harness, mode))


def _mutated(path: list, value, spec: dict | None = None) -> dict:
    doc = copy.deepcopy(spec or run_spec())
    node = doc
    for key in path[:-1]:
        node = node[key]
    if value is _DELETE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return doc


_DELETE = object()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["phase_budgets", "run_overhead_seconds"], 2520),  # not the frozen constant (2,580)
        (["phase_budgets", "extra"], 1),
        (["client_nonce"], "0f" * 7),  # under 16 bytes
        (["client_nonce"], "0F" * 16),
        (["client_nonce"], "0f" * 16 + "a"),
        (["agent"], "codex"),
        (["set", "grading_mode"], "remote"),
        (["model"], None),  # a model run carries its model
        (["tasks"], []),
        (["tasks", 0, "attempts_allowed"], 3),
        (["tasks", 0, "timeouts"], {"build": 600, "setup": 360, "agent": 3600}),
        (["tasks", 0, "timeouts"], {"lifetime": 7200, "build": 1}),
        (["tasks", 0, "budget", "attempt_seconds"], 1.5),
        (["tasks", 0, "images", "agent"], {**_identity(), "source_reference": "x"}),
        (["tasks", 0, "images", "agent", "kind"], "import"),
        (["tasks", 0, "images", "agent", "repository"], "docker.io/library/python"),
        (["egress", "plans", "agent"], {"schema": "chutes.sandbox-egress-plan.v0"}),
        (["runner_image", "repository"], "sandbox/tasks/x"),
        (["limits", "run_deadline_seconds"], _DELETE),
        (["extra"], 1),
    ],
)
def test_run_spec_schema_refusals(path, value) -> None:
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(_mutated(path, value))


def test_run_spec_oracle_runs_carry_no_model_or_budget() -> None:
    oracle = run_spec("oracle", "harbor", "patch_transfer")
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(dict(oracle, model=run_spec()["model"]))
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(dict(oracle, budget=run_spec()["budget"]))
    tasks = [dict(oracle["tasks"][0], order=n, task_id=f"t-{n}") for n in range(21)]
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(dict(oracle, tasks=tasks))


def test_the_runner_takes_exactly_the_versions_producers_emit() -> None:
    """The runner validates run specs v6-v9 by their field schemas (the shared module's
    one table); a v1-v5 spec is verified as stored, by digest, and the runner refuses it."""
    assert (
        res.RUN_SPEC_SCHEMA_IDS
        == ss.RUN_SPEC_SCHEMAS_EMITTED
        == (
            ss.RUN_SPEC_SCHEMA_V6,
            ss.RUN_SPEC_SCHEMA_V7,
            ss.RUN_SPEC_SCHEMA_V8,
            ss.RUN_SPEC_SCHEMA_V9,
        )
    )
    for schema_id in (
        ss.RUN_SPEC_SCHEMA,
        ss.RUN_SPEC_SCHEMA_V2,
        ss.RUN_SPEC_SCHEMA_V3,
        ss.RUN_SPEC_SCHEMA_V4,
        ss.RUN_SPEC_SCHEMA_V5,
    ):
        with pytest.raises(jsonschema.ValidationError, match="not a run spec"):
            res.validate_run_spec({"schema": schema_id})


@pytest.mark.parametrize("schema_id", res.RUN_SPEC_SCHEMA_IDS)
def test_run_spec_phase_budget_keys_are_budgets_py(schema_id) -> None:
    schema = res.schema_document(schema_id)
    assert schema["$id"] == schema["properties"]["schema"]["const"] == schema_id
    assert schema["properties"]["phase_budgets"]["required"] == list(budgets.PHASE_KEYS)
    assert "session_start" in budgets.PHASE_KEYS
    assert (
        schema["properties"]["phase_budgets"]["properties"]["run_overhead_seconds"]["const"]
        == budgets.RUN_OVERHEAD_SECONDS
    )
    if ss.run_spec_shape({"schema": schema_id}) != ss.RUN_SPEC_SCHEMA_V5:  # v6: QA items
        assert schema["properties"]["tasks"]["maxItems"] == budgets.MAX_RUN_TASKS


# --- run spec v8 (v2's shape)


def run_spec_v8(
    agent: str = "terminus-2",
    harness: str = "harbor",
    mode: str = "shared",
    *,
    tee_requested: str = "any",
    tee_type: str = "tdx",
) -> dict:
    """A run spec v8 with the requested and resolved TEE given."""
    spec = run_spec(agent, harness, mode)
    spec.update(tee_requested=tee_requested, tee_type=tee_type)
    return spec


@pytest.mark.parametrize(
    ("requested", "resolved"),
    [("any", "tdx"), ("any", "sev-snp"), ("tdx", "tdx"), ("sev-snp", "sev-snp")],
)
def test_run_spec_v2_accepts_each_allowed_tee(requested, resolved) -> None:
    res.validate_run_spec(run_spec_v8(tee_requested=requested, tee_type=resolved))
    oracle = run_spec_v8("oracle", "harbor", "shared", tee_requested=requested, tee_type=resolved)
    res.validate_run_spec(oracle)


def _without_served_catalog(spec: dict) -> dict:
    """A spec on no served task list (``set.catalog_sha256`` null), as the shared v3 corpus
    writes."""
    return _mutated(["set", "catalog_sha256"], None, spec)


def test_run_spec_v2_takes_a_null_statement_digest_only_without_a_served_catalog() -> None:
    """``set.catalog_statement_sha256`` is the sha256 of the statement envelope in force, so a run
    on the served task list (``catalog_sha256`` a sha256) names it. The key is required; it may be
    null only when ``catalog_sha256`` is null too (the shared v3 corpus, and a candidate run without
    a loaded statement)."""
    res.validate_run_spec(
        _mutated(["set", "catalog_statement_sha256"], None, _without_served_catalog(run_spec_v8()))
    )
    oracle = run_spec_v8("oracle", "harbor", "patch_transfer")
    res.validate_run_spec(
        _mutated(["set", "catalog_statement_sha256"], None, _without_served_catalog(oracle))
    )
    res.validate_run_spec(_without_served_catalog(oracle))  # a statement in force, no catalog
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(_mutated(["set", "catalog_statement_sha256"], _DELETE, run_spec_v8()))
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(
            _mutated(
                ["set", "catalog_statement_sha256"], _DELETE, _without_served_catalog(run_spec_v8())
            )
        )


@pytest.mark.parametrize("agent", ["terminus-2", "oracle"])
def test_run_spec_v2_on_the_served_catalog_names_the_statement_in_force(agent) -> None:
    """A spec whose ``catalog_sha256`` names the served task list and whose
    ``catalog_statement_sha256`` is null names no statement, and the verifier's R3 would have
    nothing to compare ``sets.statement.json`` against; the schema refuses it."""
    spec = run_spec_v8(agent, "harbor", "shared")
    spec["set"]["catalog_sha256"] = "a" * 64
    res.validate_run_spec(spec)
    with pytest.raises(jsonschema.ValidationError, match="catalog_statement_sha256|None"):
        res.validate_run_spec(_mutated(["set", "catalog_statement_sha256"], None, spec))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["tee_requested"], _DELETE),
        (["tee_type"], _DELETE),
        (["tee_requested"], "amd"),
        (["tee_type"], "any"),  # the resolved TEE is one TEE
        (["tee_type"], "SEV-SNP"),
        (["set", "catalog_statement_sha256"], _DELETE),
        (["set", "catalog_statement_sha256"], "5" * 63),
        (["schema"], ss.RUN_SPEC_SCHEMA_V9),
    ],
)
def test_run_spec_v2_refusals(path, value) -> None:
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(_mutated(path, value, run_spec_v8()))


@pytest.mark.parametrize(("requested", "resolved"), [("tdx", "sev-snp"), ("sev-snp", "tdx")])
def test_run_spec_v2_refuses_a_tee_the_request_does_not_allow(requested, resolved) -> None:
    """J12's first clause in the schema: a run created with a named TEE resolved to the other."""
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(run_spec_v8(tee_requested=requested, tee_type=resolved))


def test_an_unknown_run_spec_schema_is_refused() -> None:
    for doc in ({}, [], dict(run_spec(), schema="chutes.sandbox-run-spec.v0"), "spec"):
        with pytest.raises(jsonschema.ValidationError):
            res.validate_run_spec(doc)


# --- run spec v9 (v3's shape)

ISOLATED = {"mode": "isolated"}


def _shared(scope: str = "trial", slot_class: str = "medium", opt_in: bool = True) -> dict:
    return {
        "mode": "shared_vm",
        "scope": scope,
        "slot_class": slot_class,
        "agent_grader_opt_in": opt_in,
    }


def run_spec_v9(
    agent: str = "terminus-2",
    harness: str = "harbor",
    mode: str = "patch_transfer",
    *,
    boundary: dict | None = None,
    **tee: str,
) -> dict:
    """A run spec v9: v8 plus the signed ``boundary`` (isolated unless given)."""
    spec = run_spec_v8(agent, harness, mode, **tee)
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V9
    spec["boundary"] = copy.deepcopy(ISOLATED if boundary is None else boundary)
    return spec


@pytest.mark.parametrize(
    ("agent", "harness", "mode"),
    [
        ("terminus-2", "harbor", "shared"),
        ("terminus-2", "harbor", "patch_transfer"),
        ("oracle", "harbor", "patch_transfer"),
        ("oracle", "harbor", "shared"),
    ],
)
def test_run_spec_v3_takes_the_isolated_boundary_for_every_run(agent, harness, mode) -> None:
    """Isolated is every run's boundary unless the caller asked for another."""
    res.validate_run_spec(run_spec_v9(agent, harness, mode))
    res.validate_run_spec(
        run_spec_v9(agent, harness, mode, tee_requested="sev-snp", tee_type="sev-snp")
    )


@pytest.mark.parametrize("slot_class", ["small", "medium", "large"])
@pytest.mark.parametrize(
    ("agent", "boundary"),
    [
        ("oracle", _shared("trial", opt_in=False)),  # oracle runs pack freely
        ("oracle", _shared("trial", opt_in=True)),
        ("oracle", _shared("run", opt_in=False)),
        ("oracle", _shared("run", opt_in=True)),
        ("terminus-2", _shared("trial", opt_in=True)),  # opted in, labelled
    ],
    ids=["oracle-trial", "oracle-trial-opted", "oracle-run", "oracle-run-opted", "model-trial"],
)
def test_run_spec_v3_takes_each_allowed_shared_boundary(agent, boundary, slot_class) -> None:
    res.validate_run_spec(
        run_spec_v9(
            agent, "harbor", "patch_transfer", boundary=dict(boundary, slot_class=slot_class)
        )
    )


@pytest.mark.parametrize(
    ("agent", "mode", "boundary"),
    [
        ("terminus-2", "patch_transfer", _shared("run", opt_in=True)),  # R9, opted in or not
        ("terminus-2", "patch_transfer", _shared("run", opt_in=False)),
        ("oracle", "shared", _shared("trial", opt_in=False)),  # R10: one sandbox per trial
        ("terminus-2", "shared", _shared("trial", opt_in=True)),
        ("oracle", "shared", _shared("run", opt_in=False)),
        ("terminus-2", "patch_transfer", _shared("trial", opt_in=False)),  # R13
    ],
    ids=["r9-opted", "r9", "r10-oracle", "r10-model", "r10-run-scope", "r13"],
)
def test_run_spec_v3_refuses_the_boundaries_r9_r10_and_r13_refuse(agent, mode, boundary) -> None:
    """R9: the run scope is for the oracle agent only; R10: a shared VM needs a patch_transfer
    set; R13: a model agent shares a VM with its grader only on the caller's explicit opt-in."""
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(run_spec_v9(agent, "harbor", mode, boundary=boundary))


@pytest.mark.parametrize(
    "boundary",
    [
        _DELETE,
        None,
        {},
        {"mode": "shared"},  # the grading mode's word, never a boundary
        {"mode": "isolated", "scope": "trial"},
        {"mode": "isolated", "agent_grader_opt_in": False},
        {**_shared(), "trust_domain": "mine"},  # run-owned sandboxes carry no domain name
        {k: v for k, v in _shared().items() if k != "agent_grader_opt_in"},
        {k: v for k, v in _shared().items() if k != "scope"},
        {k: v for k, v in _shared().items() if k != "slot_class"},
        _shared(scope="job"),
        _shared(slot_class="huge"),
        {**_shared(), "agent_grader_opt_in": 1},
        {**_shared(), "agent_grader_opt_in": "true"},
        {**_shared(), "agent_grader_opt_in": None},
        {
            "mode": "Shared_vm",
            "scope": "trial",
            "slot_class": "medium",
            "agent_grader_opt_in": True,
        },
    ],
)
def test_run_spec_v3_refuses_a_malformed_boundary(boundary) -> None:
    spec = run_spec_v9()
    if boundary is _DELETE:
        del spec["boundary"]
    else:
        spec["boundary"] = boundary
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(spec)


def test_a_v2_spec_carries_no_boundary() -> None:
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(dict(run_spec_v8(), boundary=ISOLATED))
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_spec(dict(run_spec_v9(), schema=ss.RUN_SPEC_SCHEMA_V8))


@pytest.mark.parametrize("agent", ["oracle", "terminus-2"])
@pytest.mark.parametrize("mode", ["shared", "patch_transfer"])
@pytest.mark.parametrize(
    "boundary",
    [ISOLATED]
    + [_shared(scope, "small", opt_in) for scope in ("trial", "run") for opt_in in (True, False)]
    + [{"mode": "shared_vm"}, {"mode": "isolated", "scope": "run"}],
)
def test_the_run_spec_v3_schema_agrees_with_the_shared_boundary_rule(agent, mode, boundary) -> None:
    """J14 rule 1 is ``run_boundary_refusal`` (the shared module); the schema accepts a boundary
    exactly when that rule does, for each agent kind and grading mode, so a spec the runner
    takes never fails J14 rule 1 and the reverse."""
    spec = run_spec_v9(agent, "harbor", mode, boundary=boundary)
    try:
        res.validate_run_spec(spec)
        accepted = True
    except jsonschema.ValidationError:
        accepted = False
    assert accepted == (ss.run_boundary_refusal(boundary, agent=agent, grading_mode=mode) is None)


def test_the_run_spec_v9_schema_is_v8_plus_the_boundary() -> None:
    """Run spec v9 = v8 plus ``boundary`` (v3's shape over v2's), nothing else; its conditionals are
    v8's, then R10, R9 and R13."""
    v2 = res.schema_document(ss.RUN_SPEC_SCHEMA_V8)
    v3 = res.schema_document(ss.RUN_SPEC_SCHEMA_V9)
    assert v3["$id"] == ss.RUN_SPEC_SCHEMA_V9 == "chutes.sandbox-run-spec.v9"
    assert ss.run_spec_shape({"schema": ss.RUN_SPEC_SCHEMA_V9}) == ss.RUN_SPEC_SCHEMA_V3
    assert ss.run_spec_shape({"schema": ss.RUN_SPEC_SCHEMA_V8}) == ss.RUN_SPEC_SCHEMA_V2
    assert v3["required"] == v2["required"] + ["boundary"]
    assert set(v3["properties"]) == set(v2["properties"]) | {"boundary"}
    assert v3["properties"]["schema"] == {"const": "chutes.sandbox-run-spec.v9"}
    for name in set(v2["properties"]) - {"schema"}:
        assert v3["properties"][name] == v2["properties"][name], name
    assert v3["$defs"] == v2["$defs"]
    assert v3["allOf"][: len(v2["allOf"])] == v2["allOf"]
    added = v3["allOf"][len(v2["allOf"]) :]
    assert [rule["then"] for rule in added] == [
        {"properties": {"set": {"properties": {"grading_mode": {"const": "patch_transfer"}}}}},
        {"properties": {"agent": {"const": "oracle"}}},
        {"properties": {"boundary": {"properties": {"agent_grader_opt_in": {"const": True}}}}},
    ]
    isolated, shared = v3["properties"]["boundary"]["oneOf"]
    assert isolated["required"] == ["mode"] and isolated["additionalProperties"] is False
    assert shared["properties"]["slot_class"] == {"enum": ["small", "medium", "large"]}
    assert shared["properties"]["scope"] == {"enum": ["trial", "run"]}


# --- the run manifest schema

SID = "780c77ab-6461-4bed-8ae1-c2ac0d0fe965"


def run_manifest(**overrides) -> dict:
    doc = {
        "schema": "chutes.sandbox-run-manifest.v1",
        "run_id": "run-1",
        "run_spec_sha256": HEX,
        "client_nonce": None,
        "runner": {
            "sandbox_id": SID,
            "session_sha256": HEX,
            "image_digest": DIGEST,
            "build_record_sha256": HEX,
        },
        "limits": {
            "max_input_tokens": 262144,
            "max_output_tokens": 16384,
            "max_sandbox_members": 6,
        },
        "tasks": [
            {
                "task_id": "regex-log",
                "attempts": [
                    {
                        "trial_id": "trial-1",
                        "attempt": 1,
                        "state": "finished",
                        "result_sha256": HEX,
                        "class": "completed",
                        "reward_micros": 1_000_000,
                        "sandboxes": [{"sandbox_id": SID, "role": "agent", "session_sha256": HEX}],
                    }
                ],
            },
            {"task_id": "never-started", "attempts": []},
        ],
        "model_calls": {
            "logical": 3,
            "wire_attempts": 4,
            "completed": 3,
            "failed": 1,
            "unknown": 0,
            "withheld": 0,
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "metadata_calls": 1,
        },
        "bodies": {"count": 8, "bytes": 4096},
        "chain_head": {"seq": 41, "chain_sha256": HEX},
        "stopped": None,
        "stopped_detail": None,
        "deadline": None,
        "status": "completed",
        "finished_at": "2026-10-13T13:00:00.000000Z",
    }
    doc.update(overrides)
    return doc


def test_run_manifest_schema_accepts_the_shapes() -> None:
    res.validate_run_manifest(run_manifest())
    res.validate_run_manifest(
        run_manifest(
            stopped="deadline",
            stopped_detail="result_post_failed:TimeoutError",  # the earlier cause
            deadline={"source": "api_signal", "elapsed_seconds": 83_510},
            status="failed",
        )
    )
    res.validate_run_manifest(run_manifest(stopped="trial_fault", stopped_detail="KeyError"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"stopped": "cancel_not_stopped", "stopped_detail": None},  # dropped
        {"stopped": "deadline"},  # no deadline object
        {"deadline": {"source": "runner_clock", "elapsed_seconds": 1}},  # stopped is not deadline
        {"stopped": "budget", "deadline": {"source": "runner_clock", "elapsed_seconds": 1}},
        {"stopped_detail": "TimeoutError"},  # a detail without a stop cause
        {"stopped": "trial_fault", "stopped_detail": "E" * 257},
        {"stopped": "trial_fault", "stopped_detail": 'HTTP 500 {"error": "body"}'},
        {"stopped": "trial_fault", "stopped_detail": ""},
        {"status": "running"},
        {"chain_head": {"seq": -1, "chain_sha256": HEX}},
        {"client_nonce": "xyz"},
    ],
)
def test_run_manifest_schema_refusals(overrides) -> None:
    with pytest.raises(jsonschema.ValidationError):
        res.validate_run_manifest(run_manifest(**overrides))


def test_run_manifest_attempt_states() -> None:
    doc = run_manifest()
    attempt = doc["tasks"][0]["attempts"][0]
    for state, ok in (("running", False), ("finished", True), ("posted", False), ("cut", False)):
        attempt["state"] = state
        if ok:
            res.validate_run_manifest(doc)
        else:
            with pytest.raises(jsonschema.ValidationError):
                res.validate_run_manifest(doc)
    attempt.update(state="running", result_sha256=None, **{"class": None}, reward_micros=None)
    res.validate_run_manifest(doc)


def test_the_schemas_are_package_data() -> None:
    from importlib import resources

    names = {p.name for p in resources.files("chutes_sandboxes").joinpath("schemas").iterdir()}
    assert {
        "trial-result.v1.json",
        "run-spec.v6.json",
        "run-spec.v7.json",
        "run-spec.v8.json",
        "run-spec.v9.json",
        "run-manifest.v1.json",
    } <= names
    # v1-v5 are verified by digest only: no field schema ships for them.
    assert not {f"run-spec.v{n}.json" for n in range(1, 6)} & names
    for schema_id, name in res.SCHEMA_FILES.items():
        assert name in names
        document = res.schema_document(schema_id)
        assert document["$id"] == schema_id
        jsonschema.Draft202012Validator.check_schema(document)


CORPUS_V3 = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden"


@pytest.mark.parametrize(
    "path",
    sorted(CORPUS_V3.glob("*.json")),
    ids=lambda path: f"{path.parent.parent.name}/{path.stem}",
)
def test_the_d0_corpus_specs_and_manifests_validate(path: Path) -> None:
    """The D0 corpus (byte copies of the shared goldens) holds the run specs and manifests the
    shared evaluator checks. The v3 corpus holds run specs v8 (v2's shape), which validate against
    this package's schema."""
    view = json.loads(path.read_text())["view"]
    assert view["spec"]["schema"] == ss.RUN_SPEC_SCHEMA_V8
    res.validate_run_spec(view["spec"])
    if view.get("manifest") is not None:
        res.validate_run_manifest(view["manifest"])
