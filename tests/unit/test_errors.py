"""Outcome error types and the agent-role-only classification."""

from __future__ import annotations

import itertools

import pytest

from chutes_sandboxes.errors import (
    UNSET,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
    failure_class,
    make_failure,
)

AGENT_STATES = {"known_false": False, "true": True, "unknown_null": None, "unreadable": UNSET}
FAILURE_POINTS = ["create", "attestation", "exec", "read", "teardown"]
GRADER_STATES = ["absent", "running_started_true"]


def test_only_platform_fault_is_retryable() -> None:
    assert ChutesPlatformFault("x").retryable is True
    assert ChutesScoredFailure("x").retryable is False
    assert ChutesRequestError("x").retryable is False
    assert ChutesSandboxError("x").retryable is False


@pytest.mark.parametrize(
    ("agent_state", "failure_point", "grader"),
    list(itertools.product(AGENT_STATES, FAILURE_POINTS, GRADER_STATES)),
)
def test_classification_table(agent_state: str, failure_point: str, grader: str) -> None:
    # The grader's flag is never an input; the table asserts the class does not depend on it.
    flag = AGENT_STATES[agent_state]
    cls = failure_class(agent_created=True, agent_candidate_started=flag)
    expected = ChutesPlatformFault if flag is False else ChutesScoredFailure
    assert cls is expected, (agent_state, failure_point, grader)
    err = make_failure(
        f"{failure_point}_failed",
        agent_created=True,
        agent_candidate_started=flag,
        sandbox_id="sbx-agent",
    )
    assert type(err) is expected
    assert err.retryable is (expected is ChutesPlatformFault)


def test_grader_running_and_agent_attestation_failing_is_platform_fault() -> None:
    grader_started = True  # the grader entered `agent` at begin under "none"
    assert grader_started
    err = make_failure("attestation_failed", agent_created=True, agent_candidate_started=False)
    assert isinstance(err, ChutesPlatformFault)


def test_agent_started_and_grader_failing_is_scored_failure() -> None:
    err = make_failure("grader_exec_failed", agent_created=True, agent_candidate_started=True)
    assert isinstance(err, ChutesScoredFailure)


def test_no_agent_sandbox_is_platform_fault() -> None:
    assert failure_class(agent_created=False) is ChutesPlatformFault


def test_classes_override_maps_by_base_name() -> None:
    class VfPlatform(ChutesPlatformFault):
        pass

    class VfScored(ChutesScoredFailure):
        pass

    classes = {"ChutesPlatformFault": VfPlatform, "ChutesScoredFailure": VfScored}
    assert (
        type(make_failure("a", agent_created=True, agent_candidate_started=False, classes=classes))
        is VfPlatform
    )
    assert (
        type(make_failure("a", agent_created=True, agent_candidate_started=None, classes=classes))
        is VfScored
    )


def test_error_fields() -> None:
    err = ChutesScoredFailure("timed_out", "exec timed out", sandbox_id="s1", request_id="r1")
    assert (err.error_code, err.message, err.sandbox_id, err.request_id) == (
        "timed_out",
        "exec timed out",
        "s1",
        "r1",
    )
    assert "timed_out" in str(err)


def test_reclassify_only_ever_moves_towards_scored() -> None:
    from chutes_sandboxes.errors import reclassify

    fault = ChutesPlatformFault("transport_error", "x", sandbox_id="s")
    assert reclassify(fault, agent_candidate_started=False) is fault
    for flag in (True, None, UNSET):
        moved = reclassify(fault, agent_candidate_started=flag)
        assert type(moved) is ChutesScoredFailure and moved.error_code == "transport_error"
    scored = ChutesScoredFailure("timed_out")
    assert reclassify(scored, agent_candidate_started=False) is scored
