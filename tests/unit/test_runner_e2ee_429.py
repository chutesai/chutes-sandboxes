"""A Chutes TEE model's encrypted calls against Chutes' invoke route and its three 429s (a fake
Chutes behind the runner TD's transport seam, as tests/unit/test_runner_e2ee.py):

- a trial's calls stay on the attested instance that answered its previous call, and the run's
  trials spread over the attested instances the listing names (the least recently chosen first,
  a random draw among those never chosen), every attestation and nonce rule kept;
- an instance at capacity (chutes-api's JSON ``detail`` "Instance is at maximum capacity, try
  again later") is no instance failure: no cool-down, no latch; the call goes at once to another
  attested instance, and only with none does it wait as for any 429; one still at capacity at
  its deadline latches naming the 429 as before;
- the edge's per-address page (nginx's HTML) waits with the jittered backoff and is resent;
- each 429 attempt's outcome names its kind (``upstream_429_nginx_html``, ``_api_user_json``,
  ``_api_instance_json``, ``_other``) and so does the runner journal; the stored body is its
  evidence (``gate.refusal_kind`` over it gives the same kind)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss

from chutes_sandboxes.e2ee.listing import parse_listing
from tests.fakes import e2ee as e2ee_fakes
from tests.fakes.e2ee import CHUTE, MODEL
from tests.fakes.runner_td import records_of, trial_result
from tests.unit.test_gate_retry import NGINX_429
from tests.unit.test_runner_e2ee import (  # noqa: F401 (the module's autouse fixtures)
    IDS,
    _fast_resends,
    _listing_rate_apart,
    body,
    e2ee_td,
    make_chutes,
    of,
    outcomes,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
A, B = IDS
CAPACITY = {"detail": "Instance is at maximum capacity, try again later"}
PER_USER = {"detail": "Rate limit exceeded. Try again later."}


def capacity() -> httpx.Response:
    return httpx.Response(429, json=CAPACITY)


def nginx() -> httpx.Response:
    return httpx.Response(429, headers={"content-type": "text/html"}, content=NGINX_429)


def answering(chutes, answers: dict[str, list[httpx.Response]]) -> None:
    """The fake's invoke, but an invoke to an instance named in ``answers`` takes that
    instance's next queued answer first (each used once), as Chutes' route answers for it."""
    inner = chutes.invoke

    def invoke(request: httpx.Request) -> httpx.Response:
        queue = answers.get(request.headers.get("x-instance-id", ""))
        if queue:
            chutes.requests.append(request)
            return queue.pop(0)
        return inner(request)

    chutes.invoke = invoke


def calling(calls: int, seen: dict[str, Any]):
    """A trial runner making ``calls`` chat calls; it keeps the run's attestation and the
    trial's gate state for the test."""

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(calls):
            try:
                await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
            except gate_module.GateRefused:
                break
        seen["attestation"] = gate.e2ee
        seen["state"] = gate.state
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    return runner


def spy_waits(monkeypatch) -> list[float]:
    """The chat retry waits the gate takes (each through ``jittered``)."""
    waits: list[float] = []
    real = gate_module.jittered

    def jittered(delay: float, draw: float) -> float:
        waits.append(delay)
        return real(delay, draw)

    monkeypatch.setattr(gate_module, "jittered", jittered)
    return waits


def attempts(td) -> list[tuple[str, int | None, str | None]]:
    """Each chat wire attempt: its instance, its answer's status and its error code."""
    found = outcomes(td)
    return [
        (
            chat["e2ee"]["instance_id"],
            found[chat["call_id"]]["http_status"],
            found[chat["call_id"]]["error_code"],
        )
        for chat in of(td, "chat")
    ]


# ------------------------------------------------------------------ the kinds


@pytest.mark.parametrize(
    ("raw", "headers", "kind"),
    [
        (NGINX_429, {"Content-Type": "text/html"}, gate_module.NGINX_HTML),
        (NGINX_429, {}, gate_module.NGINX_HTML),
        (b"<!DOCTYPE html><title>429</title>", {}, gate_module.NGINX_HTML),
        (json.dumps(CAPACITY).encode(), {}, gate_module.API_INSTANCE_JSON),
        (json.dumps(PER_USER).encode(), {}, gate_module.API_USER_JSON),
        (b'{"detail":"Free models limit reached for today"}', {}, gate_module.API_USER_JSON),
        (b'{"error":"too many"}', {}, gate_module.OTHER_429),
        (b"[1, 2]", {}, gate_module.OTHER_429),
        (b"", {}, gate_module.OTHER_429),
        (b"slow down", {"content-type": "text/plain"}, gate_module.OTHER_429),
        (b" " * (gate_module.MAX_CLASSIFIED_BYTES + 1), {}, gate_module.OTHER_429),
    ],
)
def test_a_429s_kind_comes_from_its_body(raw, headers, kind) -> None:
    assert gate_module.refusal_kind(raw, headers) == kind


async def test_each_429_kind_is_named_in_its_outcome_and_the_journal(
    tmp_path, monkeypatch, caplog
) -> None:
    """One call meets the four kinds in turn, then completes: each attempt's outcome names its
    kind, the journal names it with the instance, the stored body classifies the same, the 429s
    are charged nothing and the call is no failed call."""
    caplog.set_level("WARNING", logger="chutes_sandboxes_runner.gate")
    chutes = make_chutes(2)
    chutes.invoke_answers.extend(
        [
            nginx(),
            httpx.Response(429, json=PER_USER),
            capacity(),
            httpx.Response(429, content=b""),
        ]
    )
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    codes = [code for _, _, code in attempts(td)]
    assert codes == [
        "upstream_429_nginx_html",
        "upstream_429_api_user_json",
        "upstream_429_api_instance_json",
        "upstream_429_other",
        None,
    ]
    found = outcomes(td)
    for chat, code in zip(of(td, "chat")[:4], codes, strict=False):
        stored = body(td, found[chat["call_id"]]["response_sha256"])
        assert f"upstream_429_{gate_module.refusal_kind(stored)}" == code
    lines = [r.getMessage() for r in caplog.records if "upstream 429 (" in r.getMessage()]
    assert [line.split("(")[1].split(")")[0] for line in lines] == [
        "nginx_html",
        "api_user_json",
        "api_instance_json",
        "other",
    ]
    trial = of(td, "chat")[0]["trial_id"]
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    assert ss.model_call_charges(td.records, trial, stored=stored)["tokens"] == 10
    counted = ss.model_calls_aggregate(td.records, trial)
    assert (counted["calls"], counted["failed_calls"]) == (1, 0)
    for record in td.records:
        ss.validate_runner_record(record)


# ------------------------------------------------------------------ the trial's instance


def two_listed(draw=None) -> attest.ModelAttestation:
    """A run's attestation with A and B attested on a fresh listing, neither chosen yet;
    ``draw`` in place of the run's random draw when given."""
    kw = {"draw": draw} if draw is not None else {}
    session = attest.ModelAttestation(
        gate=None,
        model=MODEL,
        chute_id=CHUTE,
        session_sha256="0" * 64,
        deps=attest.Deps(monotonic=lambda: 0.0, **kw),
    )
    listed = [e2ee_fakes.Instance(instance_id=iid, label=f"r-{n}") for n, iid in enumerate(IDS)]
    session.listing = parse_listing(e2ee_fakes.listing_body(*listed), CHUTE)
    for inst in listed:
        session.verified[(inst.instance_id, inst.e2e_pubkey)] = "c0001"
    return session


def bad_gateway() -> httpx.Response:
    return httpx.Response(502, json={"detail": "bad gateway"})


async def test_a_trials_second_call_reuses_its_first_instance(tmp_path) -> None:
    """Three calls of one trial, two attested instances listed: every call after the first goes
    to the instance that answered the first, though the other was never chosen. Each call still
    has its own unused nonce of a listing and its instance's verdict."""
    chutes = make_chutes(2)
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(3, seen))
    await asyncio.wait_for(td.start(), 60)
    assert [call["instance_id"] for call in chutes.invoked] == [A, A, A]
    chats = of(td, "chat")
    assert len({chat["e2ee"]["nonce"] for chat in chats}) == 3
    evidence = {e["call_id"] for e in of(td, "evidence")}
    assert {chat["e2ee"]["evidence_call_id"] for chat in chats} <= evidence
    assert seen["state"].last_instance == A and B not in seen["attestation"].picked


@pytest.mark.parametrize(
    ("refusal", "code"),
    [(capacity, "upstream_429_api_instance_json"), (bad_gateway, "upstream_502")],
    ids=["at capacity (429)", "bad gateway (502)"],
)
async def test_after_a_fallback_the_trial_stays_on_the_instance_that_answered(
    tmp_path, refusal, code
) -> None:
    """A answers the trial's first call. A refuses its second (at capacity, or 502), which goes
    on to B and is answered there. The third call goes to B, the instance that answered the
    previous call, though A is now the run's least recently chosen and free (its capacity
    back-off ended)."""
    chutes = make_chutes(2)
    seen: dict[str, Any] = {}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        answering(chutes, {A: [refusal()]})
        await gate.chat([{"role": "user", "content": "two"}], max_tokens=64)
        gate.e2ee.busy.clear()  # A's capacity back-off ended
        await gate.chat([{"role": "user", "content": "three"}], max_tokens=64)
        seen["attestation"], seen["state"] = gate.e2ee, gate.state
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    status = int(code.split("_")[1])
    assert attempts(td) == [(A, 200, None), (A, status, code), (B, 200, None), (B, 200, None)]
    state, attestation = seen["state"], seen["attestation"]
    assert state.last_instance == B and not state.latched
    assert attestation.picked[A] < attestation.picked[B]


async def test_two_trials_of_a_run_spread_then_each_keeps_its_instance(tmp_path) -> None:
    """Two trials of one run, one after the other (``parallel=1``), two calls each: the first
    trial's calls stay on its first instance, the second trial's first call goes to the instance
    the run has not chosen yet, and its next call stays there (the run's least recently chosen
    alone would alternate each trial's calls)."""
    chutes = make_chutes(2)
    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=calling(2, {}),
        task_ids=["task-0", "task-1"],
        parallel=1,
    )
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    assert [chat["e2ee"]["instance_id"] for chat in chats] == [A, A, B, B]
    trials = [chat["trial_id"] for chat in chats]
    assert trials[0] == trials[1] != trials[2] == trials[3]


def test_instances_never_chosen_are_taken_in_a_random_order_across_fresh_runs() -> None:
    """A fresh run's first pick among instances it never chose follows the random draw, not the
    listing's order: draws favouring the second listed give B, the reverse A, and over fresh
    runs with the run's own draw (``random.random``) both come first."""
    assert two_listed(draw=iter([0.9, 0.1]).__next__)._pick(set()).instance_id == B
    assert two_listed(draw=iter([0.1, 0.9]).__next__)._pick(set()).instance_id == A
    assert {two_listed()._pick(set()).instance_id for _ in range(64)} == {A, B}


def test_the_trials_instance_ranks_after_the_calls_avoid_and_the_capacity_back_off() -> None:
    """The trial's previous instance comes before the least recently chosen, and after the
    call's ``avoid`` and the run's capacity back-off."""
    session = two_listed()
    session.picked, session.picks = {A: 2, B: 1}, 2  # B the least recently chosen
    assert session._pick(set(), prefer=A).instance_id == A
    assert session._pick({A}, prefer=A).instance_id == B
    session.capacity(A)
    assert session._pick(set(), prefer=A).instance_id == B


async def test_an_instance_at_capacity_is_passed_over_though_it_answered_the_trials_last_call(
    tmp_path,
) -> None:
    """A answered the trial's first call, then the run met A at capacity (its back-off): the
    trial's second call goes to B, nothing more is sent to A, and the third stays on B."""
    chutes = make_chutes(2)
    seen: dict[str, Any] = {}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        gate.e2ee.capacity(A)
        for word in ("two", "three"):
            await gate.chat([{"role": "user", "content": word}], max_tokens=64)
        seen["state"] = gate.state
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert attempts(td) == [(A, 200, None), (B, 200, None), (B, 200, None)]
    assert seen["state"].last_instance == B


# ------------------------------------------------------------------ an instance at capacity


async def test_an_instance_at_capacity_sends_the_call_at_once_to_another(
    tmp_path, monkeypatch, caplog
) -> None:
    """A's capacity 429: the call's next wire attempt goes at once (no retry wait) to B and
    completes. A is not cooled down and nothing latches; for its short back-off the run's next
    call prefers B. The trial's ``model_calls`` counts no failed call."""
    caplog.set_level("WARNING")
    waits = spy_waits(monkeypatch)
    chutes = make_chutes(2)
    answering(chutes, {A: [capacity()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(2, seen))
    await asyncio.wait_for(td.start(), 60)
    assert attempts(td) == [
        (A, 429, "upstream_429_api_instance_json"),
        (B, 200, None),
        (B, 200, None),
    ]
    first, second, _ = of(td, "chat")
    assert first["logical_call_id"] == second["logical_call_id"]
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    assert waits == []  # at once
    attestation, state = seen["attestation"], seen["state"]
    assert attestation.cooling == {} and attestation.at_capacity(A)
    assert not state.latched and state.latch_cause is None
    assert not any("cooling down" in r.getMessage() for r in caplog.records)
    counted = ss.model_calls_aggregate(td.records, first["trial_id"])
    assert (counted["calls"], counted["failed_calls"]) == (2, 0)


async def test_every_instance_at_capacity_waits_then_any_may_take_the_call(
    tmp_path, monkeypatch
) -> None:
    """A at capacity, then B at once, also at capacity: no other instance is left, so the call
    waits once (a 429's retry wait, jittered), then goes to the least recently chosen, A, and
    completes; nothing latches."""
    waits = spy_waits(monkeypatch)
    chutes = make_chutes(2)
    answering(chutes, {A: [capacity()], B: [capacity()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    assert attempts(td) == [
        (A, 429, "upstream_429_api_instance_json"),
        (B, 429, "upstream_429_api_instance_json"),
        (A, 200, None),
    ]
    assert len(waits) == 1 and not seen["state"].latched
    assert seen["attestation"].cooling == {}


async def test_a_lone_instance_at_capacity_is_waited_for(tmp_path, monkeypatch) -> None:
    waits = spy_waits(monkeypatch)
    chutes = make_chutes(1)
    answering(chutes, {A: [capacity()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    assert attempts(td) == [(A, 429, "upstream_429_api_instance_json"), (A, 200, None)]
    assert len(waits) == 1 and not seen["state"].latched


async def test_capacity_until_the_deadline_latches_naming_the_429(tmp_path, monkeypatch) -> None:
    """Scaled (the deadline as 1.2 s, each wait 0.4 s): both instances answer at capacity
    every time. Each round goes to both at once, then waits; when the next attempt could not
    start before the deadline the trial latches "upstream 429 after N", the resent cause it
    named before, and the call is the trial's one failed call."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.4)
    chutes = make_chutes(2)
    answering(chutes, {A: [capacity() for _ in range(20)], B: [capacity() for _ in range(20)]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    tried = attempts(td)
    state = seen["state"]
    assert state.latched and state.resent_cause == f"upstream 429 after {len(tried)}"
    assert {code for _, _, code in tried} == {"upstream_429_api_instance_json"}
    assert {instance for instance, _, _ in tried} == {A, B} and len(tried) >= 4
    counted = ss.model_calls_aggregate(td.records, of(td, "chat")[0]["trial_id"])
    assert counted["failed_calls"] == 1
    assert seen["attestation"].cooling == {}


# ------------------------------------------------------------------ the edge's page


async def test_an_nginx_page_waits_with_jitter_and_the_resend_spreads(
    tmp_path, monkeypatch
) -> None:
    """The edge's per-address limit is no instance's: the call waits the 429's backoff with its
    jitter (0.02 s here, plus up to 25 %), then its resend goes to the other instance (the least
    recently chosen) and completes; no call failed."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.02)
    monkeypatch.setattr(gate_module, "RETRY_JITTER", 0.25)
    waits = spy_waits(monkeypatch)
    chutes = make_chutes(2)
    answering(chutes, {A: [nginx()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    assert attempts(td) == [(A, 429, "upstream_429_nginx_html"), (B, 200, None)]
    assert waits == [0.02] and not seen["state"].latched
    chats = of(td, "chat")
    refused = records_of(td.records, "model_call", "outcome")
    assert any(o["call_id"] == chats[0]["call_id"] for o in refused)
    assert body(td, outcomes(td)[chats[0]["call_id"]]["response_sha256"]) == NGINX_429
    counted = ss.model_calls_aggregate(td.records, chats[0]["trial_id"])
    assert counted["failed_calls"] == 0


# ------------------------------------------------------------------ capacity and the request caps


async def test_capacity_answers_take_none_of_the_trials_requests(tmp_path, monkeypatch) -> None:
    """The review's probe: four capacity 429s, then the reply. No instance served the four, so
    they take none of the trial's or the run's requests: the trial has spent one request (the
    served attempt), not five; the chain still records all five attempts."""
    spy_waits(monkeypatch)
    chutes = make_chutes(2)
    answering(chutes, {A: [capacity(), capacity()], B: [capacity(), capacity()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    tried = attempts(td)
    assert [status for _, status, _ in tried] == [429, 429, 429, 429, 200]
    state = seen["state"]
    assert state.trial_requests == 1 and state.run_requests == 1 and not state.latched


async def test_a_saturated_chute_never_spends_the_request_cap(tmp_path, monkeypatch) -> None:
    """Both instances answer at capacity until the deadline (scaled: 1.2 s, waits of 0.1 s)
    under a trial cap of three requests: the call makes many more than three attempts, spends
    none of the cap, and latches "upstream 429 after N" (a provider cause the batch rules re-run,
    ``provider_overloaded``), never ``model_budget_exceeded``."""
    from chutes_sandboxes import batch_rules

    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.1)
    chutes = make_chutes(2)
    answering(chutes, {A: [capacity() for _ in range(60)], B: [capacity() for _ in range(60)]})
    seen: dict[str, Any] = {}
    inner = calling(1, seen)

    async def runner(ctx):
        ctx.gate.trial_cap = gate_module.Budget(3, gate_module.TRIAL_BUDGET.tokens)
        return await inner(ctx)

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    tried = attempts(td)
    state = seen["state"]
    assert len(tried) > 3 and state.trial_requests == 0
    assert state.latch_detail == "model_provider_error"
    assert state.resent_cause == f"upstream 429 after {len(tried)}"
    message = f"the model gate latched: {state.named_cause}"
    assert batch_rules.latch_cause(message) == "provider_overloaded"
    assert batch_rules.latch_cause(message) in batch_rules.PROVIDER_CAUSES


async def test_a_lone_instance_at_capacity_is_never_resent_to_at_once(
    tmp_path, monkeypatch
) -> None:
    """One attested instance answering at capacity three times: each answer is followed by a
    retry wait, never an at-once resend to the same instance."""
    waits = spy_waits(monkeypatch)
    chutes = make_chutes(1)
    answering(chutes, {A: [capacity(), capacity(), capacity()]})
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    assert [status for _, status, _ in attempts(td)] == [429, 429, 429, 200]
    assert len(waits) == 3 and seen["state"].trial_requests == 1


async def test_has_other_needs_a_free_instance_with_an_unused_nonce(tmp_path) -> None:
    """``has_other`` names an instance a call may go to at once only when the fresh listing
    gives it an unused nonce and it is neither at capacity nor avoided; a stale listing names
    none."""
    chutes = make_chutes(2)
    seen: dict[str, Any] = {}
    td = await e2ee_td(tmp_path, chutes, runner=calling(1, seen))
    await asyncio.wait_for(td.start(), 60)
    attestation = seen["attestation"]
    assert attestation._fresh()
    assert attestation.has_other({A})  # B is free with unused nonces
    nonces = [item.nonces for item in attestation.listing.instances if item.instance_id == B]
    attestation.used |= set(nonces[0])
    assert not attestation.has_other({A})  # B has no unused nonce
    attestation.used -= {nonces[0][0]}
    assert attestation.has_other({A})
    attestation.capacity(B)
    assert not attestation.has_other({A})  # B is at capacity
    attestation.busy.clear()
    attestation.refresh()  # the listing's nonces no longer taken as live
    assert not attestation.has_other({A})
