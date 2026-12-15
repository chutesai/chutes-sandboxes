"""The client's trust boundary and its trust-domain routes (client 0.4.0), against the fake API.

The boundary of a direct create (``isolated``, the default, sends no field), the client-side
refusals (``trust_domain_required``, ``trust_domain_without_shared``), ``view_boundary_problem``
(the ``boundary_mismatch`` fault, from the view and from the signed session),
``SandboxClient.session_problem`` (the TEE and the boundary in one attestation read), the domain
routes (create, idempotency by name, join, close), the six new error codes, ``trust_domain_full``'s
capacity wait, and that no environment variable changes the default.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from chutes_sandboxes import client as client_mod
from chutes_sandboxes.client import (
    BOUNDARY_MISMATCH,
    ESCAPE_SENTENCE,
    ISOLATED_BOUNDARY,
    TEE_MISMATCH,
    ApiError,
    Boundary,
    boundary_label,
    direct_trust_domain_id,
    new_key,
    requested_boundary,
    trust_domain_view_problem,
    view_boundary_problem,
)
from chutes_sandboxes.errors import LOCAL_BOUNDARY_REASONS, ChutesRequestError

pytestmark = pytest.mark.anyio
CREATE = {"image": "python:3.12-slim", "workdir": "/app"}
DOMAIN = "graders"
ATTESTATION = "/v1/sandboxes/{id}/attestation"


def _shared(domain: dict, slot_class: str | None = "small") -> Boundary:
    return requested_boundary("shared_vm", domain["name"], slot_class).joined(domain)


async def _create_shared(client, *, slot_class: str | None = "small") -> tuple:
    domain = await client.create_trust_domain(DOMAIN)
    boundary = _shared(domain, slot_class)
    view = await client.create_sandbox(
        {**CREATE, **boundary.body_fields()}, idempotency_key=new_key()
    )
    return domain, boundary, view


# ----------------------------------------------------------------- the request and its body


def test_isolated_is_the_default_and_sends_no_field() -> None:
    assert requested_boundary() == requested_boundary("isolated") == ISOLATED_BOUNDARY
    assert ISOLATED_BOUNDARY.body_fields() == {} and not ISOLATED_BOUNDARY.shared
    shared = requested_boundary("shared_vm", "graders", "large")
    assert shared.body_fields() == {
        "boundary": "shared_vm",
        "trust_domain": "graders",
        "slot_class": "large",
    }
    # No slot class: the API's default (medium) applies, and none is sent.
    assert requested_boundary("shared_vm", "graders").body_fields() == {
        "boundary": "shared_vm",
        "trust_domain": "graders",
    }


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        (("shared_vm", None, None), "trust_domain_required"),
        (("shared_vm", None, "small"), "trust_domain_required"),
        (("isolated", "graders", None), "trust_domain_without_shared"),
        (("isolated", None, "small"), "trust_domain_without_shared"),
        ((None, "graders", None), "trust_domain_without_shared"),
    ],
)
def test_r1_and_r2_are_refused_before_any_request(args, reason) -> None:
    with pytest.raises(ChutesRequestError) as info:
        requested_boundary(*args)
    assert info.value.error_code == "boundary_refused"
    assert info.value.details["reason"] == reason and reason in LOCAL_BOUNDARY_REASONS


@pytest.mark.parametrize(
    "args",
    [
        ("shared",),
        ("SHARED_VM",),
        ("shared_vm", "Graders"),
        ("shared_vm", "-x"),
        ("shared_vm", "a" * 65),
        ("shared_vm", "graders", "huge"),
        ("shared_vm", "graders/../x"),
    ],
)
def test_a_value_that_is_no_mode_class_or_name_is_refused(args) -> None:
    with pytest.raises(ValueError):
        requested_boundary(*args)


def test_no_environment_variable_sets_the_boundary(monkeypatch) -> None:
    """No variable sets the boundary; ``CHUTES_SANDBOX_TEE`` stays the only placement one.
    The package reads no boundary variable at all."""
    monkeypatch.setenv("CHUTES_SANDBOX_BOUNDARY", "shared_vm")
    monkeypatch.setenv("CHUTES_SANDBOX_TRUST_DOMAIN", "graders")
    monkeypatch.setenv("CHUTES_SANDBOX_SLOT_CLASS", "small")
    assert requested_boundary() == ISOLATED_BOUNDARY
    package = Path(client_mod.__file__).parent
    for path in package.rglob("*.py"):
        if path.name == "sandbox_session.py":
            continue
        text = path.read_text(encoding="utf-8")
        for name in ("SANDBOX_BOUNDARY", "SANDBOX_TRUST_DOMAIN", "SANDBOX_SLOT_CLASS"):
            assert name not in text, (path, name)


def test_the_direct_domain_id_is_the_shared_modules() -> None:
    from chutes_sandboxes_runner import sandbox_session as ss

    domain_uuid = "0b2f8a4e-3c1d-4e5f-9a6b-7c8d9e0f1a2b"
    assert direct_trust_domain_id(domain_uuid) == ss.trust_domain_id("direct", domain_uuid)
    assert client_mod.TRUST_DOMAIN_TAG == ss.TRUST_DOMAIN_TAG
    assert client_mod.BOUNDARY_MODES == ss.BOUNDARY_MODES
    assert client_mod.SLOT_CLASSES == ss.SLOT_CLASSES
    assert client_mod.SESSION_SCHEMA_V4 == ss.SESSION_SCHEMA_V4


def test_the_labels_and_the_sentence_are_section_3_7s() -> None:
    assert boundary_label("isolated") == "Isolated VM"
    assert boundary_label("shared_vm", "graders") == "Shared VM (trust domain `graders`)"
    assert ESCAPE_SENTENCE.format(others=3) == (
        "This sandbox shared one VM with other sandboxes of its trust domain: 3 others ran in "
        "that VM before or during its life. If any of them escaped its container, it could reach "
        "all of them, including later ones; the VM's attestation shows what booted, not that no "
        "escape happened."
    )
    assert client_mod.GRADING_PLACEMENTS == {
        "agent_sandbox": "Verifier in the agent's sandbox",
        "isolated_grader": "Isolated grader",
        "shared_vm_grader": "Grader shared a VM with the agent",
    }
    assert client_mod.NOT_FOR_LEADERBOARD == "not counted for leaderboard claims"
    # The OpenShell variant's placement, beside the table (chutes-api's values, CONTRACT.md).
    assert client_mod.VARIANT_GRADING_PLACEMENT == "agent_td_fresh_container"
    assert client_mod.VARIANT_GRADING_PLACEMENT not in client_mod.GRADING_PLACEMENTS
    assert client_mod.VARIANT_GRADING_LABEL == (
        "Graded in the agent's TD, in a fresh container from its final filesystem; protected "
        "from the agent by container boundaries only"
    )


def test_the_client_knows_the_six_new_codes_and_waits_on_a_full_domain() -> None:
    from chutes_sandboxes_runner import sandbox_session as ss

    new = {
        "boundary_not_offered",
        "boundary_refused",
        "trust_domain_not_found",
        "trust_domain_closed",
        "trust_domain_exists",
        "trust_domain_full",
    }
    assert new <= client_mod.KNOWN_CODES
    assert new <= set(ss.SL02_CODES)
    assert "trust_domain_full" in client_mod.CAPACITY_CODES
    # A boundary refusal is no proof that a same-key replay names no sandbox (the API decides
    # whether it answers the key first); a replay so refused stays unresolved, fail-safe.
    assert not new & client_mod._ABSENT_ON_REPLAY


def test_the_trust_domain_routes_are_logged_without_their_names() -> None:
    assert client_mod._route_template("/v1/trust-domains/graders") == "/v1/trust-domains/{id}"
    assert client_mod._route_template("/v1/members/abc/ledger") == "/v1/members/{id}/ledger"


# ------------------------------------------------------------------- the domain routes


async def test_a_domain_is_created_once_by_name_and_joined(fake_client, fake_stack) -> None:
    first = await fake_client.create_trust_domain(DOMAIN, tee="tdx", lifetime_seconds=86400)
    assert trust_domain_view_problem(first, DOMAIN) is None
    assert first["id"] == direct_trust_domain_id(first["uuid"]) and first["state"] == "open"
    again = await fake_client.create_trust_domain(DOMAIN, tee="tdx", lifetime_seconds=86400)
    assert again["id"] == first["id"]
    with pytest.raises(ApiError) as info:
        await fake_client.create_trust_domain(DOMAIN, tee="tdx", lifetime_seconds=600)
    assert (info.value.status, info.value.error_code) == (409, "trust_domain_exists")
    joined = await fake_client.join_trust_domain(DOMAIN, lifetime_seconds=600)
    assert joined["id"] == first["id"]  # joined as it stands, whatever the parameters
    assert (await fake_client.trust_domain(DOMAIN))["id"] == first["id"]
    bodies = [json.loads(r["body"]) for r in fake_stack.calls("POST", "/v1/trust-domains")]
    assert bodies[0] == {"name": DOMAIN, "tee": "tdx", "lifetime_seconds": 86400}
    # any is sent as no tee; only the parameters given are sent.
    await fake_client.create_trust_domain("other", tee="any")
    assert json.loads(fake_stack.calls("POST", "/v1/trust-domains")[-1]["body"]) == {
        "name": "other"
    }


async def test_join_creates_a_missing_domain_and_close_moves_it_to_closing(
    fake_client, fake_stack
) -> None:
    created = await fake_client.join_trust_domain("fresh", tee="sev-snp")
    assert created["tee_type"] == "sev-snp" and created["state"] == "open"
    closing = await fake_client.close_trust_domain("fresh")
    assert closing is not None and closing["state"] == "closing"
    again = await fake_client.close_trust_domain("fresh")  # answered as it is
    assert again is not None and (again["id"], again["state"]) == (created["id"], "closing")
    assert await fake_client.close_trust_domain("never") is None  # 404
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(
            {**CREATE, **requested_boundary("shared_vm", "fresh").body_fields()},
            idempotency_key=new_key(),
        )
    assert (info.value.status, info.value.error_code) == (409, "trust_domain_closed")


async def test_a_lost_domain_create_reply_is_sent_again_and_names_one_domain(
    fake_client, fake_stack
) -> None:
    fake_stack.faults.drop_reply_once[("POST", "/v1/trust-domains")] = 1
    view = await fake_client.create_trust_domain(DOMAIN)
    assert len(fake_stack.calls("POST", "/v1/trust-domains")) == 2
    assert len(fake_stack.trust_domains) == 1 and view["name"] == DOMAIN


@pytest.mark.parametrize("name", ["Graders", "a/b", "../x", "", "-lead"])
async def test_a_bad_domain_name_never_reaches_a_path(fake_client, fake_stack, name) -> None:
    for call in (
        fake_client.create_trust_domain,
        fake_client.trust_domain,
        fake_client.close_trust_domain,
    ):
        with pytest.raises(ValueError):
            await call(name)
    assert fake_stack.requests == []


@pytest.mark.parametrize(
    ("mutate", "problem"),
    [
        (lambda v: v.update(id="0" * 64), "a domain id that is not its uuid's"),
        (lambda v: v.update(kind="run"), "not a direct domain"),
        (lambda v: v.update(name="other"), "another domain's view ('other')"),
        (lambda v: v.update(uuid="not-a-uuid"), "no domain uuid"),
        (lambda v: v.update(state="weird"), "no domain state"),
        (lambda v: v.update(tee_type=None), "no domain TEE"),
    ],
)
async def test_a_domain_view_without_its_shape_is_named(fake_client, mutate, problem) -> None:
    view = await fake_client.create_trust_domain(DOMAIN)
    mutate(view)
    assert trust_domain_view_problem(view, DOMAIN) == problem


async def test_a_domain_reply_without_its_shape_is_a_delivered_unknown(
    fake_client, fake_stack
) -> None:
    from chutes_sandboxes.client import TransportFailure

    fake_stack.faults.sequence[("POST", "/v1/trust-domains")] = ["noid"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_trust_domain(DOMAIN)
    assert info.value.sent and "domain view unusable" in info.value.reason


async def test_a_runner_credential_creates_no_domain(fake_stack) -> None:
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import RUNNER_TOKEN

    runner = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": RUNNER_TOKEN},
        transport=fake_stack.transport(),
    )
    with pytest.raises(ApiError) as info:
        await runner.create_trust_domain(DOMAIN)
    assert (info.value.status, info.value.error_code) == (403, "forbidden")
    await runner.aclose()


# ------------------------------------------------------------- shared creates and the views


async def test_a_shared_create_names_its_domain_member_and_class(fake_client, fake_stack) -> None:
    domain, boundary, view = await _create_shared(fake_client)
    body = json.loads(fake_stack.calls("POST", "/v1/sandboxes")[-1]["body"])
    assert (body["boundary"], body["trust_domain"], body["slot_class"]) == (
        "shared_vm",
        DOMAIN,
        "small",
    )
    block = view["boundary"]
    assert block["mode"] == "shared_vm" and block["trust_domain"]["id"] == domain["id"]
    assert view_boundary_problem(view, None, boundary) is None
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    assert await fake_client.session_problem(view["id"], "any", running, boundary) is None
    assert len(fake_stack.calls("GET", ATTESTATION)) == 1  # one read for the TEE and boundary


async def test_an_isolated_view_and_a_v3_or_v4_isolated_session_pass(
    fake_client, fake_stack
) -> None:
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert "boundary" not in json.loads(fake_stack.calls("POST", "/v1/sandboxes")[-1]["body"])
    assert view["boundary"] == {"mode": "isolated"}
    assert view_boundary_problem(view, None, ISOLATED_BOUNDARY) is None
    without = {k: v for k, v in view.items() if k != "boundary"}  # a stack before shared mode
    assert view_boundary_problem(without, None, ISOLATED_BOUNDARY) is None
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    assert await fake_client.session_problem(view["id"], "tdx", running) is None  # v3: no block
    fake_stack.session_v4 = True
    assert await fake_client.session_problem(view["id"], "tdx", running) is None


@pytest.mark.parametrize(
    ("bound", "problem"),
    [
        (
            {
                "mode": "shared_vm",
                "trust_domain": {"id": "1" * 64, "name": "x", "kind": "direct"},
                "member": {"member_id": "m", "slot": 0, "slot_class": "small"},
            },
            "the create asked for an isolated VM, and the view names shared_vm",
        ),
        ({"mode": None}, "the create asked for an isolated VM, and the view names no mode"),
    ],
)
async def test_an_isolated_create_whose_view_names_a_shared_vm_is_a_mismatch(
    fake_client, fake_stack, bound, problem
) -> None:
    fake_stack.faults.bind_boundary = bound
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert view_boundary_problem(view, None, ISOLATED_BOUNDARY) == problem


async def test_an_isolated_sandbox_whose_signed_session_is_shared_is_a_mismatch(
    fake_client, fake_stack
) -> None:
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    fake_stack.faults.session_boundary = {
        "mode": "shared_vm",
        "member": {},
        "slot": {},
        "trust_domain": {"id": "1" * 64, "kind": "direct"},
    }
    assert await fake_client.session_problem(view["id"], "tdx", running) == (
        BOUNDARY_MISMATCH,
        "the create asked for an isolated VM, and its signed session names shared_vm",
    )
    # A v4 session without its block is no isolated session either.
    fake_stack.faults.session_boundary = None
    fake_stack.session_document = lambda sbx: {
        "schema": "chutes.sandbox-session.v4",
        "tee_type": "tdx",
    }
    assert await fake_client.session_problem(view["id"], "tdx", running) == (
        BOUNDARY_MISMATCH,
        "the create asked for an isolated VM, and its signed session names no boundary",
    )


async def test_a_shared_view_of_another_domain_class_or_mode_is_a_mismatch(fake_client) -> None:
    domain, boundary, view = await _create_shared(fake_client)
    block = view["boundary"]
    named = {**block["trust_domain"], "name": "x"}
    other_id = {**block["trust_domain"], "id": "2" * 64}
    large = {**block["member"], "slot_class": "large"}
    cases = [
        (
            {**view, "boundary": {"mode": "isolated"}},
            "the create asked for a shared VM, and the view names isolated",
        ),
        (
            {k: v for k, v in view.items() if k != "boundary"},
            "the create asked for a shared VM, and the view names no boundary",
        ),
        (
            {**view, "boundary": {**block, "trust_domain": named}},
            f"the create asked for trust domain {DOMAIN}, and the view names x",
        ),
        (
            {**view, "boundary": {**block, "trust_domain": other_id}},
            f"the view names another id for trust domain {DOMAIN}",
        ),
        (
            {**view, "boundary": {**block, "member": large}},
            "the create asked for slot class small, and the view names large",
        ),
    ]
    for other, problem in cases:
        assert view_boundary_problem(other, None, boundary) == problem
    # Without a requested class, any class passes; with no class at all, none does.
    loose = requested_boundary("shared_vm", DOMAIN).joined(domain)
    assert (
        view_boundary_problem({**view, "boundary": {**block, "member": large}}, None, loose) is None
    )
    none = {**block["member"], "slot_class": None}
    assert view_boundary_problem({**view, "boundary": {**block, "member": none}}, None, loose) == (
        "the create asked for slot class the default, and the view names none"
    )


@pytest.mark.parametrize(
    ("signed", "problem"),
    [
        (
            lambda s: dict(s, mode="isolated"),
            "the create asked for a shared VM, and its signed session names isolated",
        ),
        (
            lambda s: dict(s, trust_domain={"id": "3" * 64, "kind": "direct"}),
            f"its signed session names another trust domain than {DOMAIN}",
        ),
        (
            lambda s: dict(s, trust_domain={**s["trust_domain"], "kind": "trial"}),
            f"its signed session names another trust domain than {DOMAIN}",
        ),
        (
            lambda s: dict(s, slot={**s["slot"], "class": "medium"}),
            "the view names slot class small, and its signed session medium",
        ),
        (
            lambda s: dict(s, member={**s["member"], "member_id": "another"}),
            "its signed session names another member than the view",
        ),
    ],
)
async def test_a_shared_sandbox_whose_signed_session_differs_is_a_mismatch(
    fake_client, fake_stack, signed, problem
) -> None:
    _, boundary, view = await _create_shared(fake_client)
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    attestation = await fake_client.attestation(view["id"])
    good = attestation["session"]["document"]["boundary"]
    fake_stack.sandboxes[view["id"]].signed_boundary = signed(good)
    assert await fake_client.session_problem(view["id"], "any", running, boundary) == (
        BOUNDARY_MISMATCH,
        problem,
    )


async def test_a_shared_sandbox_without_a_signed_session_is_a_mismatch(
    fake_client, fake_stack
) -> None:
    _, boundary, view = await _create_shared(fake_client)
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    fake_stack.sandboxes[view["id"]].attestation_state = "failed"
    # A view that names its TEE fails that check first, in the same read; one that names none
    # (a stack before TEE choice) still needs the signed session for its boundary.
    assert await fake_client.session_problem(view["id"], "any", running, boundary) == (
        TEE_MISMATCH,
        "the sandbox view names tdx, and its signed session none",
    )
    unnamed = {**running, "tee_type": None}
    assert await fake_client.session_problem(view["id"], "any", unnamed, boundary) == (
        BOUNDARY_MISMATCH,
        "the attestation view carries no signed session",
    )
    assert await fake_client.session_problem(view["id"], "sev-snp", running, boundary) == (
        TEE_MISMATCH,
        "the create asked for sev-snp, and the sandbox view names tdx",
    )


async def test_session_problem_reads_nothing_for_isolated_without_a_tee(
    fake_client, fake_stack
) -> None:
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    unnamed = {**running, "tee_type": None}
    assert await fake_client.session_problem(view["id"], "any", unnamed) is None
    assert fake_stack.calls("GET", ATTESTATION) == []


# -------------------------------------------------------------------- the API's refusals


async def test_the_api_refusals_reach_the_client_with_their_codes(fake_client, fake_stack) -> None:
    async def refused(body: dict) -> ApiError:
        with pytest.raises(ApiError) as info:
            await fake_client.create_sandbox({**CREATE, **body}, idempotency_key=new_key())
        return info.value

    error = await refused({"boundary": "shared_vm", "trust_domain": "nowhere"})
    assert (error.status, error.error_code) == (404, "trust_domain_not_found")
    await fake_client.create_trust_domain(DOMAIN, tee="tdx")
    error = await refused({"boundary": "shared_vm", "trust_domain": DOMAIN, "tee": "sev-snp"})
    assert error.error_code == "boundary_refused"
    assert error.details["reason"] == "tee_differs_from_domain"
    fake_stack.boundaries_offered = ("isolated",)
    error = await refused({"boundary": "shared_vm", "trust_domain": DOMAIN})
    assert (error.status, error.error_code) == (400, "boundary_not_offered")
    assert fake_stack.sandboxes == {}


async def test_a_full_domain_waits_within_the_capacity_wait(fake_client, fake_stack) -> None:
    """429 ``trust_domain_full`` is retryable and pre-start: the create's capacity loop sends
    it again under its key until a slot frees or the wait runs out."""
    fake_stack.member_slots = 1
    await fake_client.create_trust_domain(DOMAIN, max_members=1)
    fields = requested_boundary("shared_vm", DOMAIN).body_fields()
    first = await fake_client.create_sandbox({**CREATE, **fields}, idempotency_key=new_key())
    fake_client.capacity_wait_seconds = 0.0
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox({**CREATE, **fields}, idempotency_key=new_key())
    assert (info.value.status, info.value.error_code) == (429, "trust_domain_full")
    assert info.value.retryable and not info.value.after_unknown
    fake_client.capacity_wait_seconds = 30.0
    polls = fake_stack.faults.status_once.setdefault(("POST", "/v1/sandboxes"), [])
    polls.extend([(429, "trust_domain_full", True, {})] * 6)  # past the client's own resends
    await fake_client.delete_sandbox(first["id"])
    second = await fake_client.create_sandbox({**CREATE, **fields}, idempotency_key=new_key())
    assert client_mod.CAPACITY_POLL_SECONDS in fake_client.sleeps  # the capacity loop's poll
    assert second["boundary"]["member"]["member_id"] == first["boundary"]["member"]["member_id"]
    assert second["boundary"]["cotenants"]["before_or_during_life"] == 1  # its predecessor


# ---------------------------------------------- domain lifetimes, expiry and replacement

LIFETIME = client_mod.DOMAIN_LIFETIME_SECONDS
MARGIN = client_mod.DOMAIN_MARGIN_SECONDS


def _clocked(fake_stack, **kwargs):
    """A client with one send per request and a clock its sleeps advance."""
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    now = [1000.0]
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
        sleep=sleep,
        clock=lambda: now[0],
        max_attempts=1,
        **kwargs,
    )
    return client, sleeps


async def test_the_fake_answers_the_lifetime_and_domain_refusals(fake_client, fake_stack) -> None:
    """A domain made with the defaults lives 7800 s, a default sandbox 7200 s. A create whose
    lifetime, counted from now, ends after the domain expires is refused (400
    ``boundary_refused``, ``lifetime_exceeds_domain``), and so is one into a domain past its
    expiry (409 ``trust_domain_closed``), whose view reads ``open`` until the pool loop closes
    it. ``domain_refusal`` names the two."""
    domain = await fake_client.create_trust_domain(DOMAIN)
    assert client_mod.domain_remaining_seconds(domain) == pytest.approx(7800, abs=5)
    fields = requested_boundary("shared_vm", DOMAIN).body_fields()
    await fake_client.create_sandbox({**CREATE, **fields}, idempotency_key=new_key())
    fake_stack.pass_time(601)
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox({**CREATE, **fields}, idempotency_key=new_key())
    assert (info.value.status, info.value.error_code) == (400, "boundary_refused")
    assert info.value.details == {"reason": "lifetime_exceeds_domain", "field": "lifetime_seconds"}
    assert client_mod.domain_refusal(info.value) == "short"
    brief = {**CREATE, **fields, "lifetime_seconds": 600}
    await fake_client.create_sandbox(brief, idempotency_key=new_key())  # it still fits
    fake_stack.pass_time(7800)
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(brief, idempotency_key=new_key())
    assert (info.value.status, info.value.error_code) == (409, "trust_domain_closed")
    assert client_mod.domain_refusal(info.value) == "closed"
    assert (await fake_client.trust_domain(DOMAIN))["state"] == "open"  # until the loop runs
    info.value.after_unknown = True  # a refusal an earlier attempt may have overtaken
    assert client_mod.domain_refusal(info.value) is None


async def test_join_makes_a_new_domain_for_one_closed_or_expired(fake_client, fake_stack) -> None:
    """A domain that takes no more sandboxes counts as none, and a new one (a new uuid and id) is
    made under its name, which the API frees: one closing, one expired whose view still reads open,
    one the pool loop has closed, and a name whose read answers 404 or 409
    ``trust_domain_closed``."""
    first = await fake_client.join_trust_domain(DOMAIN)
    await fake_client.close_trust_domain(DOMAIN)
    second = await fake_client.join_trust_domain(DOMAIN)
    assert second["state"] == "open"
    assert second["id"] != first["id"] and second["uuid"] != first["uuid"]
    fake_stack.pass_time(7800)
    assert (await fake_client.trust_domain(DOMAIN))["state"] == "open"  # expired, not closed
    third = await fake_client.join_trust_domain(DOMAIN)
    assert third["state"] == "open" and third["id"] not in (first["id"], second["id"])
    fake_stack.pass_time(7800)
    assert sorted(fake_stack.close_finished()) == sorted([first["id"], second["id"], third["id"]])
    assert (await fake_client.trust_domain(DOMAIN))["state"] == "closed"
    fourth = await fake_client.join_trust_domain(DOMAIN)
    assert fourth["state"] == "open" and fourth["id"] != third["id"]
    assert len(fake_stack.calls("POST", "/v1/trust-domains")) == 4
    for status, code in ((404, "trust_domain_not_found"), (409, "trust_domain_closed")):
        fake_stack.faults.status_once[("GET", "/v1/trust-domains/{id}")] = [
            (status, code, False, {})
        ]
        posts = len(fake_stack.calls("POST", "/v1/trust-domains"))
        joined = await fake_client.join_trust_domain(DOMAIN)
        assert len(fake_stack.calls("POST", "/v1/trust-domains")) == posts + 1
        assert joined["id"] == fourth["id"]  # the API's answer: its open domain, equal params


async def test_join_creates_with_the_lifetime_given_and_replaces_a_short_domain_it_may(
    fake_client, fake_stack
) -> None:
    """The adapters create a domain with an explicit lifetime, the API's
    longest. With ``sandbox_lifetime_seconds`` a domain whose remaining life no longer covers
    it plus ``DOMAIN_MARGIN_SECONDS`` is closed and replaced when the caller may (``replace``),
    and refused before any create otherwise. ``short`` and ``closed`` name a domain a create was
    just refused in: replaced, or (when closed) created anew, whatever its view says."""
    params = {"lifetime_seconds": LIFETIME, "sandbox_lifetime_seconds": 7200}
    first = await fake_client.join_trust_domain(DOMAIN, replace=True, **params)
    assert json.loads(fake_stack.calls("POST", "/v1/trust-domains")[-1]["body"]) == {
        "name": DOMAIN,
        "lifetime_seconds": 86400,
    }
    fake_stack.pass_time(LIFETIME - 7200 - MARGIN - 60)
    assert (await fake_client.join_trust_domain(DOMAIN, replace=True, **params))["id"] == (
        first["id"]
    )
    fake_stack.pass_time(120)  # now inside the margin
    with pytest.raises(ChutesRequestError) as info:
        await fake_client.join_trust_domain(DOMAIN, **params)
    assert info.value.error_code == "boundary_refused"
    assert info.value.details == {"reason": "lifetime_exceeds_domain", "field": "lifetime_seconds"}
    assert fake_stack.calls("DELETE", "/v1/trust-domains/{id}") == []
    fresh = await fake_client.join_trust_domain(DOMAIN, replace=True, **params)
    assert fresh["id"] != first["id"] and fresh["state"] == "open"
    assert fake_stack.trust_domains[first["id"]]["state"] == "closing"
    assert len(fake_stack.calls("DELETE", "/v1/trust-domains/{id}")) == 1
    replaced = await fake_client.join_trust_domain(
        DOMAIN, lifetime_seconds=LIFETIME, replace=True, short=fresh["id"]
    )
    assert replaced["id"] != fresh["id"]
    posts = len(fake_stack.calls("POST", "/v1/trust-domains"))
    again = await fake_client.join_trust_domain(
        DOMAIN, lifetime_seconds=LIFETIME, closed=fresh["id"]
    )
    assert again["id"] == replaced["id"]  # the id named closed is not the open one
    assert len(fake_stack.calls("POST", "/v1/trust-domains")) == posts
    renewed = await fake_client.join_trust_domain(
        DOMAIN, lifetime_seconds=LIFETIME, closed=replaced["id"]
    )
    assert len(fake_stack.calls("POST", "/v1/trust-domains")) == posts + 1  # created anew
    assert renewed["id"] == replaced["id"]  # here the API holds it open: its answer stands


async def test_concurrent_joins_replace_a_short_domain_once(fake_client, fake_stack) -> None:
    """The replacements of one event loop happen one at a time per name: four graders that find
    the same domain too short close it once and all join the one new domain."""
    import asyncio

    first = await fake_client.create_trust_domain(DOMAIN, lifetime_seconds=LIFETIME)
    fake_stack.pass_time(LIFETIME - 3600)
    views = await asyncio.gather(
        *(
            fake_client.join_trust_domain(
                DOMAIN, lifetime_seconds=LIFETIME, sandbox_lifetime_seconds=7200, replace=True
            )
            for _ in range(4)
        )
    )
    assert len({view["id"] for view in views}) == 1 and views[0]["id"] != first["id"]
    assert len(fake_stack.calls("DELETE", "/v1/trust-domains/{id}")) == 1


async def test_a_create_after_another_loops_replacement_lands_in_the_new_domain(
    fake_client, fake_stack
) -> None:
    """Grader A joins D1 while it still fits; grader B, in another event loop or process, then finds
    it too short and replaces it. A's create, by name, lands in D2: the view check names a mismatch,
    and ``landed_in_replacement`` tells that case (only a newer id of the same name, mode and class)
    from every other mismatch."""
    params = {"lifetime_seconds": LIFETIME, "sandbox_lifetime_seconds": 7200, "replace": True}
    d1 = await fake_client.join_trust_domain(DOMAIN, **params)
    fake_stack.pass_time(LIFETIME - 7200 - MARGIN - 30)
    boundary = _shared(await fake_client.join_trust_domain(DOMAIN, **params))
    assert boundary.domain_id == d1["id"]
    fake_stack.pass_time(60)  # the threshold passes between A's join and its create
    d2 = await fake_client.join_trust_domain(DOMAIN, **params)  # grader B replaces D1
    assert d2["id"] != d1["id"]
    view = await fake_client.create_sandbox(
        {**CREATE, **boundary.body_fields()}, idempotency_key=new_key()
    )
    assert view["boundary"]["trust_domain"]["id"] == d2["id"]
    assert view_boundary_problem(view, None, boundary) == (
        f"the view names another id for trust domain {DOMAIN}"
    )
    assert client_mod.landed_in_replacement(view, boundary)
    assert not client_mod.landed_in_replacement(view, boundary.joined(d2))
    unjoined = requested_boundary("shared_vm", DOMAIN, "small")
    assert not client_mod.landed_in_replacement(view, unjoined)
    assert not client_mod.landed_in_replacement(view, ISOLATED_BOUNDARY)
    block = view["boundary"]
    for changed in (
        {**block, "mode": "isolated"},
        {**block, "trust_domain": {**block["trust_domain"], "name": "elsewhere"}},
        {**block, "trust_domain": {**block["trust_domain"], "id": None}},
        {**block, "member": {**block["member"], "slot_class": "large"}},
    ):
        assert not client_mod.landed_in_replacement({**view, "boundary": changed}, boundary)


async def test_a_rate_limited_domain_create_waits_within_the_capacity_wait(fake_stack) -> None:
    """``POST /v1/trust-domains`` is in the create rate class. Past the request's own resends a
    ``rate_limited`` refusal is sent again after its ``Retry-After``, for up to the client's
    capacity wait, as a sandbox create's is; one domain results. Past the wait it is raised, a
    pre-start refusal (429)."""
    client, sleeps = _clocked(fake_stack, capacity_wait_seconds=60)
    limited = (429, "rate_limited", True, {"Retry-After": "7"})
    fake_stack.faults.status_once[("POST", "/v1/trust-domains")] = [limited] * 3
    view = await client.create_trust_domain(DOMAIN)
    assert sleeps == [7.0, 7.0, 7.0] and len(fake_stack.trust_domains) == 1
    assert len(fake_stack.calls("POST", "/v1/trust-domains")) == 4
    client, sleeps = _clocked(fake_stack, capacity_wait_seconds=5)
    fake_stack.faults.status_once[("POST", "/v1/trust-domains")] = [limited]
    with pytest.raises(ApiError) as info:
        await client.create_trust_domain("other")
    assert (info.value.status, info.value.error_code) == (429, "rate_limited") and sleeps == []
    assert view["name"] == DOMAIN and len(fake_stack.trust_domains) == 1
    await client.aclose()


async def test_a_domain_view_without_its_expiry_is_named(fake_client) -> None:
    view = await fake_client.create_trust_domain(DOMAIN)
    for value in (None, "soon", "2026-11-01T12:00:00"):  # none, not a time, no zone
        assert trust_domain_view_problem({**view, "expires_at": value}, DOMAIN) == (
            "no domain expiry"
        )


def test_a_mismatch_closed_before_use_stays_a_pre_start_fault() -> None:
    """A ``boundary_mismatch`` closed before the sandbox's first use is a pre-start fault whatever
    the candidate flag says, and ``reclassify`` keeps it so; any other pre-start fault, and a
    ``boundary_mismatch`` without the mark, still turn scored once the flag is no longer known
    false."""
    from chutes_sandboxes.errors import (
        ChutesPlatformFault,
        ChutesScoredFailure,
        closed_before_use,
        reclassify,
    )

    err = closed_before_use("the view names isolated", sandbox_id="sbx-1")
    assert isinstance(err, ChutesPlatformFault) and err.retryable
    assert (err.error_code, err.details) == ("boundary_mismatch", {"closed_before_use": True})
    for flag in (True, None, client_mod.UNSET):
        assert reclassify(err, agent_candidate_started=flag) is err
    for other in (
        ChutesPlatformFault("tee_mismatch", "x"),
        ChutesPlatformFault("boundary_mismatch", "x"),
    ):
        assert isinstance(reclassify(other, agent_candidate_started=True), ChutesScoredFailure)
