"""``ChutesConfig``'s ``boundary``, ``trust_domain`` and ``slot_class`` for verifiers'
``ChutesRuntime`` (client 0.4.0), against the fake API.

The default is an isolated VM and sends no field; ``shared_vm`` joins (or creates) its direct
domain before the create and is held to it by the view and, before its first use, the signed
session (``boundary_mismatch``); ``configure`` may set the fields in code, and no environment
variable does; a hosted config takes none (``set_by_run``).
"""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes import runtime as rt
from chutes_sandboxes.runtime import (
    ChutesConfig,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesRuntime,
    ChutesScoredFailure,
)

pytestmark = pytest.mark.anyio
SHARED = {"boundary": "shared_vm", "trust_domain": "my-graders"}
SETUP = {"allow": [], "setup_allow": []}  # a setup phase: the candidate starts at the advance
ATTESTATION = "/v1/sandboxes/{id}/attestation"


@pytest.fixture(autouse=True)
def _defaults_cleared():
    rt.configure()
    yield
    rt.configure()


def _creates(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes")]


def test_the_default_is_isolated_and_no_variable_changes_it(monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_BOUNDARY", "shared_vm")
    monkeypatch.setenv("CHUTES_SANDBOX_TRUST_DOMAIN", "my-graders")
    config = ChutesConfig(allow=[])
    assert (config.boundary, config.trust_domain, config.slot_class) == ("isolated", None, None)
    rt.configure(**SHARED, slot_class="small")  # in code only
    config = ChutesConfig(allow=[])
    assert (config.boundary, config.trust_domain, config.slot_class) == (
        "shared_vm",
        "my-graders",
        "small",
    )


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"boundary": "shared_vm"}, "trust_domain_required"),
        ({"trust_domain": "my-graders"}, "trust_domain_without_shared"),
        ({"slot_class": "large"}, "trust_domain_without_shared"),
        (
            {**SHARED, "run": {"run_id": "r", "trial_id": "t", "role": "agent"}},
            "set_by_run",
        ),
    ],
)
def test_unsafe_or_meaningless_settings_are_refused_at_construction(fields, reason) -> None:
    from verifiers.v1.errors import SandboxError

    with pytest.raises(ChutesRequestError) as info:
        ChutesConfig(allow=[], **fields)
    assert info.value.error_code == "boundary_refused"
    assert info.value.details["reason"] == reason
    assert isinstance(info.value, SandboxError)  # verifiers' own type, on the trace


def test_a_value_that_is_no_mode_class_or_name_is_a_validation_error() -> None:
    from pydantic import ValidationError

    for fields in (
        {"boundary": "shared"},
        {**SHARED, "slot_class": "huge"},
        {"boundary": "shared_vm", "trust_domain": "My_Graders"},
    ):
        with pytest.raises(ValidationError):
            ChutesConfig(allow=[], **fields)


async def test_an_isolated_runtime_sends_no_boundary_and_joins_no_domain(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    await runtime.start()
    await runtime.teardown()
    (body,) = _creates(chutes_env)
    assert not {"boundary", "trust_domain", "slot_class"} & set(body)
    assert chutes_env.calls("POST", "/v1/trust-domains") == []
    assert chutes_env.calls("GET", "/v1/trust-domains/{id}") == []


async def test_a_shared_runtime_joins_its_domain_and_is_checked_once_before_use(
    chutes_env,
) -> None:
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED, slot_class="small"))
    await runtime.start()
    # Joined (created with the API's longest lifetime: the account held no domain of that name),
    # then the create; the signed session was read once, before the first exec.
    order = [(r["method"], r["route"]) for r in chutes_env.requests]
    first = [route for route in order if "/v1/sets" not in route[1] and route[1] != "/v1/images"]
    assert first[:3] == [
        ("GET", "/v1/trust-domains/{id}"),
        ("POST", "/v1/trust-domains"),
        ("POST", "/v1/sandboxes"),
    ]
    attestation = order.index(("GET", ATTESTATION))
    assert attestation < order.index(("POST", "/v1/sandboxes/{id}/exec"))
    (body,) = _creates(chutes_env)
    assert (body["boundary"], body["trust_domain"], body["slot_class"]) == (
        "shared_vm",
        "my-graders",
        "small",
    )
    assert json.loads(chutes_env.calls("POST", "/v1/trust-domains")[0]["body"]) == {
        "name": "my-graders",
        "lifetime_seconds": 86400,
    }
    await runtime.teardown()  # the terminal check does not read it again
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1
    second = ChutesRuntime(ChutesConfig(**SETUP, **SHARED, slot_class="small"))
    await second.start()
    await second.teardown()
    assert len(chutes_env.calls("POST", "/v1/trust-domains")) == 1  # joined as it stands
    members = {sbx.boundary["member"]["member_id"] for sbx in chutes_env.sandboxes.values()}
    assert len(members) == 1


async def test_a_shared_runtime_whose_view_differs_is_closed_before_use(chutes_env) -> None:
    chutes_env.faults.bind_boundary = {"mode": "isolated"}
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_a_shared_runtime_whose_signed_session_differs_is_closed_before_use(
    chutes_env,
) -> None:
    chutes_env.faults.session_boundary = {
        "member": None,
        "mode": "isolated",
        "slot": None,
        "trust_domain": None,
    }
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "its signed session names isolated" in info.value.message
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


def _gvisor_session(sbx) -> dict:
    """A gVisor sandbox's signed session (v5, the standard variant, its runtime block) for a
    sandbox the fake placed in a runc domain: the fields the client compares."""
    return {
        "schema": "chutes.sandbox-session.v5",
        "role": "console",
        "sandbox_variant": "standard",
        "openshell": None,
        "oci_runtime": {"name": "gvisor", "release": "release-20261116.0"},
        "boundary": {"mode": "shared_vm"},
        "tee_type": sbx.tee_type,
    }


async def test_a_shared_runtime_whose_signed_session_runs_another_runtime_is_never_retried(
    chutes_env,
) -> None:
    """A sandbox whose
    signed session runs another container runtime than its domain's is closed before its first use
    with ``boundary_mismatch`` as verifiers' ``ChutesScoredFailure``: a trust failure, never
    retried, though the candidate never started."""
    from verifiers.v1.errors import SandboxError

    chutes_env.session_document = _gvisor_session
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and not info.value.retryable
    assert isinstance(info.value, SandboxError)  # verifiers' own type, on the trace
    assert "the view names container runtime runc, and its signed session gvisor" in (
        info.value.message
    )
    assert info.value.details["field"] == "container_runtime"
    assert runtime.candidate_started is False
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_a_domain_whose_view_names_another_runtime_is_never_retried(
    chutes_env, monkeypatch
) -> None:
    """The same rule at the join: the domain created for this runtime (runc, as asked by default)
    answers with a view naming gVisor; the start fails before any sandbox with verifiers'
    ``ChutesScoredFailure``."""
    from verifiers.v1.errors import SandboxError

    from chutes_sandboxes import client as client_mod

    original = client_mod._decoded

    def decoded(response):
        document = original(response)
        if isinstance(document, dict) and "uuid" in document:
            document = {**document, "container_runtime": "gvisor"}
        return document

    monkeypatch.setattr(client_mod, "_decoded", decoded)
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and not info.value.retryable
    assert isinstance(info.value, SandboxError)
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_an_isolated_runtime_whose_signed_session_is_shared_is_closed_before_use(
    chutes_env,
) -> None:
    """An isolated sandbox's signed session is read before its first use too (one read, for the TEE
    and the boundary; the terminal check does not repeat it). Here the sandbox has no setup phase,
    so its candidate counts as started at begin; a ``boundary_mismatch`` closed before use is still
    a pre-start fault, at the start and at the teardown."""
    chutes_env.faults.session_boundary = {
        "member": {},
        "mode": "shared_vm",
        "slot": {},
        "trust_domain": {"id": "1" * 64, "kind": "direct"},
    }
    runtime = ChutesRuntime(ChutesConfig(allow=[], tee="tdx"))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "its signed session names shared_vm" in info.value.message
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    assert runtime._candidate_started is True
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.teardown()
    assert info.value.error_code == "boundary_mismatch"
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1


async def test_an_isolated_runtime_is_read_once_before_use_and_not_at_its_terminal_check(
    chutes_env,
) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=[], tee="tdx"))
    await runtime.start()
    order = [(r["method"], r["route"]) for r in chutes_env.requests]
    assert order.index(("GET", ATTESTATION)) < order.index(("POST", "/v1/sandboxes/{id}/exec"))
    await runtime.teardown()
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1


def _owner(chutes_env):
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    return SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=chutes_env.transport(),
    )


async def test_a_domain_in_another_tee_is_refused_before_any_create(chutes_env) -> None:
    owner = _owner(chutes_env)
    await owner.create_trust_domain("in-tdx", tee="tdx")
    await owner.aclose()
    runtime = ChutesRuntime(
        ChutesConfig(allow=[], boundary="shared_vm", trust_domain="in-tdx", tee="sev-snp")
    )
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.details.get("reason") == "tee_differs_from_domain"
    assert runtime.sandbox_id is None and chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_a_closing_or_expired_domain_is_replaced_by_a_new_one(chutes_env) -> None:
    """A named domain that has been closed, or has expired, takes no more
    sandboxes; the runtime joins a new domain of that name (a new id, so no VM carries over)
    instead of failing for good."""
    owner = _owner(chutes_env)
    old = await owner.create_trust_domain("going")
    await owner.close_trust_domain("going")
    runtime = ChutesRuntime(ChutesConfig(**SETUP, boundary="shared_vm", trust_domain="going"))
    await runtime.start()
    await runtime.teardown()
    (sbx,) = chutes_env.sandboxes.values()
    first = sbx.boundary["trust_domain"]["id"]
    assert first != old["id"] and runtime._boundary.domain_id == first
    chutes_env.pass_time(86400)  # expired, its view still open
    again = ChutesRuntime(ChutesConfig(**SETUP, boundary="shared_vm", trust_domain="going"))
    await again.start()
    await again.teardown()
    ids = [s.boundary["trust_domain"]["id"] for s in chutes_env.sandboxes.values()]
    assert len(set(ids + [old["id"]])) == 3
    await owner.aclose()


async def test_a_domain_it_creates_takes_later_sandboxes_past_r7(chutes_env) -> None:
    """Against the fake's lifetime rule (a sandbox ends within its domain's lifetime): the domain
    the runtime creates asks for the API's longest lifetime, so a sandbox of the default lifetime
    created hours later still fits. With the API's default (7800 s) it would not after 600 s."""
    first = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    await first.start()
    await first.teardown()
    (domain,) = chutes_env.trust_domains.values()
    chutes_env.pass_time(6 * 3600)
    later = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    await later.start()
    await later.teardown()
    assert len(chutes_env.trust_domains) == 1 and len(chutes_env.sandboxes) == 2


async def test_a_create_refused_because_its_domain_closed_joins_a_new_one(
    chutes_env, monkeypatch
) -> None:
    """R4 at the create (the domain closed after the join): the runtime joins a new domain of
    that name and sends the create once more, under a new key, before any sandbox exists."""
    from chutes_sandboxes.client import SandboxClient

    original = SandboxClient.create_sandbox
    keys: list[str] = []

    async def closing_first(self, body, *, idempotency_key, **kwargs):
        if not keys:
            for domain in chutes_env.trust_domains.values():
                domain["state"] = "closing"
        keys.append(idempotency_key)
        return await original(self, body, idempotency_key=idempotency_key, **kwargs)

    monkeypatch.setattr(SandboxClient, "create_sandbox", closing_first)
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    await runtime.start()
    await runtime.teardown()
    assert len(keys) == 2 and keys[0] != keys[1]
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 2
    (sbx,) = chutes_env.sandboxes.values()
    states = {d["id"]: d["state"] for d in chutes_env.trust_domains.values()}
    assert sorted(states.values()) == ["closing", "open"]
    assert states[sbx.boundary["trust_domain"]["id"]] == "open"
    assert runtime._boundary.domain_id == sbx.boundary["trust_domain"]["id"]


async def test_a_named_domain_too_short_for_the_sandbox_is_the_apis_refusal(chutes_env) -> None:
    """A domain its user named is never closed by the runtime: one whose remaining life does
    not cover the sandbox's lifetime is refused by the API's R7, a request error."""
    owner = _owner(chutes_env)
    await owner.create_trust_domain("my-graders", lifetime_seconds=3600)
    await owner.aclose()
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED))
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_refused"
    assert info.value.details["reason"] == "lifetime_exceeds_domain"
    assert chutes_env.calls("DELETE", "/v1/trust-domains/{id}") == []
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 1 and runtime.sandbox_id is None


async def test_an_owned_domain_too_short_for_the_sandbox_is_replaced(chutes_env) -> None:
    """A domain the caller derives (``owns_domain``, an adapter's own) is closed and
    replaced once its remaining life no longer covers the sandbox's lifetime plus the margin."""
    owner = _owner(chutes_env)
    old = await owner.create_trust_domain("my-graders", lifetime_seconds=3600)
    await owner.aclose()
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED), owns_domain=True)
    await runtime.start()
    await runtime.teardown()
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.boundary["trust_domain"]["id"] != old["id"]
    assert chutes_env.trust_domains[old["id"]]["state"] == "closing"
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 1


async def test_a_failed_domain_read_is_a_retryable_pre_start_fault(chutes_env) -> None:
    chutes_env.faults.status_once[("GET", "/v1/trust-domains/{id}")] = [
        (503, "edge_api_not_open", False, {})
    ] * 5
    runtime = ChutesRuntime(ChutesConfig(allow=[], **SHARED))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.retryable and runtime.sandbox_id is None
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


def _replacing_create(chutes_env, monkeypatch, times: int = 1) -> list[str]:
    """Before each of the first ``times`` creates another caller (another grader's event loop or
    process, or the domain's user) closes the domain and opens a new one of that name: the create,
    which names its domain by name, lands in the new one. The keys sent are returned."""
    from chutes_sandboxes.client import SandboxClient

    original = SandboxClient.create_sandbox
    keys: list[str] = []

    async def replaced_first(self, body, *, idempotency_key, **kwargs):
        if len(keys) < times:
            owner = _owner(chutes_env)
            await owner.close_trust_domain(body["trust_domain"])
            await owner.create_trust_domain(body["trust_domain"], lifetime_seconds=86400)
            await owner.aclose()
        keys.append(idempotency_key)
        return await original(self, body, idempotency_key=idempotency_key, **kwargs)

    monkeypatch.setattr(SandboxClient, "create_sandbox", replaced_first)
    return keys


@pytest.mark.parametrize("owns_domain", [True, False])
async def test_a_create_that_lands_in_a_replaced_domain_is_sent_once_more(
    chutes_env, monkeypatch, owns_domain
) -> None:
    """The domain is replaced between the runtime's join and its create (by another grader in
    another event loop or process, which the per-loop lock does not serialize; a harness may run
    each session on its own thread and loop). The create lands in the new domain; its sandbox is
    deleted before its first use, the runtime joins again and sends the create once more under a new
    key, and the start succeeds in the new domain instead of failing with ``boundary_mismatch``."""
    keys = _replacing_create(chutes_env, monkeypatch)
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED), owns_domain=owns_domain)
    await runtime.start()
    assert len(keys) == 2 and keys[0] != keys[1]
    misplaced, used = chutes_env.sandboxes.values()
    assert misplaced.deleted and not used.deleted and runtime.sandbox_id == used.id
    new = used.boundary["trust_domain"]["id"]
    assert misplaced.boundary["trust_domain"]["id"] == new == runtime._boundary.domain_id
    assert chutes_env.trust_domains[new]["state"] == "open"
    execs = {r["path"].split("/")[3] for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")}
    assert execs == {used.id}
    attested = {r["path"].split("/")[3] for r in chutes_env.calls("GET", ATTESTATION)}
    assert attested == {used.id}
    await runtime.teardown()
    assert len(chutes_env.calls("DELETE", "/v1/trust-domains/{id}")) == 1  # the other caller's


async def test_a_create_that_lands_in_a_replacement_again_is_closed_before_use(
    chutes_env, monkeypatch
) -> None:
    """The create is sent once more only once: one that lands in a replaced domain again is
    ``boundary_mismatch``, a retryable pre-start fault, and its sandbox is closed before use."""
    keys = _replacing_create(chutes_env, monkeypatch, times=2)
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED), owns_domain=True)
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "another id for trust domain my-graders" in info.value.message
    assert len(keys) == 2 and all(sbx.deleted for sbx in chutes_env.sandboxes.values())
    assert chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_a_misplaced_sandbox_whose_delete_fails_is_closed_as_a_mismatch(
    chutes_env, monkeypatch
) -> None:
    """A sandbox in a replaced domain that cannot be deleted at once is not left behind: the
    create is not sent again, and the start closes it as ``boundary_mismatch``."""
    keys = _replacing_create(chutes_env, monkeypatch)
    chutes_env.faults.status_once[("DELETE", "/v1/sandboxes/{id}")] = [
        (409, "sandbox_busy", False, {})
    ]
    runtime = ChutesRuntime(ChutesConfig(**SETUP, **SHARED), owns_domain=True)
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    (sbx,) = chutes_env.sandboxes.values()
    assert len(keys) == 1 and sbx.deleted
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 2
