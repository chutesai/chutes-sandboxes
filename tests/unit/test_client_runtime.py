"""The container runtime of a direct trust domain on the client side (client 0.5.0), against the
fake API: ``create_trust_domain(container_runtime=...)``, the joined boundary's runtime,
``boundary_mismatch`` when a sandbox's view or signed session names another runtime, the join's
refusal of a domain of another runtime, ``runtime_not_offered``, and the label constants, word for
word."""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes import client as client_mod
from chutes_sandboxes.client import (
    BOUNDARY_MISMATCH,
    ApiError,
    container_runtime_fact,
    new_key,
    requested_boundary,
    signed_container_runtime,
    trust_domain_view_problem,
    view_boundary_problem,
)
from chutes_sandboxes.errors import (
    CLOSED_BEFORE_USE,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesScoredFailure,
    RuntimeMismatch,
    closed_before_use,
    reclassify,
)

pytestmark = pytest.mark.anyio
CREATE = {"image": "python:3.12-slim", "workdir": "/app"}
DOMAIN = "graders"
ATTESTATION = "/v1/sandboxes/{id}/attestation"
RELEASE = "release-20261116.0"


async def _gvisor_sandbox(client, stack, *, slot_class: str = "small") -> tuple:
    stack.gvisor_tees = ("tdx", "sev-snp")
    domain = await client.create_trust_domain(DOMAIN, tee="tdx", container_runtime="gvisor")
    boundary = requested_boundary("shared_vm", DOMAIN, slot_class).joined(domain)
    view = await client.create_sandbox(
        {**CREATE, **boundary.body_fields()}, idempotency_key=new_key()
    )
    return domain, boundary, view


# ------------------------------------------------------------------ the wording's constants


def test_the_labels_are_the_plans_wording() -> None:
    assert client_mod.CONTAINER_RUNTIMES == ("runc", "gvisor")
    assert client_mod.CONTAINER_RUNTIME_LABEL == "Container runtime"
    assert client_mod.CONTAINER_RUNTIME_OPTIONS == {
        "runc": "runc (default)",
        "gvisor": "gVisor (runsc)",
    }
    assert client_mod.RUNC_ONLY_NOTICE == "This TEE's Shared VMs offer only runc."
    assert client_mod.DOMAIN_RUNTIME_TEXTS == {
        "gvisor": "Container runtime: gVisor (runsc), for every container in this domain's VMs.",
        "runc": "Container runtime: runc.",
    }
    assert container_runtime_fact("gvisor", RELEASE) == f"gVisor (runsc {RELEASE})"
    assert container_runtime_fact("runc") == "runc"
    assert [s.format(release=RELEASE) for s in client_mod.GVISOR_VIEW_SENTENCES] == [
        f"Each container in this VM ran under gVisor (runsc {RELEASE}), a user-space kernel "
        "between the container's processes and the VM's kernel. It narrows what a container can "
        "reach in the VM's kernel. A Shared VM is still not a boundary against untrusted code.",
        "The offline verifier checks the runtime of every container in this VM from the VM's "
        "signed records.",
    ]
    assert client_mod.GVISOR_DOMAIN_SENTENCE.format(release=RELEASE).startswith(
        f"Each container in this trust domain's VMs runs under gVisor (runsc {RELEASE}), a "
        "user-space kernel"
    )
    help_text = client_mod.GVISOR_CREATE_HELP
    for needle in (
        "a user-space kernel",
        "a Shared VM is still not a boundary against untrusted code",
        "an escape still reaches every container in the VM",
        "Network connections are still made by the VM's kernel, through the same egress allowlist.",
        "the kernel version reads 4.19.0-gvisor",
        "AMX is not available on Intel TDX",
        "Docker does not run inside the sandbox",
        "The runtime is fixed when the domain is created.",
    ):
        assert needle in help_text, needle
    # No figure in the create help (the docs carry the measured figures by TEE).
    assert not any(ch.isdigit() for ch in help_text.replace("4.19.0", ""))


def test_no_runtime_text_makes_a_claim_the_wording_forbids() -> None:
    """The words never used for gVisor."""
    texts = [
        client_mod.GVISOR_CREATE_HELP,
        client_mod.GVISOR_DOMAIN_SENTENCE,
        *client_mod.GVISOR_VIEW_SENTENCES,
        *client_mod.DOMAIN_RUNTIME_TEXTS.values(),
        *client_mod.CONTAINER_RUNTIME_OPTIONS.values(),
    ]
    lowered = " ".join(texts).lower()
    for phrase in (
        "isolated",
        "isolation",
        "cannot escape",
        "escape-proof",
        "kernel-isolated",
        "isolates the network",
        "the same posture",
        "the same seccomp",
        "attested gvisor",
        "verified gvisor",
        "no performance cost",
        "hardened",
        "docker-in-docker",
        "safe for untrusted",
    ):
        assert phrase not in lowered, phrase


def test_the_client_knows_runtime_not_offered_and_it_is_not_retried() -> None:
    from chutes_sandboxes_runner import sandbox_session as ss

    assert "runtime_not_offered" in client_mod.KNOWN_CODES
    assert ss.SL02_CODES["runtime_not_offered"] == 400
    assert "runtime_not_offered" not in client_mod.CAPACITY_CODES


def test_the_signed_runtime_is_gvisor_only_for_a_gvisor_sandboxs_session() -> None:
    gvisor = {
        "schema": "chutes.sandbox-session.v5",
        "role": "console",
        "sandbox_variant": "standard",
        "oci_runtime": {"name": "gvisor"},
    }
    assert signed_container_runtime(gvisor) == "gvisor"
    for other in (
        {**gvisor, "sandbox_variant": "openshell", "oci_runtime": None},
        {**gvisor, "role": "runner"},
        {**gvisor, "schema": "chutes.sandbox-session.v4"},
        {"schema": "chutes.sandbox-session.v4"},
    ):
        assert signed_container_runtime(other) == "runc", other


# ------------------------------------------------------------------ the domain routes


async def test_a_gvisor_domain_is_asked_for_and_its_view_names_it(fake_client, fake_stack) -> None:
    fake_stack.gvisor_tees = ("tdx",)
    view = await fake_client.create_trust_domain(DOMAIN, tee="tdx", container_runtime="gvisor")
    assert trust_domain_view_problem(view, DOMAIN) is None
    assert (view["container_runtime"], view["container_runtime_release"]) == ("gvisor", RELEASE)
    body = json.loads(fake_stack.calls("POST", "/v1/trust-domains")[-1]["body"])
    assert body == {"name": DOMAIN, "tee": "tdx", "container_runtime": "gvisor"}
    # The same name with the same runtime is the open domain; with none (runc) it is 409.
    again = await fake_client.create_trust_domain(DOMAIN, tee="tdx", container_runtime="gvisor")
    assert again["id"] == view["id"]
    with pytest.raises(ApiError) as info:
        await fake_client.create_trust_domain(DOMAIN, tee="tdx")
    assert (info.value.status, info.value.error_code) == (409, "trust_domain_exists")


async def test_runc_is_the_default_and_is_sent_only_when_asked(fake_client, fake_stack) -> None:
    view = await fake_client.create_trust_domain(DOMAIN)
    assert view["container_runtime"] == "runc"
    assert "container_runtime" not in json.loads(
        fake_stack.calls("POST", "/v1/trust-domains")[-1]["body"]
    )
    await fake_client.create_trust_domain("other", container_runtime="runc")
    assert json.loads(fake_stack.calls("POST", "/v1/trust-domains")[-1]["body"]) == {
        "name": "other",
        "container_runtime": "runc",
    }


async def test_a_tee_without_gvisor_is_runtime_not_offered(fake_client, fake_stack) -> None:
    with pytest.raises(ApiError) as info:
        await fake_client.create_trust_domain(DOMAIN, tee="tdx", container_runtime="gvisor")
    assert (info.value.status, info.value.error_code) == (400, "runtime_not_offered")
    assert info.value.details == {"field": "container_runtime", "tee": "tdx"}
    assert not info.value.retryable


@pytest.mark.parametrize("value", ["kata", "GVISOR", "", "none"])
async def test_a_value_that_is_no_runtime_never_reaches_the_api(
    fake_client, fake_stack, value
) -> None:
    with pytest.raises(ValueError):
        await fake_client.create_trust_domain(DOMAIN, container_runtime=value)
    assert fake_stack.requests == []


async def test_a_view_naming_gvisor_for_a_runc_create_is_a_boundary_mismatch(
    fake_client, fake_stack, monkeypatch
) -> None:
    original = client_mod._decoded

    def decoded(response):
        document = original(response)
        if isinstance(document, dict) and "uuid" in document:
            document = {**document, "container_runtime": "gvisor"}
        return document

    monkeypatch.setattr(client_mod, "_decoded", decoded)
    # A trust failure, never retried: not a retryable ChutesPlatformFault.
    with pytest.raises(ChutesScoredFailure) as info:
        await fake_client.create_trust_domain(DOMAIN)
    assert not isinstance(info.value, ChutesPlatformFault) and not info.value.retryable
    assert info.value.error_code == BOUNDARY_MISMATCH
    assert info.value.details == {"field": "container_runtime"}
    assert "asked for with container runtime runc, and its view names gvisor" in str(info.value)
    assert type(info.value.message) is str


async def test_a_join_never_puts_a_sandbox_under_another_runtime(fake_client, fake_stack) -> None:
    fake_stack.gvisor_tees = ("tdx",)
    await fake_client.create_trust_domain(DOMAIN, tee="tdx")
    with pytest.raises(ChutesRequestError) as info:
        await fake_client.join_trust_domain(DOMAIN, tee="tdx", container_runtime="gvisor")
    assert info.value.error_code == "trust_domain_exists"
    assert info.value.details == {"field": "container_runtime"}
    joined = await fake_client.join_trust_domain("fresh", tee="tdx", container_runtime="gvisor")
    assert joined["container_runtime"] == "gvisor"
    # Without a runtime, a join takes the domain as it stands, and its boundary its runtime.
    view = await fake_client.join_trust_domain("fresh")
    boundary = requested_boundary("shared_vm", "fresh").joined(view)
    assert boundary.container_runtime == "gvisor"


# ------------------------------------------------------------------ sandboxes in the domain


async def test_a_gvisor_sandbox_passes_with_its_view_and_signed_session(
    fake_client, fake_stack
) -> None:
    domain, boundary, view = await _gvisor_sandbox(fake_client, fake_stack)
    assert boundary.container_runtime == "gvisor"
    assert view["boundary"]["container_runtime"] == "gvisor"
    assert view_boundary_problem(view, None, boundary) is None
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    assert await fake_client.session_problem(view["id"], "any", running, boundary) is None
    assert len(fake_stack.calls("GET", ATTESTATION)) == 1


async def test_a_view_or_session_of_another_runtime_is_a_boundary_mismatch(
    fake_client, fake_stack
) -> None:
    domain, boundary, view = await _gvisor_sandbox(fake_client, fake_stack)
    block = view["boundary"]
    runc_view = {**view, "boundary": {**block, "container_runtime": "runc"}}
    problem = view_boundary_problem(runc_view, None, boundary)
    assert problem == (
        "the create joined a gvisor trust domain, and the view names container runtime runc"
    )
    assert isinstance(problem, RuntimeMismatch)  # a trust failure, never retried
    unnamed = {**view, "boundary": {k: v for k, v in block.items() if k != "container_runtime"}}
    assert "names container runtime runc" in str(view_boundary_problem(unnamed, None, boundary))
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    attestation = await fake_client.attestation(view["id"])
    session = attestation["session"]["document"]
    # The signed session of a runc sandbox (v4) under a gVisor view.
    runc_session = {
        k: v for k, v in session.items() if k not in ("sandbox_variant", "openshell", "oci_runtime")
    }
    runc_session["schema"] = "chutes.sandbox-session.v4"
    assert view_boundary_problem(view, runc_session, boundary) == (
        "the view names container runtime gvisor, and its signed session runc"
    )
    other_release = {**session, "oci_runtime": {"name": "gvisor", "release": "release-1.0"}}
    release_problem = view_boundary_problem(view, other_release, boundary)
    assert release_problem == "the view names another runsc release than its signed session"
    assert isinstance(release_problem, RuntimeMismatch)
    # An OpenShell variant's session is no shared session: a boundary problem, not a runtime one.
    variant = {**session, "sandbox_variant": "openshell", "oci_runtime": None}
    variant_problem = view_boundary_problem(view, variant, boundary)
    assert variant_problem == (
        "the create asked for a shared VM, and its signed session names shared_vm"
    )
    assert not isinstance(variant_problem, RuntimeMismatch)
    fake_stack.session_document = lambda sbx: runc_session
    found = await fake_client.session_problem(view["id"], "any", running, boundary)
    assert found == (
        BOUNDARY_MISMATCH,
        "the view names container runtime gvisor, and its signed session runc",
    )
    assert found is not None and isinstance(found[1], RuntimeMismatch)


def test_a_runtime_mismatch_closed_before_use_is_never_retried() -> None:
    """``closed_before_use`` makes a container-runtime mismatch a ``ChutesScoredFailure``
    (``details.field`` ``container_runtime``), which ``reclassify`` keeps, whatever the flag says;
    any other boundary mismatch stays the pre-start ``ChutesPlatformFault``."""
    trust = closed_before_use(RuntimeMismatch("the view names container runtime runc"))
    assert type(trust) is ChutesScoredFailure and not trust.retryable
    assert trust.error_code == BOUNDARY_MISMATCH and type(trust.message) is str
    assert trust.details == {CLOSED_BEFORE_USE: True, "field": "container_runtime"}
    assert reclassify(trust, agent_candidate_started=False) is trust
    placement = closed_before_use("the view names slot class large")
    assert type(placement) is ChutesPlatformFault and placement.retryable
    assert placement.details == {CLOSED_BEFORE_USE: True}
    shared = requested_boundary("shared_vm", DOMAIN)
    plain = view_boundary_problem({"boundary": {"mode": "isolated"}}, None, shared)
    assert plain == "the create asked for a shared VM, and the view names isolated"
    assert not isinstance(plain, RuntimeMismatch)


async def test_a_runc_domains_sandbox_whose_session_is_gvisor_is_a_mismatch(
    fake_client, fake_stack
) -> None:
    domain = await fake_client.create_trust_domain(DOMAIN, tee="tdx")
    boundary = requested_boundary("shared_vm", DOMAIN, "small").joined(domain)
    assert boundary.container_runtime == "runc"
    view = await fake_client.create_sandbox(
        {**CREATE, **boundary.body_fields()}, idempotency_key=new_key()
    )
    assert view_boundary_problem(view, None, boundary) is None
    running = await fake_client.wait_running(view["id"], budget_seconds=30)
    session = (await fake_client.attestation(view["id"]))["session"]["document"]
    gvisor = {
        **session,
        "schema": "chutes.sandbox-session.v5",
        "sandbox_variant": "standard",
        "openshell": None,
        "oci_runtime": {"name": "gvisor", "release": RELEASE},
    }
    fake_stack.session_document = lambda sbx: gvisor
    found = await fake_client.session_problem(view["id"], "any", running, boundary)
    assert found == (
        BOUNDARY_MISMATCH,
        "the view names container runtime runc, and its signed session gvisor",
    )
    assert found is not None and isinstance(found[1], RuntimeMismatch)
