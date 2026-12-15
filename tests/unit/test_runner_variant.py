"""The runner TD's side of the OpenShell variant's hosted runs
(``chutes_sandboxes_runner.variant``): the relay's TLS material bound to the runner session's
issuer, the listener over TLS, a run spec v4 against this image, the agent TD's pre-use check (each
of its refusals), and the relay token sealed by the runner itself to the session it checked (opened
again with the TD's key), installed before the trial is served, and refused for every failed check.

The hardware roots are synthetic (``tests.fakes.tee``) and no socket leaves loopback; every value
is a dummy."""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import json
import os
import socket
import ssl
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes_runner import agents, variant
from chutes_sandboxes_runner import binding as binding_mod
from chutes_sandboxes_runner import sandbox_session as ss
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chutes_sandboxes import sandbox_session as client_ss
from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.credentials import HOLDER
from tests.fakes import evidence_v5 as e5
from tests.fakes import relay_root as rr
from tests.fakes import runner_td as fakes
from tests.fakes import tee

pytestmark = pytest.mark.anyio
RUNNER_ADDRESS = e5.RELAY["address"]


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    yield pinned
    HOLDER.clear()


# ------------------------------------------------------------------ the TLS material


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _cert(
    subject: str,
    key: Any,
    issuer: tuple[x509.Name, Any] | None = None,
    *,
    ca: bool = False,
    names: tuple[str, ...] = (),
    server: bool = True,
    days: int = 1,
    hours: float | None = None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    issuer_name, issuer_key = issuer or (name, key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + (dt.timedelta(hours=hours) if hours else dt.timedelta(days=days)))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
    if not ca:
        usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _key_pem(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


class Issuer:
    """A synthetic runner session's relay root (shared module revision 3.1,
    ``tests.fakes.relay_root``) and a relay leaf it signed: the handover's chain is the leaf,
    then the root."""

    def __init__(
        self, *, names: tuple[str, ...] = (ss.RELAY_ROOT_NAME,), server: bool = True
    ) -> None:
        self.root = rr.RelayRoot()
        self.key = self.root.key
        self.cert = self.root.cert
        self.leaf_key, self.leaf = self.root.leaf(names=names, server=server)

    @property
    def spki(self) -> str:
        return self.root.spki

    def material(self, **edits: str) -> dict[str, str]:
        out = {"chain_pem": _pem(self.leaf) + _pem(self.cert), "key_pem": _key_pem(self.leaf_key)}
        out.update(edits)
        return out

    def session(self) -> dict[str, Any]:
        """The runner session's parts the relay reads: the root it names, its ``issued_at`` (an
        hour ago) and its lifetime (a day), so the 12 h leaf ends within both."""
        return self.root.session(issuer_spki_sha256="ab" * 32)


def _boot_signed(issuer: Issuer) -> tuple[dict[str, str], dict[str, Any]]:
    """Shared module revision 3's chain: a relay leaf signed by the runner's boot key, then the boot
    certificate (setup-tls-certs.sh's profile: no basicConstraints, no keyCertSign), under a session
    naming its relay root."""
    boot_key = _key()
    boot = _cert("attestation-service", boot_key, days=2)
    leaf_key = _key()
    leaf = _cert(
        "model relay", leaf_key, (boot.subject, boot_key), names=(ss.RELAY_ROOT_NAME,), hours=12
    )
    material = {"chain_pem": _pem(leaf) + _pem(boot), "key_pem": _key_pem(leaf_key)}
    return material, issuer.session()


def test_the_relay_context_takes_only_a_leaf_for_the_relay_under_the_runners_issuer() -> None:
    issuer = Issuer()
    context = variant.relay_ssl_context(issuer.material(), issuer.session())
    assert isinstance(context, ssl.SSLContext)
    other = Issuer()
    refusals = {
        "another issuer": (issuer.material(), other.session()),
        "another name": (Issuer(names=("relay.example.org",)).material(), None),
        "client leaf": (Issuer(server=False).material(), None),
        "another key": (issuer.material(key_pem=_key_pem(_key())), issuer.session()),
        "leaf only": (issuer.material(chain_pem=_pem(issuer.leaf)), issuer.session()),
        "foreign leaf": (
            issuer.material(chain_pem=_pem(other.leaf) + _pem(issuer.cert)),
            issuer.session(),
        ),
        "no key": ({"chain_pem": issuer.material()["chain_pem"]}, issuer.session()),
        # Shared module revision 3's form: a leaf the boot key signed, then the boot certificate.
        "boot-signed chain": _boot_signed(issuer),
    }
    for name, (material, session) in refusals.items():
        if session is None:
            built = Issuer(
                names=("relay.example.org",) if name == "another name" else (agents.RELAY_NAME,),
                server=name != "client leaf",
            )
            material, session = built.material(), built.session()
        with pytest.raises(variant.RelayUnavailable):
            variant.relay_ssl_context(material, session)
    # The key is checked against the leaf before OpenSSL loads them (its own refusal is generic).
    with pytest.raises(variant.RelayUnavailable, match="the relay's key is not its leaf's"):
        variant.relay_ssl_context(issuer.material(key_pem=_key_pem(_key())), issuer.session())
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=3)
    with pytest.raises(variant.RelayUnavailable, match="valid now"):
        variant.relay_ssl_context(issuer.material(), issuer.session(), now=later)


async def test_the_relay_listens_over_tls_with_its_leaf_and_records_in_the_chain() -> None:
    issuer = Issuer()
    sink = fakes.SyntheticSandboxd({"session": {"schema": ss.SESSION_SCHEMA_V5, "role": "runner"}})
    recorder = fakes.rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V5)
    started = await variant.start_relay(
        spec=_spec(),
        session=issuer.session(),
        material={**issuer.material(), "address": RUNNER_ADDRESS},
        recorder=recorder,
        store=fakes.MemoryStore(),
        model="m/x",
        listen=("127.0.0.1", 0),
    )
    port = started.server.sockets[0].getsockname()[1]
    client = ssl.create_default_context(cadata=_pem(issuer.cert))
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client, server_hostname=agents.RELAY_NAME
        )
        writer.write(b"HEAD /api/hello HTTP/1.1\r\nhost: relay\r\nconnection: close\r\n\r\n")
        await writer.drain()
        line = await reader.readline()
        writer.close()
        assert line.startswith(b"HTTP/1.1 200")
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=client, server_hostname="other.example.org"
            )
    finally:
        await started.aclose()
    assert started.address == RUNNER_ADDRESS
    with pytest.raises(variant.RelayUnavailable, match="no relay address and TLS material"):
        await variant.start_relay(
            spec=_spec(),
            session=issuer.session(),
            material=None,
            recorder=recorder,
            store=fakes.MemoryStore(),
            model="m/x",
        )


# ------------------------------------------------------------------ the run spec


def _spec(**edits: Any) -> dict[str, Any]:
    plan = e5.hosted_spec_plan()
    spec = {
        "schema": ss.RUN_SPEC_SCHEMA_V7,
        "run_id": "run-fixture",
        "agent": "claude-code",
        "boundary": {"mode": "isolated"},
        "sandbox_variant": "openshell",
        "openshell": {
            "policy_template_sha256": op.policy_template_sha256("claude-code"),
            "run_relay_profile_sha256": op.run_relay_profile_sha256("claude-code", 18443),
        },
        "egress": {"allow": plan["agent"]["allow"], "plans": {"agent": plan, "grader": None}},
        "tee_type": "tdx",
        "set": {"harness": "harbor"},
        "model": {"provider": "chutes", "model": "m/x-TEE"},
    }
    spec.update(edits)
    return spec


def test_a_run_spec_v4_names_what_this_runner_image_pins() -> None:
    assert variant.spec_problems(_spec()) == []
    other_port = _spec(
        openshell={
            "policy_template_sha256": op.policy_template_sha256("claude-code"),
            "run_relay_profile_sha256": op.run_relay_profile_sha256("claude-code", 19443),
        }
    )
    assert variant.spec_problems(other_port) == ["openshell"]
    assert variant.spec_problems(_spec(agent="terminus-2")) == ["agent"]
    assert variant.spec_problems(_spec(sandbox_variant="standard")) == ["sandbox_variant"]
    with_setup = _spec()
    with_setup["egress"]["plans"]["agent"]["setup"] = {"allow": []}
    assert variant.spec_problems(with_setup) == ["agent plan"]
    graded = _spec()
    graded["egress"]["plans"]["grader"] = e5.hosted_spec_plan()
    assert variant.spec_problems(graded) == ["grader plan"]
    shared = _spec(boundary={"mode": "shared_vm"})
    assert variant.spec_problems(shared) == ["boundary"]
    # A model, a variant TEE (TDX in the first cut) and a Harbor set.
    assert variant.spec_problems(_spec(model=None)) == ["model"]
    assert variant.spec_problems(_spec(tee_type="sev-snp")) == ["tee_type"]
    assert variant.spec_problems(_spec(set={"harness": "qa"})) == ["harness"]


# ------------------------------------------------------------------ the pre-use check


def _relay(spec: dict | None = None, **options: Any) -> variant.RunnerRelay:
    # Shared module revision 3.1: a runner session names its relay root (the relay's issuer SPKI)
    # and, apart from it, its boot key, which no relay names.
    session = options.pop(
        "session", {"keys": {"issuer_spki_sha256": "cd" * 32, "relay_root_spki_sha256": "ab" * 32}}
    )
    return variant.RunnerRelay(
        relay=variant.rl.Relay(model="m/x"),
        spec=spec or _spec(),
        session=session,
        agent=agents.CLAUDE_CODE,
        address=RUNNER_ADDRESS,
        **options,
    )


def _params(spec: dict | None = None) -> dict[str, Any]:
    plan = (spec or _spec())["egress"]["plans"]["agent"]
    return {"plan_sha256": ss.canonical_sha256(plan)}


def test_an_agent_session_built_from_the_spec_for_this_runner_binds() -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    assert _relay().problems(built.session, _params()) == []


def test_an_agent_relay_naming_the_runners_boot_key_is_not_this_runners() -> None:
    """Shared module revision 3.1: the relay an agent session names is bound by the runner
    session's relay root; one naming the runner's boot SPKI (shared module revision 3's binding)
    is refused before use."""
    boot = {"keys": {"issuer_spki_sha256": "ab" * 32, "relay_root_spki_sha256": "cd" * 32}}
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    assert _relay(session=boot).problems(built.session, _params()) == ["relay"]
    rooted = e5.hosted_variant(relay_root_spki="cd" * 32)
    assert _relay(session=boot).problems(rooted.session, _params()) == []
    assert _relay(session=boot).own_relay()["issuer_spki_sha256"] == "cd" * 32


def _edited(edit) -> dict[str, Any]:
    session = copy.deepcopy(e5.hosted_variant(relay_root_spki="ab" * 32).session)
    edit(session)
    return session


@pytest.mark.parametrize(
    ("name", "edit", "expected"),
    [
        (
            "another runner",
            lambda s: s["openshell"]["relay"].update(issuer_spki_sha256="cd" * 32),
            "relay",
        ),
        ("another port", lambda s: s["openshell"]["relay"].update(port=19443), "relay"),
        ("not this TD", lambda s: s["openshell"]["relay"].update(address="10.0.0.9"), "relay"),
        (
            "another name",
            lambda s: s["openshell"]["relay"].update(name="relay.example.org"),
            "relay",
        ),
        (
            "another policy",
            lambda s: s["openshell"].update(base_policy_sha256="ef" * 32),
            "base policy",
        ),
        (
            "another compile",
            lambda s: s["openshell"].update(compiled_policy_sha256="ef" * 32),
            "compiled policy",
        ),
        (
            "another profile",
            lambda s: s["openshell"]["providers"][0].update(profile_sha256="ef" * 32),
            "providers",
        ),
        ("another plan", lambda s: s["egress"].update(plan_sha256="ef" * 32), "plan"),
        (
            "binaries off the table",
            lambda s: s["openshell"]["binaries"].update(gateway="ef" * 32),
            "openshell release",
        ),
        (
            "telemetry on",
            lambda s: s["openshell"]["telemetry"].update(enabled=True),
            "openshell release",
        ),
        ("a console", lambda s: s.update(role="console"), "variant role"),
        ("a standard session", lambda s: s.update(schema=ss.SESSION_SCHEMA_V4), "session v5"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_each_pre_use_refusal_of_an_agent_session(name, edit, expected) -> None:
    problems = _relay().problems(_edited(edit), _params())
    assert expected in problems, (name, problems)


def test_a_create_that_did_not_post_the_specs_plan_is_refused() -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    assert _relay().problems(built.session, {"plan_sha256": "ef" * 32}) == ["create plan"]


def test_a_spec_whose_tasks_hosts_differ_gives_another_policy_and_is_refused() -> None:
    spec = _spec()
    spec["egress"]["plans"]["agent"]["agent"]["allow"] = [{"host": "files.pythonhosted.org"}]
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    problems = _relay(spec).problems(built.session, _params(spec))
    assert {"base policy", "compiled policy", "plan"} <= set(problems)


def test_the_binding_check_takes_the_variants_checks_for_a_run_spec_v4() -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    spec = _spec()
    calls: list = []

    class Spy:
        def problems(self, session, params):
            calls.append((session["sandbox_id"], params))
            return ["spied"]

    problems = binding_mod.pre_use_problems(
        built.session,
        params={"run": {"run_id": "run-fixture", "trial_id": "trial-1", "role": "agent"}},
        spec=spec,
        trial_id="trial-1",
        task=None,
        builds={},
        imports={},
        variant=Spy(),
    )
    assert "spied" in problems and calls and calls[0][0] == built.sandbox_id
    assert "plan_sha256" not in problems and "spec plan" not in problems
    alone = binding_mod.pre_use_problems(
        built.session,
        params={"run": {"run_id": "run-fixture", "trial_id": "trial-1", "role": "agent"}},
        spec=spec,
        trial_id="trial-1",
        task=None,
        builds={},
        imports={},
    )
    assert "relay" in alone  # no relay for the run: the variant never binds


# ------------------------------------------------------------------ the relay token


class Client:
    """The run's client as ``admit`` uses it: the credentials route, answering the envelope's
    digest (or an error)."""

    def __init__(self, error: Exception | None = None, digest: str | None = None) -> None:
        self.error = error
        self.digest = digest
        self.sent: list[tuple[str, bytes]] = []

    async def openshell_credentials(self, sandbox_id: str, envelope: bytes) -> dict:
        self.sent.append((sandbox_id, envelope))
        if self.error is not None:
            raise self.error
        return {
            "envelope_sha256": self.digest or client_ss.sha256_hex(envelope),
            "providers": [{"name": "run-relay", "status": "installed"}],
        }


class Gate:
    def __init__(self) -> None:
        self.secrets: list[str] = []

    def add_secret(self, value: str) -> None:
        self.secrets.append(value)


def _admitting(built, **options: Any) -> variant.RunnerRelay:
    return _relay(
        table=options.pop("table", e5.table_with(built)),
        session={
            "keys": {
                # Shared module revision 3.1: the runner session's relay root binds the relay.
                "relay_root_spki_sha256": built.session["openshell"]["relay"]["issuer_spki_sha256"]
            }
        },
        **options,
    )


async def test_the_runner_seals_the_trials_token_installs_it_and_only_then_serves_it(
    synthetic, monkeypatch
) -> None:
    from chutes_sandboxes import openshell as osh

    async def no_fetch(*_args, **_kwargs):
        raise AssertionError("the runner fetched Intel's collateral itself")

    # The collateral is the view's (sandbox-api's capture): the runner makes no connection for it.
    monkeypatch.setattr(osh, "intel_collateral", no_fetch)
    monkeypatch.setattr(osh, "_fetch_intel", no_fetch)
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    relay = _admitting(built)
    client, gate = Client(), Gate()
    bindings = binding_mod.Bindings(spec=_spec(), runner_sandbox_id=fakes.RUNNER_SID)
    problems = await relay.admit(
        client,
        trial_id="trial-1",
        sandbox_id=built.sandbox_id,
        view=e5.attestation_view(synthetic, built),
        gate=gate,
        bindings=bindings,
    )
    assert problems == []
    ((sandbox_id, envelope),) = client.sent
    assert sandbox_id == built.sandbox_id
    opened = client_ss.open_credential_release(
        json.loads(envelope),
        session=built.session,
        recipient=built.release,
        profiles={"run-relay": e5.HOSTED_PROFILE},
    )
    token = opened["providers"]["run-relay"]["ANTHROPIC_API_KEY"]
    assert relay.relay.serves("trial-1")
    # The token joins every scan; it is in no record, envelope header or digest.
    assert token.encode() in bindings.secrets and gate.secrets == [token]
    assert token in HOLDER.registered_secrets()
    assert token.encode() not in json.dumps(json.loads(envelope)["header"]).encode()
    answer = await relay.relay.handle("POST", "/v1/models", {"x-api-key": token}, b"")
    assert answer.status == 404  # GET only; and with the token the trial is known
    listed = await relay.relay.handle("GET", "/v1/models", {"x-api-key": token}, b"")
    assert listed.status == 200


@pytest.mark.parametrize(
    "case", ["no variant release", "another envelope", "not installed", "another sandbox"]
)
async def test_a_trials_token_is_never_served_unless_every_check_passed(synthetic, case) -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    options: dict[str, Any] = {}
    client = Client()
    sandbox_id = built.sandbox_id
    if case == "no variant release":
        options["table"] = None  # the packaged table: no member release of this run
    elif case == "another envelope":
        client = Client(digest="ef" * 32)
    elif case == "not installed":
        client = Client(error=RuntimeError("refused"))
    else:
        sandbox_id = "5d07508e-f270-4cbe-ab45-c8c5a9a9e766"
    relay = _admitting(built, **options) if options else _admitting(built)
    if case == "no variant release":
        relay.table = None
    problems = await relay.admit(
        client,
        trial_id="trial-1",
        sandbox_id=sandbox_id,
        view=e5.attestation_view(synthetic, built),
        gate=Gate(),
        bindings=None,
    )
    assert problems and problems[0].startswith(variant.SEAL_REFUSED)
    assert not relay.relay.serves("trial-1")
    if case in ("no variant release", "another sandbox"):
        assert client.sent == []  # nothing sent: refused before the PUT


def _view_with_documents(synthetic, built, edit) -> dict[str, Any]:
    """``built``'s attestation view with its captured collateral documents edited (and named by
    their digest, as sandbox-api would name what it stored)."""
    view = e5.attestation_view(synthetic, built)
    documents = copy.deepcopy(view["collateral"]["documents"])
    edit(documents)
    view["collateral"] = e5.captured_collateral(documents)
    return view


@pytest.mark.parametrize(
    "case",
    [
        "no captured collateral",
        "documents other than the view names",
        "collateral not under Intel's root",
        "a quote Intel did not sign",
        "another runner's relay",
    ],
)
async def test_the_runners_own_attestation_check_refuses_before_anything_is_sent(
    synthetic, case
) -> None:
    """The runner's seal reads the collateral sandbox-api captured for the quote (never a connection
    of its own) and D4 judges it; the relay the session names must be this runner's own (its issuer,
    its address), not the one the session states. Each failure seals nothing, sends nothing and
    serves nothing."""
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    relay = _admitting(built)
    view = e5.attestation_view(synthetic, built)
    step = "attestation"
    if case == "no captured collateral":
        view["collateral"] = {**view["collateral"], "documents": None}
    elif case == "documents other than the view names":
        view["collateral"] = {**view["collateral"], "documents_sha256": "ef" * 32}
    elif case == "collateral not under Intel's root":
        view = _view_with_documents(
            synthetic, built, lambda documents: documents.update(dcap=e5.foreign_collateral())
        )
    elif case == "a quote Intel did not sign":
        view = e5.requoted_view(synthetic, built, issued=False, mr_owner="CD" * 48)
    else:
        relay = _admitting(built)
        relay.session = {"keys": {"relay_root_spki_sha256": "cd" * 32}}
        step = "relay"
    client = Client()
    problems = await relay.admit(
        client,
        trial_id="trial-1",
        sandbox_id=built.sandbox_id,
        view=view,
        gate=Gate(),
        bindings=None,
    )
    assert problems == [f"{variant.SEAL_REFUSED}: {step}"]
    assert client.sent == [] and not relay.relay.serves("trial-1")


async def test_a_relay_without_its_vpc_address_seals_nothing(synthetic) -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    relay = _admitting(built)
    relay.address = None
    client = Client()
    problems = await relay.admit(
        client,
        trial_id="trial-1",
        sandbox_id=built.sandbox_id,
        view=e5.attestation_view(synthetic, built),
        gate=Gate(),
        bindings=None,
    )
    assert problems == [variant.SEAL_REFUSED] and client.sent == []


def test_a_relay_leaf_under_the_roots_name_but_not_its_key_is_refused() -> None:
    """Under shared module revision 3.1: a leaf naming the relay root as its issuer, for the
    relay name, with the root's authorityKeyIdentifier and its own key, but signed by another key:
    only the signature check refuses it."""
    issuer = Issuer()
    leaf_key, forged = issuer.root.leaf(signer=_key())
    material = {"chain_pem": _pem(forged) + _pem(issuer.cert), "key_pem": _key_pem(leaf_key)}
    with pytest.raises(variant.RelayUnavailable, match="not signed by the relay root"):
        variant.relay_ssl_context(material, issuer.session())


def test_the_relay_keys_forms_join_the_secret_scans() -> None:
    issuer = Issuer()
    material = {**issuer.material(), "address": RUNNER_ADDRESS}
    pem, body = variant.relay_secrets(material)
    assert pem == material["key_pem"] and "\n" not in body and "-----" not in body
    assert body in pem.replace("\n", "")
    assert variant.relay_secrets({"address": RUNNER_ADDRESS}) == ()


async def test_a_trial_has_one_token() -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    relay = _admitting(built)
    relay.relay.open_trial("trial-1", "x" * 43, Gate())  # type: ignore[arg-type]
    problems = await relay.admit(
        Client(),
        trial_id="trial-1",
        sandbox_id=built.sandbox_id,
        view={},
        gate=Gate(),
        bindings=None,
    )
    assert problems == [variant.SEAL_REFUSED]


def test_the_handovers_relay_comes_only_with_a_variant_runner_and_names_a_vpc_address() -> None:
    standard = {"session": {"schema": ss.SESSION_SCHEMA_V4}, "relay": {}}
    assert variant.handover_problem(standard) is not None
    assert (
        variant.handover_problem({"session": {"schema": ss.SESSION_SCHEMA_V5}, "relay": {}}) is None
    )
    assert variant.handover_problem({"session": {"schema": ss.SESSION_SCHEMA_V4}}) is None
    good = {"address": RUNNER_ADDRESS, "chain_pem": "x", "key_pem": "y"}
    assert variant.relay_material({"relay": good}) == good
    assert variant.relay_material({}) is None
    for address in (
        "8.8.8.8",
        "127.0.0.1",
        "10.128.000.007",
        "::1",
        7,
        "relay.example.org",
        # Private but not RFC 1918 (the shared module's one rule).
        "169.254.169.254",
        "198.18.0.7",
        "192.0.2.7",
        "100.64.0.7",
    ):
        with pytest.raises(variant.RelayUnavailable):
            variant.relay_material({"relay": {**good, "address": address}})
    with pytest.raises(variant.RelayUnavailable):
        variant.relay_material({"relay": {"chain_pem": "x", "key_pem": "y"}})


async def test_a_trials_end_closes_its_token_on_the_relay() -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    relay = _admitting(built)
    token = variant.rl.mint_token()

    class State:
        latched = sealed = False

    class TrialGate:
        provider, e2ee, state = "openrouter", None, State()

    relay.relay.open_trial("trial-1", token, TrialGate())  # type: ignore[arg-type]
    before = await relay.relay.handle("GET", "/v1/models", {"x-api-key": token}, b"")
    assert before.status == 200
    await relay.end_trial("trial-1")
    after = await relay.relay.handle(
        "POST", "/v1/messages", {"x-api-key": token}, b'{"messages":[]}'
    )
    assert after.status == 403


def test_the_gate_refuses_a_request_carrying_a_registered_relay_token() -> None:
    from chutes_sandboxes_runner import gate as gate_module

    gate = gate_module.ModelGate(
        provider="openrouter",
        model="m/x",
        key="sk-synthetic",
        recorder=fakes.rec.Recorder(fakes.SyntheticSandboxd()),
        store=fakes.MemoryStore(),
        grant=gate_module.Budget(10, 1000),
        max_output_tokens=10,
    )
    trial = gate.for_trial()
    token = variant.rl.mint_token()
    assert not gate._secret_in(token.encode())
    trial.add_secret(token)
    assert gate._secret_in(b"prefix " + token.encode()) and trial._secret_in(token.encode())


async def _variant_client(synthetic, built, credentials):
    """The run's recording client over a fake sandbox API whose attestation view is ``built``'s and
    whose credentials route answers ``credentials``; the run's relay admitting ``built``."""
    import httpx
    from chutes_sandboxes_runner import records as rec

    from chutes_sandboxes.client import new_key

    sandbox_api = fakes.RunnerApi()
    sandbox_api.ids = [built.sandbox_id]
    sandbox_api.answer(
        "GET", "attestation", httpx.Response(200, json=e5.attestation_view(synthetic, built))
    )
    sandbox_api.answer("PUT", "unknown", credentials)
    sink = fakes.SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await fakes.opened(sink, recorder)
    spec = _spec(run_id=built.session["run_id"])
    bindings = binding_mod.Bindings(
        spec=spec, runner_sandbox_id=fakes.RUNNER_SID, pre_use_check=False
    )
    bindings.variant = _admitting(built)
    gate = Gate()
    image = built.session["task_image"]
    identity = {
        "kind": "import",
        "repository": image["repository"],
        "manifest_digest": image["manifest_digest"],
        "source_reference": image["upstream_reference"],
        "import_id": "fixture-import",
    }
    bindings.open_trial("t1", {"images": {"agent": identity, "grader": None}}, gate=gate)
    client = binding_mod.RunnerClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "synthetic-run-token"},
        transport=sandbox_api.transport(),
        recorder=recorder,
        bindings=bindings,
        max_attempts=1,
    )
    body = {
        "build_ref": "ab" * 32,
        "run": {"run_id": built.session["run_id"], "trial_id": "t1", "role": "agent"},
        "egress": spec["egress"]["plans"]["agent"],
        "lifetime_seconds": 7200,
    }
    await client.create_sandbox(body, idempotency_key=new_key())
    return client, sandbox_api, sink, bindings


async def test_a_variant_agent_sandbox_binds_after_its_token_is_installed(synthetic) -> None:
    import httpx

    built = e5.hosted_variant(relay_root_spki="ab" * 32, trial_id="t1")

    def credentials(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/v1/sandboxes/{built.sandbox_id}/openshell/credentials"
        return httpx.Response(
            200,
            json={
                "envelope_sha256": client_ss.sha256_hex(request.content),
                "providers": [{"name": "run-relay", "status": "installed"}],
            },
        )

    client, sandbox_api, sink, bindings = await _variant_client(synthetic, built, credentials)
    await client.wait_running(built.sandbox_id, budget_seconds=30)
    assert sandbox_api.routes() == [
        "create",
        "view",
        "attestation",
        "unknown",
    ]  # the PUT before the bind
    assert sink.kinds()[-1] == ("sandbox_bound", "event")
    # The credential PUT is no sandbox_call of the runner (the agent TD's records are its evidence).
    ops = [r["data"].get("op") for r in sink.records if r["op"] == "sandbox_call"]
    assert ops == ["create", None]  # the create's accept and its outcome
    assert bindings.variant.relay.serves("t1")


async def test_a_variant_agent_sandbox_whose_token_the_td_refuses_is_never_bound(
    synthetic,
) -> None:
    import httpx

    built = e5.hosted_variant(relay_root_spki="ab" * 32, trial_id="t1")
    refused = fakes.envelope(400, "credential_release_refused", {"reason": "decrypt"})
    client, sandbox_api, sink, bindings = await _variant_client(synthetic, built, refused)
    with pytest.raises(binding_mod.BindingRefused) as raised:
        await client.wait_running(built.sandbox_id, budget_seconds=30)
    assert raised.value.problems == [f"{variant.SEAL_REFUSED}: not installed"]
    kinds = [kind for kind, _ in sink.kinds()]
    assert "sandbox_bound" not in kinds and "sandbox_unadmitted" in kinds
    assert not bindings.variant.relay.serves("t1")
    assert isinstance(refused, httpx.Response)


def test_the_relay_key_loads_from_an_anonymous_memory_file_either_way(monkeypatch) -> None:
    """``os.memfd_create`` where the interpreter has it, glibc's otherwise (a standalone CPython
    build may lack the os function); the key never goes to a named path."""
    issuer = Issuer()
    assert isinstance(
        variant.relay_ssl_context(issuer.material(), issuer.session()), ssl.SSLContext
    )
    monkeypatch.delattr(variant.os, "memfd_create", raising=False)
    fd = variant.memfd("probe")
    try:
        assert os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:probe")
    finally:
        os.close(fd)
    assert isinstance(
        variant.relay_ssl_context(issuer.material(), issuer.session()), ssl.SSLContext
    )


@pytest.mark.parametrize("strict", [False, True], ids=["default", "x509-strict"])
async def test_a_standard_tls_client_trusting_the_root_accepts_the_produced_chain(strict) -> None:
    """Shared module revision 3.1's purpose: Python's ``ssl`` (OpenSSL), the relay root its only CA,
    ``server_hostname`` the relay name, connects to the context ``relay_ssl_context`` builds from a
    produced chain (the leaf, then the root), with default verification and with
    ``VERIFY_X509_STRICT``; the same client refuses another name, and a client trusting the runner's
    boot certificate (not a CA) refuses the chain."""
    issuer = Issuer()
    context = variant.relay_ssl_context(issuer.material(), issuer.session())

    async def serve(reader, writer):
        writer.write(b"ok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]

    def client(cadata: str) -> ssl.SSLContext:
        made = ssl.create_default_context(cadata=cadata)
        if strict:
            made.verify_flags |= ssl.VERIFY_X509_STRICT
        return made

    async def connect(cadata: str, name: str) -> bytes:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client(cadata), server_hostname=name
        )
        data = await reader.read()
        writer.close()
        return data

    try:
        assert await connect(issuer.root.pem, ss.RELAY_ROOT_NAME) == b"ok"
        with pytest.raises(ssl.SSLCertVerificationError):
            await connect(issuer.root.pem, "llm.chutes.ai")
        boot_material, _ = _boot_signed(issuer)
        boot_pem = boot_material["chain_pem"].split("-----END CERTIFICATE-----\n", 1)[1]
        with pytest.raises(ssl.SSLCertVerificationError):
            await connect(boot_pem, ss.RELAY_ROOT_NAME)
    finally:
        server.close()
        await server.wait_closed()


# ------------------------------------------------------------------ custody


def test_the_relay_leaf_is_held_to_the_shared_custody_rules() -> None:
    """Shared module revision 3.1's ``check_relay_leaf`` and ``check_relay_root``, the producer's
    rules, hold on the runner's side too: a session whose lifetime the root outlives, a leaf
    outliving its root, one with a key other than P-256 and one naming more than the relay are
    refused before the listener starts."""
    issuer = Issuer()
    session = issuer.session()
    short = {**session, "lifetime_max_seconds": 3600}  # ends before the day-long root
    with pytest.raises(variant.RelayUnavailable, match="within the runner session's lifetime"):
        variant.relay_ssl_context(issuer.material(), short)
    brief = rr.RelayRoot(lifetime=6 * 3600)  # the root ends in 5 h, before the 12 h leaf
    with pytest.raises(variant.RelayUnavailable, match="within the relay root's validity"):
        variant.relay_ssl_context(brief.material(), brief.session())
    p384 = ec.generate_private_key(ec.SECP384R1())
    _, leaf = issuer.root.leaf(key=p384)
    with pytest.raises(variant.RelayUnavailable, match="P-256"):
        variant.relay_ssl_context(
            {"chain_pem": _pem(leaf) + _pem(issuer.cert), "key_pem": _key_pem(p384)}, session
        )
    wide = Issuer(names=(ss.RELAY_ROOT_NAME, "other.sandbox.chutes.internal"))
    with pytest.raises(variant.RelayUnavailable, match="its one DNS name"):
        variant.relay_ssl_context(wide.material(), wide.session())
    assert isinstance(variant.relay_ssl_context(issuer.material(), session), ssl.SSLContext)


@pytest.mark.parametrize(
    "relay",
    [
        {"address": "192.0.2.7"},  # documentation space, not RFC 1918
        {"address": "169.254.1.1"},
        {"address": "010.128.0.7"},  # not canonical
        {"chain_pem": ""},
        {"key_pem": "k" * 9000},  # over the shared bound
    ],
)
def test_the_handovers_relay_is_held_to_the_shared_form(relay) -> None:
    issuer = Issuer()
    material = {**issuer.material(), "address": "10.128.0.7", **relay}
    with pytest.raises(variant.RelayUnavailable):
        variant.relay_material({"relay": material})
    good = {**issuer.material(), "address": "10.128.0.7"}
    assert variant.relay_material({"relay": good}) == good


def test_the_listener_is_the_socket_the_handover_passed() -> None:
    """The inbound relay port: the runner's namespace holds only ``lo``,
    so the relay never binds a listener of its own there; it takes the one sandboxd made on the
    handover's address and the runner role's port (sandbox-api's ``SANDBOX_OPENSHELL_RELAY_PORT``
    default) and checks it is exactly that: a listening TCP socket over IPv4 on that address and
    port."""
    assert agents.RELAY_PORT == 18443 and not hasattr(variant, "LISTEN_ADDRESS")
    listener = socket.create_server(("127.0.0.1", 0))
    bound = listener.getsockname()
    try:
        variant.check_listener(listener, bound)
        for other in ((bound[0], bound[1] + 1), ("127.0.0.2", bound[1]), ("10.128.0.7", 18443)):
            with pytest.raises(variant.RelayUnavailable, match="not a TCP listener"):
                variant.check_listener(listener, other)
    finally:
        listener.close()
    with pytest.raises(variant.RelayUnavailable):
        variant.check_listener(listener, bound)  # closed
    unlistening = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        unlistening.bind(("127.0.0.1", 0))
        datagram.bind(("127.0.0.1", 0))
        for sock in (unlistening, datagram):
            with pytest.raises(variant.RelayUnavailable):
                variant.check_listener(sock, sock.getsockname())
    finally:
        unlistening.close()
        datagram.close()


async def test_a_relay_with_no_passed_listener_does_not_start() -> None:
    issuer = Issuer()
    sink = fakes.SyntheticSandboxd({"session": {"schema": ss.SESSION_SCHEMA_V5, "role": "runner"}})
    with pytest.raises(variant.RelayUnavailable, match="passed no relay listener"):
        await variant.start_relay(
            spec=_spec(),
            session=issuer.session(),
            material={**issuer.material(), "address": RUNNER_ADDRESS},
            recorder=fakes.rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V5),
            store=fakes.MemoryStore(),
            model="m/x",
        )
    # A passed socket that is not the relay's listener is refused before the relay starts.
    wrong = socket.create_server(("127.0.0.1", 0))
    try:
        with pytest.raises(variant.RelayUnavailable, match="not a TCP listener"):
            await variant.start_relay(
                spec=_spec(),
                session=issuer.session(),
                material={**issuer.material(), "address": RUNNER_ADDRESS},
                recorder=fakes.rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V5),
                store=fakes.MemoryStore(),
                model="m/x",
                sock=wrong,
            )
    finally:
        wrong.close()
