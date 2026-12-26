"""Our client's side of the OpenShell variant (``docs/OPENSHELL.md``): the create body, the live
pre-seal checks 1-6 over a fixture attestation view (chutes-attest real, the TEE roots synthetic),
the seal (opened again with the TD's key), the values' sources (environment names or a
descriptor; never argv), the secret-env guard, and the routes."""

from __future__ import annotations

import base64
import copy
import json
import os
import socket
import urllib.parse

import httpx
import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import openshell as osh
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER, SecretEnvRefused, refuse_secret_env
from tests.fakes import evidence_v3 as e3
from tests.fakes import evidence_v5 as e5
from tests.fakes import tee
from tests.unit.test_openshell_pins import SEALABLE

pytestmark = pytest.mark.anyio
VALUE = e5.DUMMY_VALUE


def _deny(*_args, **_kwargs):
    raise AssertionError("the test touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    yield pinned
    HOLDER.clear()


def _spec(policy: str = e5.POLICY, profiles: dict | None = None) -> osh.OpenShellSpec:
    profiles = e5.PROFILES if profiles is None else profiles
    return osh.OpenShellSpec(
        policy, tuple(osh.Provider(name, profile) for name, profile in profiles.items())
    )


def _checked(synthetic, built, **options):
    return osh.check_variant_session(
        e5.attestation_view(synthetic, built),
        options.pop("spec", None) or _spec(),
        collateral=dict(tee.SYNTHETIC_COLLATERAL),
        sealing=options.pop("sealing", ["echo"]),
        table=options.pop("table", None) or e5.table_with(built),
        **options,
    )


def test_the_spec_compiles_first_and_gives_the_create_fields() -> None:
    spec = _spec()
    body = osh.create_body(spec, image="python:3.12-slim")
    assert body["sandbox_variant"] == "openshell"
    assert body["openshell"]["policy"] == e5.POLICY
    assert body["openshell"]["providers"] == [{"name": "echo", "profile": e5.ECHO_PROFILE}]
    assert "user" not in body and "boundary" not in body and body["tee"] == "tdx"
    with pytest.raises(ValueError):
        osh.create_body(spec, tee="sev-snp")
    with pytest.raises(ValueError, match="reserved"):
        osh.OpenShellSpec(e5.POLICY, (osh.Provider("run-relay", e5.ECHO_PROFILE),))
    with pytest.raises(osh.op.PolicyInvalid):
        osh.OpenShellSpec("version: 2\n")
    narrow = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "grading": None,
        "agent": {"allow": [{"host": "api.github.com", "ports": [443]}]},
    }
    with pytest.raises(osh.op.OutsideFence):
        osh.create_body(spec, egress=narrow)


def test_a_live_variant_session_passes_the_six_pre_seal_checks(synthetic) -> None:
    built = e5.variant()
    verified = _checked(synthetic, built)
    assert [c.id for c in verified.checks] == ["D1", "D2", "D3", "D4", "D5"]
    assert verified.member == e5.member_release(built)
    assert verified.member["measurement_name"] == built.session["measurement_name"]
    assert verified.plan == built.session["egress"]["plan"]
    assert verified.compiled.compiled_sha256 == built.session["openshell"]["compiled_policy_sha256"]


def test_a_live_v0_1_10_session_passes_the_pre_seal_checks(synthetic) -> None:
    """The variant image's release (0.1.10): its session seals against that row."""
    built = e5.variant(openshell_version="0.1.10")
    verified = _checked(synthetic, built)
    assert [c.id for c in verified.checks] == ["D1", "D2", "D3", "D4", "D5"]
    assert verified.member == e5.member_release(built)


def test_the_packaged_table_pins_0_1_10_and_keeps_0_1_9() -> None:
    """OpenShell v0.1.10, the variant image's release: the published tarballs and checksum files
    and the unpacked binaries by sha256. The
    0.1.9 row stays. The 0.1.10 row's members are the 1.23.0-os1 variant member, listed for
    verification only from client 0.7.1, on both GCE TDX firmware builds of its release's index,
    and the sealable members (``SEALABLE``), each on six builds (``test_openshell_pins.py`` derives
    their values); 0.1.9 names none."""
    from chutes_sandboxes import openshell_pins

    table = openshell_pins.packaged()
    assert sorted(table["releases"]) == ["0.1.10", "0.1.9"]
    row = table["releases"]["0.1.10"]
    assert row["tarballs"] == {
        "openshell-gateway-x86_64-unknown-linux-gnu.tar.gz": (
            "2d609a3fa586aacdd29834f66379bb6ec565549a6dc572285115d2c129d078ac"
        ),
        "openshell-sandbox-x86_64-unknown-linux-musl.tar.gz": (
            "4ee38fbf38a9d3f383f958f868f1eefabb31f1e095d4e08f44a1394ab0a0b95c"
        ),
        "openshell-supervisor-x86_64-unknown-linux-gnu.tar.gz": (
            "d7aa20027d37ec828969fc9179082aa99578ba270d617116ac348c008c7a6ef6"
        ),
        "openshell-x86_64-unknown-linux-musl.tar.gz": (
            "2467a09d839bb9af43bf1d649d72e77e596578cbd8e567b6e55a0c504c222f5f"
        ),
    }
    assert row["checksum_files"] == {
        "openshell-checksums-sha256.txt": (
            "b3ce5e8c3f7af02d4b9b397c0a48dfecfc2d6839c3da6386fd1aad5f47332fda"
        ),
        "openshell-gateway-checksums-sha256.txt": (
            "44bfaeed7b58ed3f27d0b0696b6d982241ad7f20ca55a1f934211144901ecb7d"
        ),
        "openshell-sandbox-checksums-sha256.txt": (
            "7175a15606b4b7f06b10901a7fa7457737a8a0bfdf1c1e706942c5a9a90897da"
        ),
        "openshell-supervisor-checksums-sha256.txt": (
            "3b9e201f203c55ddabd1161eb2eb70638da9e892ace2ca387c96fd98a5defe67"
        ),
    }
    assert row["binaries"] == {
        "gateway": "ae8aeaf1e498ae605bc81953a941daffe0fd150c6b69ac46df90341c34f7619c",
        "sandbox": "31c58b2d4acadd1fd9b13033522e77b55bd80e00fe51e786579b00d9597a4900",
        "supervisor": "68809b32ac13f1eb520eaa7c79242d4d4a8454642a2cfdc0598be95236eb06c2",
    }
    assert row["cli_binary"] == "d5a9917ac5b774f15f98b3a5f5a5ccc5297bbe5a0bcc81dac7e12244c44e6c70"
    assert row["denied_names"] == ["telemetry.data.nvidia.com"]
    previous = table["releases"]["0.1.9"]
    assert previous["binaries"]["gateway"] == (
        "865e8c5ae15a599ca001d023efc137527ff8e102b0cccb90a85184a1c6e33978"
    )
    assert table["releases"]["0.1.9"]["member_releases"] == []
    members = {member["measurement_name"]: member for member in row["member_releases"]}
    assert list(members) == [MEMBER_123, *SEALABLE]
    assert {member["tee_type"] for member in members.values()} == {"tdx"}
    assert members[MEMBER_123]["sealing"] is False
    older = members[MEMBER_123]["firmware"]
    assert [entry["mrtd"][:8] for entry in older] == ["f21e6b48", "c1ee9c16"]
    for name in SEALABLE:
        assert members[name]["sealing"] is True
        assert [entry["mrtd"][:8] for entry in members[name]["firmware"]] == [
            "f21e6b48",
            "8fd75eca",
            "7f1769ec",
            "c1ee9c16",
            "730a97ed",
            "85aefc5d",
        ]


@pytest.mark.parametrize(
    ("change", "step"),
    [
        ("no_member_release", "attestation"),
        ("rtmr", "attestation"),
        ("rtmr1", "attestation"),
        ("rtmr3", "attestation"),
        ("mrtd", "attestation"),
        ("rtmr0", "attestation"),
        ("machine_type", "attestation"),
        ("vcpus", "attestation"),
        ("binary", "release"),
        ("policy", "policy"),
        ("profile", "providers"),
        ("unknown_provider", "providers"),
        ("session_v4", "session"),
        ("signature", "attestation"),
    ],
)
def test_each_pre_seal_check_refuses(synthetic, change, step) -> None:
    built = e5.variant()
    table = e5.table_with(built)
    options: dict = {}
    if change == "no_member_release":
        table["releases"]["0.1.9"]["member_releases"] = []
    elif change == "rtmr":
        table["releases"]["0.1.9"]["member_releases"][0]["rtmr2"] = "ab" * 48
    elif change in ("rtmr1", "rtmr3"):
        table["releases"]["0.1.9"]["member_releases"][0][change] = "ab" * 48
    elif change == "mrtd":
        table["releases"]["0.1.9"]["member_releases"][0]["firmware"][0]["mrtd"] = "ab" * 48
    elif change == "rtmr0":
        table["releases"]["0.1.9"]["member_releases"][0]["firmware"][0]["rtmr0"] = ["ab" * 48]
    elif change == "machine_type":
        # The seal's shape check (machine type and vCPUs) against the row.
        table["releases"]["0.1.9"]["member_releases"][0]["machine_type"] = "c3-standard-8"
    elif change == "vcpus":
        table["releases"]["0.1.9"]["member_releases"][0]["vcpus"] = 8
    elif change == "binary":
        built.session["openshell"]["binaries"]["sandbox"] = "cd" * 32
        built.signature = e3.sign_session(built.session, built.vm)
    elif change == "policy":
        options["spec"] = _spec(e5.REVISION_1)
    elif change == "profile":
        changed = copy.deepcopy(e5.ECHO_PROFILE)
        changed["description"] = "another profile"
        options["spec"] = _spec(profiles={"echo": changed})
    elif change == "unknown_provider":
        options["sealing"] = ["other"]
    elif change == "session_v4":
        built.session["schema"] = ss.SESSION_SCHEMA_V4
    elif change == "signature":
        built.signature = e3.sign_session(built.session, e3.boot("someone else"))
    with pytest.raises(osh.SealRefused) as refused:
        _checked(synthetic, built, table=table, **options)
    assert refused.value.step == step, refused.value.detail
    if change in ("machine_type", "vcpus"):
        assert "machine type or vCPUs" in refused.value.detail, refused.value.detail


def test_the_member_row_is_matched_without_the_sessions_release_id(synthetic) -> None:
    """The variant member row names no release id (only the release registration gives one), so
    a session of any release id whose measurement name, quote and shape are the row's passes; the
    release id is the signed pin set's to bind."""
    built = e5.variant()
    table = e5.table_with(built)
    _with_session(built, lambda s: s.__setitem__("release_id", "a-release-no-table-names"))
    verified = _checked(synthetic, built, table=table)
    assert verified.session["release_id"] == "a-release-no-table-names"
    assert "release_id" not in verified.member


def _two_builds(built, *, cross: bool) -> dict:
    """The table with the synthetic quote's build listed second, beside another build; with
    ``cross`` each entry's RTMR0 swapped for the other's (an MRTD paired with another build's
    RTMR0)."""
    from chutes_sandboxes import openshell_pins

    table = e5.table_with(built)
    version = built.session["openshell"]["version"]
    (member,) = table["releases"][version]["member_releases"]
    (own,) = member["firmware"]
    other = {"build": "cd" * 48, "mrtd": "ef" * 48, "rtmr0": ["0a" * 48, "0b" * 48]}
    if cross:
        own, other = (
            dict(own, rtmr0=other["rtmr0"]),
            dict(other, rtmr0=own["rtmr0"]),
        )
    member["firmware"] = [other, own]
    return openshell_pins.validate(table)


def test_a_quote_of_either_listed_firmware_build_passes_and_a_cross_pair_is_refused(
    synthetic,
) -> None:
    built = e5.variant()
    verified = _checked(synthetic, built, table=_two_builds(built, cross=False))
    assert len(verified.member["firmware"]) == 2
    with pytest.raises(osh.SealRefused) as refused:
        _checked(synthetic, built, table=_two_builds(built, cross=True))
    assert refused.value.step == "attestation"
    assert "RTMR0 is not one the pinned variant release names for its MRTD's build" in (
        refused.value.detail
    )


@pytest.mark.parametrize(
    ("case", "check"),
    [
        ("a serving leaf of another sandbox", "D2"),
        ("a quote that does not bind the session", "D3"),
        ("a quote Intel did not sign", "D4"),
        ("collateral not signed under Intel's root", "D4"),
        ("a TD policy that is not a production TD's", "D5"),
    ],
)
def test_each_attestation_check_refuses_the_seal(synthetic, case, check) -> None:
    """Pre-seal check 1: each of D2-D5 failing on its own refuses the seal at ``attestation``,
    naming the check; the quote still parses and binds what it is given, so no later check stands in
    for the refusal."""
    built = e5.variant()
    view = e5.attestation_view(synthetic, built)
    collateral = dict(tee.SYNTHETIC_COLLATERAL)
    if case == "a serving leaf of another sandbox":
        view["session"]["serving_cert_pem"] = e5.variant(label="other").serving_pem
    elif case == "a quote that does not bind the session":
        view = e5.requoted_view(synthetic, built, report_data=bytes(64))
    elif case == "a quote Intel did not sign":
        view = e5.requoted_view(synthetic, built, issued=False, mr_owner="CD" * 48)
    elif case == "collateral not signed under Intel's root":
        collateral = e5.foreign_collateral()
    else:
        view = e5.requoted_view(synthetic, built, mr_config_id="11" * 48)
    with pytest.raises(osh.SealRefused) as refused:
        osh.check_variant_session(
            view,
            _spec(),
            collateral=collateral,
            sealing=["echo"],
            table=e5.table_with(built),
        )
    assert refused.value.step == "attestation", refused.value.detail
    assert refused.value.detail.startswith(f"{check}: "), refused.value.detail


def _with_session(built, edit) -> None:
    edit(built.session)
    ss.validate_session_v5(built.session)
    built.signature = e3.sign_session(built.session, built.vm)


def test_a_session_whose_fence_is_not_the_policys_derivation_is_refused(synthetic) -> None:
    """Pre-seal check 4: the base and compiled policy digests are the client's, but the session's
    plan (and its digests) is not the fence that policy derives."""
    built = e5.variant()
    wider = copy.deepcopy(built.session["egress"]["plan"])
    wider["agent"]["allow"].append({"host": "example.org", "ports": [443]})

    def edit(session: dict) -> None:
        session["egress"]["plan"] = wider
        session["egress"]["plan_sha256"] = osh.op.fence_sha256(wider)
        session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
        session["openshell"]["fence"]["plan_sha256"] = session["egress"]["plan_sha256"]

    _with_session(built, edit)
    with pytest.raises(osh.SealRefused) as refused:
        _checked(synthetic, built)
    assert refused.value.step == "policy"
    assert "fence is not the one this policy derives" in refused.value.detail


def test_denied_telemetry_names_other_than_the_tables_are_refused(synthetic) -> None:
    """Pre-seal check 2: telemetry off and checked, but against fewer denied names than the client's
    pin table names for the release."""
    from chutes_sandboxes import openshell_pins

    built = e5.variant()
    table = e5.table_with(built)
    row = table["releases"]["0.1.9"]
    row["denied_names"] = sorted([*row["denied_names"], "telemetry.example.org"])
    table = openshell_pins.validate(table)
    with pytest.raises(osh.SealRefused) as refused:
        _checked(synthetic, built, table=table)
    assert refused.value.step == "release"
    assert "denied telemetry names" in refused.value.detail


async def test_a_transport_failure_fetching_intels_collateral_refuses_the_seal(
    synthetic, monkeypatch
) -> None:
    """httpx's errors are a refusal at ``attestation``, never an uncaught exception. The synthetic
    quote carries no PCK chain, so its FMSPC and CA are the fake host's
    (``intel_pcs.quote_identity``): the GETs are made and fail."""
    from chutes_sandboxes.e2ee import collateral as dcap
    from tests.fakes import intel_pcs

    monkeypatch.setattr(dcap, "quote_identity", intel_pcs.quote_identity)
    built = e5.variant()
    raw = osh._quote_bytes(e5.attestation_view(synthetic, built)["quote"])
    tried: list[str] = []

    async def unreachable(url: str):
        tried.append(url)
        raise httpx.ConnectError("synthetic: no route", request=httpx.Request("GET", url))

    async def slow(url: str):
        raise httpx.ReadTimeout("synthetic: timed out", request=httpx.Request("GET", url))

    for fetch in (unreachable, slow):
        with pytest.raises(osh.SealRefused) as refused:
            await osh.intel_collateral(raw, fetch=fetch)
        assert refused.value.step == "attestation" and "Intel's collateral" in str(refused.value)
    assert len(tried) == 1 and tried[0].startswith(f"https://{dcap.PCS_API_HOST}/")


def test_the_view_collateral_is_the_documents_the_view_names(synthetic) -> None:
    """The runner's seal reads the collateral sandbox-api captured (``view_collateral``): the
    view's documents, hashing to the digest it names, a TDX quote's."""
    built = e5.variant()
    view = e5.attestation_view(synthetic, built)
    assert osh.view_collateral(view) == tee.SYNTHETIC_COLLATERAL
    refusals = {
        "no collateral": lambda v: v.update(collateral=None),
        "no documents": lambda v: v["collateral"].pop("documents"),
        "other documents": lambda v: v["collateral"]["documents"].update(extra="x"),
        "another TEE's": lambda v: v["collateral"].update(
            documents=dict(v["collateral"]["documents"], tee_type="sev-snp"),
            documents_sha256=ss.canonical_sha256(
                dict(v["collateral"]["documents"], tee_type="sev-snp")
            ),
        ),
        "not canonical": lambda v: v["collateral"]["documents"].update(when=1.5),
    }
    for name, edit in refusals.items():
        changed = copy.deepcopy(view)
        edit(changed)
        with pytest.raises(osh.SealRefused) as refused:
            osh.view_collateral(changed)
        assert refused.value.step == "attestation", name


def test_the_seal_opens_only_in_the_td_and_its_values_join_the_guard(synthetic) -> None:
    built = e5.variant()
    verified = _checked(synthetic, built)
    body = osh.seal(verified, {"echo": {"ECHO_TOKEN": VALUE}}, e5.PROFILES)
    envelope = json.loads(body)
    assert ss.canonical(envelope) == body and VALUE.encode() not in body
    assert envelope["header"]["recipient_x25519"] == built.session["keys"]["key_release_x25519"]
    opened = ss.open_credential_release(
        envelope, session=built.session, recipient=built.release, profiles=e5.PROFILES
    )
    assert opened == {"providers": {"echo": {"ECHO_TOKEN": VALUE}}}
    with pytest.raises(ss.CredentialReleaseError) as wrong:
        ss.open_credential_release(
            envelope,
            session=built.session,
            recipient=e5.release_key("other"),
            profiles=e5.PROFILES,
        )
    assert wrong.value.reason == "recipient"
    with pytest.raises(SecretEnvRefused):
        refuse_secret_env(
            {"X": f"prefix {VALUE}"}, bearer=None, registered=HOLDER.registered_secrets()
        )
    with pytest.raises(osh.SealRefused) as refused:
        osh.seal(verified, {"echo": {"OTHER": VALUE}}, e5.PROFILES)
    assert refused.value.step == "values" and VALUE not in str(refused.value)


class _FakeClient:
    def __init__(self, synthetic, built, *, state="running", answer=None) -> None:
        self.view = {"id": built.sandbox_id, "state": state}
        self.attestation_view = e5.attestation_view(synthetic, built)
        self.answer = answer
        self.sent: list[bytes] = []

    async def get_sandbox(self, sandbox_id):
        return self.view

    async def attestation(self, sandbox_id):
        return self.attestation_view

    async def openshell_credentials(self, sandbox_id, body):
        self.sent.append(body)
        if self.answer is not None:
            return self.answer
        return {
            "envelope_sha256": ss.sha256_hex(body),
            "providers": [{"name": "echo", "status": "installed"}],
        }


async def test_seal_and_send_puts_the_envelope_and_checks_the_answer(synthetic) -> None:
    built = e5.variant()

    async def collateral(_raw):
        return dict(tee.SYNTHETIC_COLLATERAL)

    client = _FakeClient(synthetic, built)
    result = await osh.seal_and_send(
        client,
        built.sandbox_id,
        _spec(),
        {"echo": {"ECHO_TOKEN": VALUE}},
        table=e5.table_with(built),
        collateral=collateral,
    )
    assert result["envelope_sha256"] == ss.sha256_hex(client.sent[0])
    other = _FakeClient(synthetic, built, answer={"envelope_sha256": "00" * 32})
    with pytest.raises(osh.SealRefused, match="another envelope"):
        await osh.seal_and_send(
            other,
            built.sandbox_id,
            _spec(),
            {"echo": {"ECHO_TOKEN": VALUE}},
            table=e5.table_with(built),
            collateral=collateral,
        )
    closed = _FakeClient(synthetic, built, state="closed")
    with pytest.raises(osh.SealRefused, match="not running"):
        await osh.seal_and_send(
            closed,
            built.sandbox_id,
            _spec(),
            {"echo": {"ECHO_TOKEN": VALUE}},
            table=e5.table_with(built),
            collateral=collateral,
        )
    assert closed.sent == []


def test_values_come_from_named_environment_keys_or_a_descriptor() -> None:
    values = osh.values_from_env(["ECHO_TOKEN"], ["echo"], e5.PROFILES, {"ECHO_TOKEN": VALUE})
    assert values == {"echo": {"ECHO_TOKEN": VALUE}}
    with pytest.raises(osh.SealRefused, match="not set"):
        osh.values_from_env(["ECHO_TOKEN"], ["echo"], e5.PROFILES, {})
    with pytest.raises(osh.SealRefused, match="not a credential key"):
        osh.values_from_env(["OTHER"], ["echo"], e5.PROFILES, {"OTHER": VALUE})
    read, write = os.pipe()
    os.write(write, json.dumps({"providers": {"echo": {"ECHO_TOKEN": VALUE}}}).encode())
    os.close(write)
    assert osh.values_from_fd(read) == {"echo": {"ECHO_TOKEN": VALUE}}
    read, write = os.pipe()
    os.write(write, b'{"providers": {"echo": {"ECHO_TOKEN": "a"}}, "providers": {}}')
    os.close(write)
    with pytest.raises(osh.SealRefused):
        osh.values_from_fd(read)


def test_a_value_on_the_command_line_is_refused_and_never_echoed(capsys) -> None:
    code = osh.main(
        [
            "seal",
            "--sandbox",
            "x",
            "--policy",
            "p.yaml",
            "--seal",
            "echo",
            "--from-env",
            f"ECHO_TOKEN={VALUE}",
        ]
    )
    out, err = capsys.readouterr()
    assert code == 2 and "never goes on the command line" in err
    assert VALUE not in out + err


async def test_the_credentials_route_resends_the_same_bytes_after_a_502() -> None:
    seen: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.content)
        assert request.headers["content-type"] == "application/json"
        if len(seen) == 1:
            return httpx.Response(502, text="bad gateway")
        return httpx.Response(
            200, json={"envelope_sha256": ss.sha256_hex(request.content), "providers": []}
        )

    async def no_sleep(_seconds: float) -> None:
        return None

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "console-password"},
        transport=httpx.MockTransport(handler),
        sleep=no_sleep,
    )
    try:
        body = b'{"ciphertext":"x","header":{}}'
        answer = await client.openshell_credentials("sid", body)
        assert seen == [body, body] and answer["envelope_sha256"] == ss.sha256_hex(body)
        with pytest.raises(ValueError):
            await client.openshell_credentials("sid", b"x" * 98305)
    finally:
        await client.aclose()


async def test_the_policy_route_is_keyed_and_the_view_is_read() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"version": "0.1.10", "advisor": "off"})
        if json.loads(request.content)["if_revision"] != 0:
            return httpx.Response(
                409,
                json={
                    "error_code": "openshell_revision_conflict",
                    "message": "stale",
                    "retryable": False,
                    "details": {"current": 0},
                },
            )
        return httpx.Response(200, json={"revision": 1, "within_fence": True})

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "console-password"},
        transport=httpx.MockTransport(handler),
    )
    try:
        answer = await client.openshell_policy(
            "sid", e5.REVISION_1, if_revision=0, idempotency_key="k" * 32
        )
        assert answer["revision"] == 1
        assert seen[0].headers["idempotency-key"] == "k" * 32
        assert json.loads(seen[0].content) == {
            "policy": e5.REVISION_1,
            "if_revision": 0,
            "note": None,
        }
        from chutes_sandboxes.client import ApiError

        with pytest.raises(ApiError) as conflict:
            await client.openshell_policy(
                "sid", e5.REVISION_1, if_revision=3, idempotency_key="j" * 32
            )
        assert conflict.value.error_code == "openshell_revision_conflict"
        assert not conflict.value.retryable
        assert (await client.openshell_view("sid"))["advisor"] == "off"
    finally:
        await client.aclose()


async def test_a_revision_note_carrying_a_secret_is_refused_before_any_request() -> None:
    """A revision's note becomes the gateway's annotation, its digest is recorded and its bytes
    exported, so it carries no secret: a note holding the client's bearer or a provider value the
    OpenShell commands registered is refused before any request; any other note is sent as given."""
    from chutes_sandboxes.credentials import HOLDER

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"revision": 1, "within_fence": True})

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "console-password"},
        transport=httpx.MockTransport(handler),
    )
    HOLDER.register_secret("provider-value-0123456789")
    try:
        for note in ("rotate: console-password", "key provider-value-0123456789 here"):
            with pytest.raises(ValueError, match="carries a secret value"):
                await client.openshell_policy(
                    "sid", e5.REVISION_1, if_revision=0, idempotency_key="k" * 32, note=note
                )
        assert seen == []
        await client.openshell_policy(
            "sid", e5.REVISION_1, if_revision=0, idempotency_key="k" * 32, note="widen pypi"
        )
        assert json.loads(seen[0].content)["note"] == "widen pypi"
    finally:
        HOLDER.clear()
        await client.aclose()


@pytest.mark.parametrize(
    "encode",
    [
        lambda v: base64.b64encode(v.encode()).decode(),
        lambda v: base64.b64encode(v.encode()).decode().rstrip("="),
        lambda v: base64.urlsafe_b64encode(v.encode()).decode(),
        lambda v: base64.urlsafe_b64encode(v.encode()).decode().rstrip("="),
        lambda v: urllib.parse.quote(v, safe=""),
        lambda v: urllib.parse.quote_plus(v, safe=""),
        lambda v: "".join(f"%{b:02X}" for b in v.encode()),  # every byte encoded
    ],
    ids=[
        "base64",
        "base64-unpadded",
        "base64url",
        "base64url-unpadded",
        "quote",
        "quote-plus",
        "percent-all",
    ],
)
async def test_a_note_carrying_an_encoded_secret_is_refused_too(encode) -> None:
    """The note guard also catches a sealed value or the bearer in the forms the owner-side
    scan looks for (base64 and base64url, padded or not, percent-encoded), and a
    note that percent-decodes to one, before any request."""
    from chutes_sandboxes.credentials import HOLDER

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"revision": 1, "within_fence": True})

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "console-password+/?"},
        transport=httpx.MockTransport(handler),
    )
    HOLDER.register_secret("provider value/0123456789?")
    try:
        for secret in ("console-password+/?", "provider value/0123456789?"):
            with pytest.raises(ValueError, match="carries a secret value"):
                await client.openshell_policy(
                    "sid",
                    e5.REVISION_1,
                    if_revision=0,
                    idempotency_key="k" * 32,
                    note=f"see {encode(secret)} here",
                )
        assert seen == []
    finally:
        HOLDER.clear()
        await client.aclose()


def test_the_runner_seals_a_relay_token_only_to_its_own_verified_agent_session(synthetic) -> None:
    """The relay credential: the runner TD verifies the agent sandbox's session and quote
    itself, with its own relay, then seals the token as provider run-relay; another runner's
    relay, or a direct sandbox, gets nothing."""
    from chutes_sandboxes_runner import relay as rl

    built = e5.hosted_variant(relay_root_spki="ab" * 32)
    profile = e5.HOSTED_PROFILE
    spec = osh.OpenShellSpec(e5.HOSTED_POLICY, (osh.Provider("run-relay", profile),), hosted=True)
    token = rl.mint_token()
    expect = {**e5.RELAY, "issuer_spki_sha256": "ab" * 32}
    body = osh.seal_relay_token(
        e5.attestation_view(synthetic, built),
        spec,
        token,
        env_var="ANTHROPIC_API_KEY",
        collateral=dict(tee.SYNTHETIC_COLLATERAL),
        expect_relay=expect,
        grading=[],
        table=e5.table_with(built),
    )
    opened = ss.open_credential_release(
        json.loads(body),
        session=built.session,
        recipient=built.release,
        profiles={"run-relay": profile},
    )
    assert opened == {"providers": {"run-relay": {"ANTHROPIC_API_KEY": token}}}
    with pytest.raises(osh.SealRefused) as refused:
        osh.seal_relay_token(
            e5.attestation_view(synthetic, built),
            spec,
            token,
            env_var="ANTHROPIC_API_KEY",
            collateral=dict(tee.SYNTHETIC_COLLATERAL),
            expect_relay={**expect, "issuer_spki_sha256": "cd" * 32},
            grading=[],
            table=e5.table_with(built),
        )
    assert refused.value.step == "relay" and token not in str(refused.value)
    with pytest.raises(ValueError):
        osh.OpenShellSpec(e5.HOSTED_POLICY, (osh.Provider("run-relay", profile),))


# ------------------------------------------------------------------ the packaged members' seal

MEMBER_123 = "cpu-gcp-tdx-1.23.0-os1-4vcpu"
VERIFY_ONLY = (
    "the member image cpu-gcp-tdx-1.23.0-os1-4vcpu is not accepted for sealing: the client's pin "
    "table lists it for verification only"
)


def _packaged_members() -> list[dict]:
    from chutes_sandboxes import openshell_pins

    return [
        member
        for row in openshell_pins.packaged()["releases"].values()
        for member in row["member_releases"]
    ]


def _packaged_member(name: str) -> dict:
    (member,) = [member for member in _packaged_members() if member["measurement_name"] == name]
    return member


def _member_session(name: str):
    """A v0.1.10 variant session of the member ``name`` (its shape is the isolated default)."""
    built = e5.variant(openshell_version="0.1.10")
    _with_session(built, lambda session: session.__setitem__("measurement_name", name))
    return built


def _registers(member: dict, entry: dict, rtmr0: str) -> dict:
    return {
        "mrtd": entry["mrtd"],
        "rtmr0": rtmr0,
        "rtmr1": member["rtmr1"],
        "rtmr2": member["rtmr2"],
        "rtmr3": member["rtmr3"],
    }


def _view(synthetic, built, registers: dict) -> dict:
    """``built``'s attestation view with a quote carrying ``registers`` (MRTD, RTMR0-3)."""
    rtmrs = [registers[name] for name in ("rtmr0", "rtmr1", "rtmr2", "rtmr3")]
    return e5.requoted_view(synthetic, built, mrtd=registers["mrtd"], rtmrs=rtmrs)


def _sealed(synthetic, built, registers: dict):
    """The pre-seal check over a quote carrying ``registers``, against the packaged table."""
    from chutes_sandboxes import openshell_pins

    return osh.check_variant_session(
        _view(synthetic, built, registers),
        _spec(),
        collateral=dict(tee.SYNTHETIC_COLLATERAL),
        sealing=["echo"],
        table=openshell_pins.packaged(),
    )


def _each_firmware_pair(member: dict):
    """Every (firmware entry, RTMR0) pair of ``member``: every build, every RTMR0 value of each."""
    return [(entry, rtmr0) for entry in member["firmware"] for rtmr0 in entry["rtmr0"]]


@pytest.mark.parametrize("name", SEALABLE)
def test_the_client_seals_to_a_sealable_member_on_every_firmware_build(synthetic, name) -> None:
    """A quote with the member's registers, on any listed build and with any of that build's RTMR0
    values, passes the pre-seal checks against the packaged table itself, and the member found is
    that row (``sealing: true``)."""
    member = _packaged_member(name)
    assert member["sealing"] is True
    built = _member_session(name)
    platform = built.session["platform"]
    assert platform["machine_type"] == member["machine_type"]
    assert platform["vcpus"] == member["vcpus"]
    pairs = _each_firmware_pair(member)
    assert len(pairs) == 18
    for entry, rtmr0 in pairs:
        verified = _sealed(synthetic, built, _registers(member, entry, rtmr0))
        assert [c.id for c in verified.checks] == ["D1", "D2", "D3", "D4", "D5"]
        assert verified.member == member


def _one_byte_changed(value: str) -> str:
    last = int(value[-2:], 16)
    return value[:-2] + f"{last ^ 0x01:02x}"


@pytest.mark.parametrize("name", SEALABLE)
@pytest.mark.parametrize("register", ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"])
def test_a_one_byte_change_in_any_register_refuses_a_sealable_member(
    synthetic, register, name
) -> None:
    """Each register of the member, changed in one byte on any build and with any RTMR0, refuses the
    seal at the attestation step, naming the register."""
    member = _packaged_member(name)
    built = _member_session(name)
    for entry, rtmr0 in _each_firmware_pair(member):
        registers = _registers(member, entry, rtmr0)
        registers[register] = _one_byte_changed(registers[register])
        with pytest.raises(osh.SealRefused) as refused:
            _sealed(synthetic, built, registers)
        assert refused.value.step == "attestation", refused.value.detail
        assert register.upper() in refused.value.detail, refused.value.detail


def test_the_pre_seal_check_refuses_the_verify_only_1_23_0_os1_member_on_either_build(
    synthetic,
) -> None:
    """The 1.23.0-os1 row is listed for verification only (``sealing: false``; client 0.7.1). A
    quote with its genuine registers, on either build and either RTMR0, passes D1-D5 and is
    refused at the first step with the reason naming the image. It is the only packaged member
    that is not sealable."""
    members = _packaged_members()
    assert [member["measurement_name"] for member in members] == [MEMBER_123, *SEALABLE]
    assert [m["measurement_name"] for m in members if m["sealing"] is not True] == [MEMBER_123]
    assert osh.verify_only_reason(MEMBER_123) == VERIFY_ONLY
    member = _packaged_member(MEMBER_123)
    assert member["sealing"] is False
    built = _member_session(MEMBER_123)
    platform = built.session["platform"]
    assert platform["machine_type"] == member["machine_type"]
    assert platform["vcpus"] == member["vcpus"]
    for entry, rtmr0 in _each_firmware_pair(member):
        with pytest.raises(osh.SealRefused) as refused:
            _sealed(synthetic, built, _registers(member, entry, rtmr0))
        assert (refused.value.step, refused.value.detail) == ("attestation", VERIFY_ONLY)


async def test_a_credential_seal_to_the_1_23_0_os1_member_is_refused_and_sends_nothing(
    synthetic,
) -> None:
    """``seal_and_send`` (the client's credential seal) reads the live view of a 1.23.0-os1
    member, on either build and with either RTMR0, and refuses before sealing: no envelope is
    sent."""
    from chutes_sandboxes import openshell_pins

    async def collateral(_raw):
        return dict(tee.SYNTHETIC_COLLATERAL)

    member = _packaged_member(MEMBER_123)
    built = _member_session(MEMBER_123)
    for entry, rtmr0 in _each_firmware_pair(member):
        client = _FakeClient(synthetic, built)
        client.attestation_view = _view(synthetic, built, _registers(member, entry, rtmr0))
        with pytest.raises(osh.SealRefused) as refused:
            await osh.seal_and_send(
                client,
                built.sandbox_id,
                _spec(),
                {"echo": {"ECHO_TOKEN": VALUE}},
                table=openshell_pins.packaged(),
                collateral=collateral,
            )
        assert (refused.value.step, refused.value.detail) == ("attestation", VERIFY_ONLY)
        assert client.sent == [] and VALUE not in str(refused.value)


@pytest.mark.parametrize("name", SEALABLE)
async def test_a_credential_seal_to_a_sealable_member_is_sent_on_every_build(
    synthetic, name
) -> None:
    """``seal_and_send`` to a sealable member, against the packaged table, on any build and with
    any RTMR0: the envelope is sent once and only the member's key opens it."""
    from chutes_sandboxes import openshell_pins

    async def collateral(_raw):
        return dict(tee.SYNTHETIC_COLLATERAL)

    member = _packaged_member(name)
    built = _member_session(name)
    for entry, rtmr0 in _each_firmware_pair(member):
        client = _FakeClient(synthetic, built)
        client.attestation_view = _view(synthetic, built, _registers(member, entry, rtmr0))
        result = await osh.seal_and_send(
            client,
            built.sandbox_id,
            _spec(),
            {"echo": {"ECHO_TOKEN": VALUE}},
            table=openshell_pins.packaged(),
            collateral=collateral,
        )
        (body,) = client.sent
        assert result["envelope_sha256"] == ss.sha256_hex(body) and VALUE.encode() not in body
        opened = ss.open_credential_release(
            json.loads(body), session=built.session, recipient=built.release, profiles=e5.PROFILES
        )
        assert opened == {"providers": {"echo": {"ECHO_TOKEN": VALUE}}}


def _hosted_member(name: str):
    """A hosted agent session (v0.1.10) of the member ``name``."""
    built = e5.hosted_variant(relay_root_spki="ab" * 32, openshell_version="0.1.10")
    _with_session(built, lambda session: session.__setitem__("measurement_name", name))
    return built


@pytest.mark.parametrize("name", SEALABLE)
def test_a_relay_token_seal_to_a_sealable_member_on_every_build(synthetic, name) -> None:
    """``seal_relay_token`` (the runner's relay-token seal) to a hosted agent sandbox that is a
    sealable member, against the packaged table, on any build and with any RTMR0: the
    token is sealed, and only the session's key opens it."""
    from chutes_sandboxes_runner import relay as rl

    from chutes_sandboxes import openshell_pins

    member = _packaged_member(name)
    built = _hosted_member(name)
    profile = e5.HOSTED_PROFILE
    spec = osh.OpenShellSpec(e5.HOSTED_POLICY, (osh.Provider("run-relay", profile),), hosted=True)
    for entry, rtmr0 in _each_firmware_pair(member):
        token = rl.mint_token()
        body = osh.seal_relay_token(
            _view(synthetic, built, _registers(member, entry, rtmr0)),
            spec,
            token,
            env_var="ANTHROPIC_API_KEY",
            collateral=dict(tee.SYNTHETIC_COLLATERAL),
            expect_relay={**e5.RELAY, "issuer_spki_sha256": "ab" * 32},
            grading=[],
            table=openshell_pins.packaged(),
        )
        assert token.encode() not in body
        opened = ss.open_credential_release(
            json.loads(body),
            session=built.session,
            recipient=built.release,
            profiles={"run-relay": profile},
        )
        assert opened == {"providers": {"run-relay": {"ANTHROPIC_API_KEY": token}}}
        with pytest.raises(ss.CredentialReleaseError):
            ss.open_credential_release(
                json.loads(body),
                session=built.session,
                recipient=e5.release_key("other"),
                profiles={"run-relay": profile},
            )


def test_a_relay_token_seal_to_the_1_23_0_os1_member_is_refused(synthetic) -> None:
    """``seal_relay_token`` (the runner's relay-token seal) refuses a hosted agent sandbox that
    is a 1.23.0-os1 member, on either build and with either RTMR0, with the reason naming the
    image and the token withheld."""
    from chutes_sandboxes_runner import relay as rl

    from chutes_sandboxes import openshell_pins

    member = _packaged_member(MEMBER_123)
    built = _hosted_member(MEMBER_123)
    spec = osh.OpenShellSpec(
        e5.HOSTED_POLICY, (osh.Provider("run-relay", e5.HOSTED_PROFILE),), hosted=True
    )
    for entry, rtmr0 in _each_firmware_pair(member):
        token = rl.mint_token()
        with pytest.raises(osh.SealRefused) as refused:
            osh.seal_relay_token(
                _view(synthetic, built, _registers(member, entry, rtmr0)),
                spec,
                token,
                env_var="ANTHROPIC_API_KEY",
                collateral=dict(tee.SYNTHETIC_COLLATERAL),
                expect_relay={**e5.RELAY, "issuer_spki_sha256": "ab" * 32},
                grading=[],
                table=openshell_pins.packaged(),
            )
        assert (refused.value.step, refused.value.detail) == ("attestation", VERIFY_ONLY)
        assert token not in str(refused.value)


def test_a_member_row_given_without_validation_seals_only_when_it_says_true(synthetic) -> None:
    """A table handed to the seal without ``openshell_pins.validate`` (the schema refuses a row
    without ``sealing``): a member row whose ``sealing`` is missing or anything but true is read
    as verification only."""
    built = e5.variant()
    for value in ("missing", None, 1, "true"):
        table = e5.table_with(built)
        (member,) = table["releases"]["0.1.9"]["member_releases"]
        if value == "missing":
            member.pop("sealing")
        else:
            member["sealing"] = value
        with pytest.raises(osh.SealRefused) as refused:
            _checked(synthetic, built, table=table)
        assert refused.value.step == "attestation"
        assert "is not accepted for sealing" in refused.value.detail
