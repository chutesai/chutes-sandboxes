"""The offline verifier's key material (D10 and D11): ``chutes_sandboxes.trust.roots`` (the trust
sets per environment, key files), ``provenance`` (the cosign blob signature, canonical provenance,
the provenance field map) and ``releases`` (pin sets v1 and v2, the sandbox release statement).
These need only ``cryptography``; the TEE checks are ``test_verify_trust.py``'s.

Real vectors: the dev stack's release provenance of sandbox image 1.14.0 r2
(``tests/fixtures/verify/provenance/``, signed with the dev provenance key whose public half the
wheel carries) and the real pin set v1 of an earlier export, whose pin that provenance signs
(``tests/fixtures/verify/real_v1_td/pin-set.json``)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from dataclasses import dataclass, field, replace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chutes_sandboxes import evidence as ev
from chutes_sandboxes import verify
from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256
from chutes_sandboxes.trust import catalog as trust_catalog
from chutes_sandboxes.trust import provenance, releases, roots
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v2 as e2

FIXTURES = REPO_ROOT / "tests/fixtures/verify"
PROVENANCE = FIXTURES / "provenance/sandbox-gcp-tdx-1.14.0-r2.provenance.json"
REAL_PIN_SET = FIXTURES / "real_v1_td/pin-set.json"
PUBLISHERS = REPO_ROOT / "src/chutes_sandboxes/trust/publishers"
# The earlier export's pin set names this provenance (``provenance_sha256``).
R2_PROVENANCE_SHA256 = "41254600a52c260346601672ddb057efd4b8c4d47e3892ca533b2e310c42add9"
# The retired development stack's release provenance public key (file sha256 20ff3b13...), which
# signed the real provenance vector above; client 0.8.0 no longer carries it.
DEV_PROVENANCE_PEM = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDkUPE/UrCqv1UDFXvOvlGhqXlTLq\n"
    b"V7tn8C1Ddo86OymstxXC/hfZnUDjxhyzCl47QXZeJAfFx/b9cFCO1B+blA==\n"
    b"-----END PUBLIC KEY-----\n"
)
# Client 0.3.10: the vms built-ins are byte copies of the site's public halves, by their file
# sha256 (the site's identity list and the sandbox component's MANIFEST.json),
# and the release registry's one key id.
VMS_FILES = {
    "vms.pem": "58e4b109b5028d32aebe6c827c4b94c21523aad0e2b8922061bfc568a974afbd",
    "vms-provenance.pem": "1fb8d56153d8fad2ab5ea63f44536577d8be55241d7244d349e495a9a60f2fc2",
    "vms-release.json": "c13cb9538577c19e014b7197fbfed475200976fbf3c3cdf21ff58ef8e2267cd5",
}
VMS_RELEASE_KEY_ID = "e679a277b5746fdf8a8124514e65311dac47025d5eea9d67b39bb27475d6fdc8"


# ------------------------------------------------------------------ the vectors


def test_the_real_vectors_are_the_bytes_their_readme_lists() -> None:
    """``tests/fixtures/verify/README.md`` records every vector's source and sha256; the files are
    byte copies and never regenerated, so each must still hash to its listed digest and nothing
    unlisted may sit beside them."""
    readme = (FIXTURES / "README.md").read_text()
    table = readme.split("## sha256\n\n```\n", 1)[1].split("```", 1)[0]
    listed = dict(reversed(line.split("  ", 1)) for line in table.splitlines())
    present = {
        str(path.relative_to(FIXTURES)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in FIXTURES.rglob("*")
        if path.is_file() and path.name != "README.md"
    }
    assert present == listed
    assert listed["provenance/sandbox-gcp-tdx-1.14.0-r2.provenance.json"] == R2_PROVENANCE_SHA256


# ------------------------------------------------------------------ roots


def test_the_default_trust_is_vms_and_its_built_in_keys_load() -> None:
    """``vms`` (production/site) is the default. From client 0.3.10 it carries the site's public
    halves built in: the site provenance key K_PROV and the site
    catalog publisher key (P-256), and the sandbox component's release key registry (one Ed25519
    key under its own id). Each file is the listed byte copy, each key loads as a public key, and
    none is a development key."""
    trust = roots.default_trust()
    assert (trust.environment, trust.audience) == ("vms", "https://vms.chutes.ai")
    assert roots.RELEASE_CHANNELS[trust.environment] == "vms-sbx"
    assert not trust.custom_keys and trust.known
    assert (
        roots.PUBLISHER_FILES["vms"],
        roots.PROVENANCE_FILES["vms"],
        roots.RELEASE_KEY_FILES["vms"],
    ) == ("vms.pem", "vms-provenance.pem", "vms-release.json")
    for name, digest in VMS_FILES.items():
        assert hashlib.sha256((PUBLISHERS / name).read_bytes()).hexdigest() == digest, name
    (provenance_key,) = trust.provenance_keys
    (catalog_key,) = trust.catalog_keys
    assert provenance_key == (PUBLISHERS / "vms-provenance.pem").read_bytes()
    assert catalog_key == (PUBLISHERS / "vms.pem").read_bytes()
    for pem in (provenance_key, catalog_key):
        key = roots.load_public_key(pem)
        assert isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"
    assert roots.spki_sha256(provenance_key) == (
        "c0062e5afa85be4aeb9ea223f18004c7ce40a75972ebba45b0de13f02ed985f1"
    )
    assert roots.spki_sha256(catalog_key) == (
        "b74acc6630e624972af93e292b1730bdc0bbd973674de730914b0fb7d00335b5"
    )
    assert set(trust.release_keys) == {VMS_RELEASE_KEY_ID}
    assert roots.release_registry((PUBLISHERS / "vms-release.json").read_bytes()) == dict(
        trust.release_keys
    )
    assert isinstance(
        roots.load_public_key(trust.release_keys[VMS_RELEASE_KEY_ID]), ed25519.Ed25519PublicKey
    )
    assert DEV_PROVENANCE_PEM not in trust.provenance_keys
    for pem in [*trust.provenance_keys, *trust.catalog_keys, *trust.release_keys.values()]:
        assert b"PRIVATE" not in pem


def test_the_verify_command_with_no_flags_checks_under_the_vms_keys() -> None:
    """``python -m chutes_sandboxes.verify EXPORT`` with no ``--environment`` and no key file
    chooses the built-in vms trust, not marked custom."""
    args = verify._parser().parse_args(["export.tar"])
    trust = verify.trust_from_args(args)
    assert trust == roots.default_trust() and trust.environment == "vms"
    assert trust.provenance_keys and trust.catalog_keys and trust.release_keys
    assert not trust.custom_keys


def test_the_retired_development_environment_has_no_built_in_trust_set() -> None:
    """Client 0.8.0: the development stack's keys, origin and release channel are gone; vms is the
    only built-in trust set, and the development name carries no key and no origin."""
    assert roots.ENVIRONMENTS == {"vms": "https://vms.chutes.ai"}
    assert roots.RELEASE_CHANNELS == {"vms": "vms-sbx"}
    assert sorted(p.name for p in PUBLISHERS.iterdir()) == [
        "vms-provenance.pem",
        "vms-release.json",
        "vms.pem",
    ]
    trust = roots.default_trust("sandbox-dev")
    assert trust.audience is None and not trust.known
    assert not trust.provenance_keys and not trust.catalog_keys and not trust.release_keys
    assert roots.builtin_catalog_key("sandbox-dev") is None
    assert hashlib.sha256(DEV_PROVENANCE_PEM).hexdigest() == (
        "20ff3b13c2175eb4dabe787cd5162a0c524b129d91b329501e6e605e276a1ff5"
    )


def test_the_catalog_tables_are_the_roots_tables() -> None:
    """The ``trust.catalog`` tables are ``trust.roots``'s; ``trust.catalog`` keeps the names
    (``catalog/statement.py`` and the client import them from there)."""
    assert trust_catalog.ENVIRONMENTS is roots.ENVIRONMENTS
    assert trust_catalog.PUBLISHER_FILES is roots.PUBLISHER_FILES
    assert trust_catalog.builtin_key("sandbox-dev") is None
    assert trust_catalog.builtin_key("vms") == roots.builtin_catalog_key("vms")
    assert trust_catalog.builtin_key("vms") == (PUBLISHERS / "vms.pem").read_bytes()


def test_key_files_replace_one_kind_each_and_mark_the_trust_custom() -> None:
    k = e2.keys()
    trust = roots.default_trust("vms").with_key_files(provenance=[k.pem(k.provenance.public_key())])
    assert trust.custom == frozenset({"provenance"}) and trust.custom_keys
    assert trust.provenance_keys == (k.pem(k.provenance.public_key()),)
    assert trust.catalog_keys == roots.default_trust("vms").catalog_keys
    release = k.pem(k.release.public_key())
    trust = trust.with_key_files(release=[release])
    assert dict(trust.release_keys) == {roots.spki_sha256(release): release}
    assert trust.custom == frozenset({"provenance", "release"})


@pytest.mark.parametrize(
    "pem",
    [
        # A dummy block (its body is not a key), its header in two parts: the same bytes.
        b"-----BEGIN " + b"PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        b"not a key",
        b"x" * (roots.MAX_KEY_FILE + 1),
    ],
    ids=["private", "garbage", "oversized"],
)
def test_a_key_file_that_is_not_a_public_key_is_refused(pem) -> None:
    with pytest.raises(roots.TrustError):
        roots.default_trust("vms").with_key_files(catalog=[pem])


def test_a_release_registry_key_under_another_keys_id_is_refused() -> None:
    k = e2.keys()
    pem = k.pem(k.release.public_key()).decode()
    with pytest.raises(roots.TrustError, match="under another key's id"):
        roots.release_registry(json.dumps({"0" * 64: pem}).encode())
    with pytest.raises(roots.TrustError, match="non-empty"):
        roots.release_registry(b"{}")


# ------------------------------------------------------------------ provenance (D10)


def test_the_real_dev_provenance_signature_verifies_under_its_public_key() -> None:
    payload = PROVENANCE.read_bytes()
    signature = PROVENANCE.with_suffix(".json.sig").read_bytes()
    keys = (DEV_PROVENANCE_PEM,)
    assert hashlib.sha256(payload).hexdigest() == R2_PROVENANCE_SHA256
    assert provenance.verify_signature(payload, signature, keys) == 0
    document = provenance.load(payload)
    assert (document["tee_type"], document["provider"]) == ("tdx", "gcp")


def test_the_real_dev_provenance_does_not_verify_under_the_vms_key() -> None:
    """The real development provenance (signed with the dev provenance key) fails under the
    built-in vms provenance key: a development release never passes D10 under the default
    trust."""
    payload = PROVENANCE.read_bytes()
    signature = PROVENANCE.with_suffix(".json.sig").read_bytes()
    keys = roots.default_trust().provenance_keys
    assert keys == ((PUBLISHERS / "vms-provenance.pem").read_bytes(),)
    with pytest.raises(provenance.ProvenanceError, match="does not verify"):
        provenance.verify_signature(payload, signature, keys)
    assert provenance.verify_signature(payload, signature, (DEV_PROVENANCE_PEM,)) == 0


def test_a_provenance_signature_fails_on_a_changed_byte_or_another_key() -> None:
    payload = PROVENANCE.read_bytes()
    signature = PROVENANCE.with_suffix(".json.sig").read_bytes()
    keys = (DEV_PROVENANCE_PEM,)
    changed = payload.replace(b'"min_svn":2', b'"min_svn":3')
    assert changed != payload
    with pytest.raises(provenance.ProvenanceError, match="does not verify"):
        provenance.verify_signature(changed, signature, keys)
    other = e2.keys().pem(e2.keys().provenance.public_key())
    with pytest.raises(provenance.ProvenanceError, match="does not verify"):
        provenance.verify_signature(payload, signature, [other])
    for bad in (b"", b"not base64!", b"A" * (provenance.MAX_SIGNATURE + 1)):
        with pytest.raises(provenance.ProvenanceError):
            provenance.verify_signature(payload, bad, keys)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b'{"b":1, "a":2}\n', "not canonical"),
        (b'{"a":1}', "not canonical"),
        (b'{"a":1,"a":2}\n', "repeats the key a"),
        (b'{"a":NaN}\n', "JSON constant"),
        (b"[]\n", "not an object"),
        (b'{"image":{},"measurements":[],"tee_type":"tdx"}\n', "lacks its tee_type, image or rows"),
        (b"\xff", "not ASCII JSON"),
    ],
)
def test_provenance_that_is_not_canonical_or_shaped_is_refused(payload, message) -> None:
    with pytest.raises(provenance.ProvenanceError, match=message):
        provenance.load(payload)


def _real_pin() -> dict:
    (pin,) = releases.parse_pin_set(REAL_PIN_SET.read_bytes()).releases[0]["pins"]
    return pin


def test_the_real_pin_equals_its_signed_provenance_row() -> None:
    """The provenance field map (TDX): the earlier export's pin (RTMR1-3, MRTD, firmware policy,
    RTMR0 template) equals the dev-signed row of its measurement name."""
    pin = _real_pin()
    row = provenance.row(provenance.load(PROVENANCE.read_bytes()), pin)
    assert provenance.pin_mismatches(pin, row["values"]) == []


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (lambda pin: pin["values"].__setitem__("rtmr2", "0" * 96), ["rtmr2"]),
        (
            lambda pin: pin["firmware_policy"].__setitem__("reference_mrtd", "0" * 96),
            ["reference_mrtd"],
        ),
        (lambda pin: pin["firmware_policy"].__setitem__("min_svn", 3), ["gcp_firmware"]),
        (
            lambda pin: pin["firmware_policy"]["rtmr0_template"]["after_cfv"].pop(),
            ["rtmr0_template"],
        ),
        (
            lambda pin: pin["firmware_policy"].__setitem__(
                "rtmr0_alternatives", [{"profile_id": "x"}]
            ),
            ["rtmr0_alternatives"],
        ),
    ],
    ids=["rtmr2", "mrtd", "min_svn", "template", "alternatives"],
)
def test_a_pin_that_differs_from_its_signed_row_is_named(change, named) -> None:
    pin = copy.deepcopy(_real_pin())
    change(pin)
    row = provenance.row(provenance.load(PROVENANCE.read_bytes()), pin)
    assert provenance.pin_mismatches(pin, row["values"]) == named


def _snp() -> tuple[dict, dict]:
    session = e2.sessions_v3()["sev-snp"]["session"]
    pin = e2.snp_pin(session)
    return pin, e2.provenance_row(pin)


def test_an_snp_pin_maps_onto_its_row_with_the_signed_platform_policy() -> None:
    pin, row = _snp()
    assert provenance.pin_mismatches(pin, row["values"]) == []
    values = dict(row["values"])
    del values["snp_platform_policy"]
    assert provenance.pin_mismatches(pin, values) == [
        "snp_platform_policy (absent from the signed row)"
    ]
    for name, value in (("policy", 0x30001), ("expected_vmpl", 1), ("processor_model", "Genoa")):
        changed = copy.deepcopy(pin)
        changed["platform_policy"][name] = value
        assert provenance.pin_mismatches(changed, row["values"]) == ["snp_platform_policy"]


def _release(tee_type: str = "sev-snp") -> tuple[dict, bytes]:
    session = e2.sessions_v3()[tee_type]["session"]
    release = e2.release_for(tee_type, session)
    payload = e2.provenance_bytes(tee_type, [release.row], release.image_sha256)
    entry = {
        "tee_type": tee_type,
        "release_id": release.release_id,
        "image_sha256": release.image_sha256,
        "provenance_sha256": hashlib.sha256(payload).hexdigest(),
        "pins": [release.pin],
    }
    return entry, payload


def test_a_release_provenance_is_its_digest_its_tee_and_image_and_signs_the_snp_policy() -> None:
    entry, payload = _release()
    assert provenance.check_release(entry, payload)["tee_type"] == "sev-snp"
    with pytest.raises(provenance.ProvenanceError, match="not the document"):
        provenance.check_release(dict(entry, provenance_sha256="0" * 64), payload)
    with pytest.raises(provenance.ProvenanceError, match="another image"):
        provenance.check_release(entry | {"image_sha256": "0" * 64}, payload)
    document = json.loads(payload)
    del document["measurements"][0]["values"]["snp_platform_policy"]
    bare = provenance.canonical_bytes(document)
    with pytest.raises(provenance.ProvenanceError, match="lacks snp_platform_policy"):
        provenance.check_release(
            dict(entry, provenance_sha256=hashlib.sha256(bare).hexdigest()), bare
        )


# ------------------------------------------------------------------ pin sets


def test_the_real_pin_set_v1_and_a_pin_set_v2_parse() -> None:
    real = releases.parse_pin_set(REAL_PIN_SET.read_bytes())
    assert (real.version, real.channel) == (1, None)
    assert real.releases[0]["provenance_sha256"] == R2_PROVENANCE_SHA256
    assert real.entry("cpu-gcp-tdx-1.14.0-4vcpu")[0]["release_id"] == (
        "55b670b4-ed0e-46d5-bab8-2d7b86dd6ea4"
    )
    tdx, _ = _release("tdx")
    snp, _ = _release("sev-snp")
    parsed = releases.parse_pin_set(e2.pin_set_bytes([tdx, snp]))
    assert (parsed.version, parsed.channel) == (2, "vms-sbx")
    assert [r["tee_type"] for r in parsed.releases] == ["tdx", "sev-snp"]
    assert parsed.entry(snp["pins"][0]["measurement_name"])[0]["tee_type"] == "sev-snp"


def _pin_set(change) -> bytes:
    tdx, _ = _release("tdx")
    snp, _ = _release("sev-snp")
    document = json.loads(e2.pin_set_bytes([tdx, snp]))
    change(document)
    return json.dumps(document).encode()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["releases"][0].__setitem__("receipt_id", "r"), "is not exactly"),
        (lambda d: d.__setitem__("extra", 1), "is not exactly"),
        (
            lambda d: d["statements"]["tdx"].__setitem__("firmware", "other"),
            "differ from the fixed texts",
        ),
        (lambda d: d["statements"].pop("sev-snp"), "cover exactly"),
        (lambda d: d["releases"][1].__setitem__("tee_type", "tdx"), "is not a tdx pin"),
        (
            lambda d: d["releases"][1]["pins"][0].__setitem__(
                "measurement_name", d["releases"][0]["pins"][0]["measurement_name"]
            ),
            "names each measurement once",
        ),
        (
            lambda d: d["releases"][0]["pins"][0]["firmware_policy"].__setitem__(
                "rtmr0_alternatives", []
            ),
            "1..8",
        ),
        (
            lambda d: d["releases"][0]["pins"][0].__setitem__("vcpus", 8),
            "names no tdx member shape",
        ),
        (
            lambda d: d["releases"][1]["pins"][0]["platform_policy"].__setitem__("policy", 1 << 19),
            "platform policy",
        ),
        (
            lambda d: d["releases"][1]["pins"][0]["platform_policy"].__setitem__(
                "processor_model", "Turin"
            ),
            "platform policy",
        ),
        (lambda d: d["releases"][1]["pins"][0]["firmware_policy"].__setitem__("vcpus", 2), "vCPUs"),
        (lambda d: d["releases"][1]["pins"][0].__setitem__("secure_boot", False), "secure_boot"),
        (
            lambda d: d["releases"][1]["pins"][0]["values"]["vtpm_pcrs"].__setitem__(
                "4", "ab" * 32
            ),
            "upper-case hex",
        ),
        (lambda d: d["releases"][0]["pins"][0].__setitem__("vcpus", True), "integers"),
        (
            lambda d: d.__setitem__("schema", "chutes.sandbox-pin-set.v3"),
            "is not chutes.sandbox-pin-set.v2",
        ),
    ],
)
def test_a_pin_set_chutes_api_refuses_is_refused(change, message) -> None:
    with pytest.raises(releases.PinSetError, match=message):
        releases.parse_pin_set(_pin_set(change))


# ------------------------------------------------------------------ release statements (D11)

NOW = float(e2.STATEMENT_ISSUED + 86400)


def _statement(**changes) -> tuple[dict, releases.PinSet, dict, bytes]:
    entry, payload = _release("sev-snp")
    raw = e2.pin_set_bytes([entry])
    pin_set = releases.parse_pin_set(raw)
    envelope = e2.release_statement(pin_set=raw, release=entry, **changes)
    return envelope, pin_set, entry, payload


def _registry() -> dict[str, bytes]:
    return dict(e2.keys().trust().release_keys)


def test_a_release_statement_verifies_and_binds_its_release_provenance_and_pin_set() -> None:
    envelope, pin_set, entry, payload = _statement()
    statement = releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)
    assert (statement.tee_type, statement.sequence, statement.release_id) == (
        "sev-snp",
        1,
        entry["release_id"],
    )
    assert not statement.expired(NOW) and statement.expired(statement.expires_at)
    assert releases.check_entry(statement, payload, pin_set)["release_id"] == entry["release_id"]


def _resign(envelope: dict, change) -> dict:
    payload = json.loads(base64.b64decode(envelope["payload"]))
    change(payload)
    raw = canonical_bytes(payload)
    return {
        "payload": base64.b64encode(raw).decode(),
        "signature": base64.b64encode(e2.keys().release.sign(raw)).decode(),
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda p: p.__setitem__("schema", "chutes.sandbox-task-list-statement.v1"),
            "is not chutes.sandbox-release-statement.v1",
        ),
        (lambda p: p.__setitem__("extra", 1), "keys are not the statement's"),
        (lambda p: p.__setitem__("environment", "sandbox-dev"), "not for environment vms"),
        (lambda p: p.__setitem__("expires_at", p["issued_at"] + 31 * 86400), "within 30 days"),
        (lambda p: p.__setitem__("issued_at", int(NOW) + 3600), "not yet valid"),
        (lambda p: p.__setitem__("sequence", 0), "sequence is not an integer from 1"),
        (lambda p: p.__setitem__("tee_type", "sgx"), "tee_type is not tdx or sev-snp"),
        (lambda p: p.__setitem__("pin_set_sha256", "X" * 64), "pin_set_sha256 is not a sha256"),
    ],
)
def test_a_release_statement_chutes_api_refuses_is_refused(change, message) -> None:
    envelope, *_ = _statement()
    with pytest.raises(releases.StatementError, match=message):
        releases.verify_statement(
            _resign(envelope, change), keys=_registry(), environment="vms", now=NOW
        )


def test_a_release_statement_under_another_key_or_tampered_does_not_verify() -> None:
    other = ed25519.Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    envelope, pin_set, entry, _ = _statement(key=other)
    with pytest.raises(
        releases.StatementError, match="does not verify under a sandbox release key"
    ):
        releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)
    envelope, *_ = _statement()
    raw = bytearray(base64.b64decode(envelope["payload"]))
    raw[-3] ^= 1
    forged = dict(envelope, payload=base64.b64encode(bytes(raw)).decode())
    with pytest.raises(releases.StatementError, match="does not verify"):
        releases.verify_statement(forged, keys=_registry(), environment="vms", now=NOW)
    noncanonical = json.dumps(json.loads(base64.b64decode(envelope["payload"])), indent=1).encode()
    signed = {
        "payload": base64.b64encode(noncanonical).decode(),
        "signature": base64.b64encode(e2.keys().release.sign(noncanonical)).decode(),
    }
    with pytest.raises(releases.StatementError, match="not canonical"):
        releases.verify_statement(signed, keys=_registry(), environment="vms", now=NOW)


def test_an_expired_release_statement_still_verifies() -> None:
    """Expiry refuses only new member creation: offline it is reported, never a failure."""
    envelope, pin_set, _entry, payload = _statement(issued_at=1_700_000_000)
    statement = releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)
    assert statement.expired(NOW)
    releases.check_entry(statement, payload, pin_set)


def test_a_release_statement_is_checked_against_the_pin_set_and_provenance() -> None:
    envelope, pin_set, entry, payload = _statement()
    statement = releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)
    other = releases.parse_pin_set(e2.pin_set_bytes([entry], channel="aff-sbx"))
    with pytest.raises(releases.StatementError, match="for another pin set"):
        releases.check_entry(statement, payload, other)
    with pytest.raises(releases.StatementError, match="provenance is not the document"):
        releases.check_entry(statement, payload + b" ", pin_set)
    for name, value, message in (
        ("release_id", "other", "is for release other"),
        ("provenance_sha256", "0" * 64, "provenance_sha256 is not the pin set's"),
        ("measurement_name", "other-4vcpu", "measurement_name is not a pin"),
    ):
        changed = releases.ReleaseStatement(**{**statement.__dict__, name: value})
        with pytest.raises(releases.StatementError, match=message):
            releases.check_entry(changed, payload, pin_set)


def test_the_pin_sets_channel_must_be_the_statement_environments_stream() -> None:
    entry, payload = _release("sev-snp")
    raw = e2.pin_set_bytes([entry], channel="aff-sbx")
    pin_set = releases.parse_pin_set(raw)
    envelope = e2.release_statement(pin_set=raw, release=entry)
    statement = releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)
    with pytest.raises(
        releases.StatementError,
        match="the pin set's channel aff-sbx is not environment vms's release stream vms-sbx",
    ):
        releases.check_entry(statement, payload, pin_set)


def test_a_p256_or_rsa_release_key_verifies_too() -> None:
    """The envelope accepts Ed25519, ECDSA P-256 or RSA signatures (chutes-api's)."""
    entry, _ = _release("tdx")
    raw = e2.pin_set_bytes([entry])
    key = ec.derive_private_key(12345, ec.SECP256R1())
    envelope = e2.release_statement(pin_set=raw, release=entry)
    payload = base64.b64decode(envelope["payload"])
    signed = {
        "payload": envelope["payload"],
        "signature": base64.b64encode(key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode(),
    }
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    statement = releases.verify_statement(
        signed, keys={roots.spki_sha256(pem): pem}, environment="vms", now=NOW
    )
    assert statement.key_id == roots.spki_sha256(pem)


# ------------------------------------------------------------------ R3: the catalog statement of a run

CREATED_AT = "2026-10-08T11:59:00.000000Z"
CREATED = 1791460740  # CREATED_AT in Unix seconds
TASK_LIST = (
    json.dumps(
        {
            "schema": "chutes.sandbox-task-list.v1",
            "reviewed_at": "2026-10-01",
            "source_commit": None,
            "sets": [
                {
                    "set_id": "terminal_bench_2",
                    "harness": "harbor",
                    "grading": {"mode": "shared"},
                    "tasks": [{"task_id": "regex-log"}, {"task_id": "train-fasttext"}],
                    "excluded_tasks": [],
                }
            ],
        },
        indent=2,
    )
    + "\n"
).encode()


# Another served task list: the same set without train-fasttext and with new-task.
OTHER_TASK_LIST = TASK_LIST.replace(b'"train-fasttext"', b'"new-task"')
# The candidate catalog an oracle run is planned from (sha256 of its bytes; nothing signs it).
CANDIDATE_CATALOG = hashlib.sha256(b"a candidate catalog").hexdigest()


@dataclass
class _Trial:
    task_id: str


@dataclass
class _Run:
    spec: dict
    tasks: list[str] = field(default_factory=lambda: ["regex-log"])

    def trials(self) -> dict:
        return {f"t{n}": _Trial(task) for n, task in enumerate(self.tasks)}


def _catalog_statement(
    *,
    environment: str = "vms",
    audience: str = "https://vms.chutes.ai",
    issued_at: int = CREATED - 86400,
    lifetime: int = 30 * 86400,
    sequence: int = 3,
    key: ec.EllipticCurvePrivateKey | None = None,
    task_list: bytes = TASK_LIST,
) -> bytes:
    document = trust_catalog.build_payload(
        task_list,
        environment="vms",
        audience=audience,
        sequence=sequence,
        issued_at=issued_at,
        expires_at=issued_at + lifetime,
    )
    # Another environment's statement (the builder makes vms ones only): the claim changed.
    document["environment"] = environment
    payload = trust_catalog.payload_bytes(document)
    signature = (key or e2.keys().catalog).sign(payload, ec.ECDSA(hashes.SHA256()))
    return trust_catalog.envelope_bytes(payload, signature)


def _r3(
    envelope: bytes | None = None,
    *,
    task_list: bytes | None = TASK_LIST,
    spec_changes: dict | None = None,
    tasks: list[str] | None = None,
    trust: roots.TrustInputs | None = None,
    schema: str = ev.BUNDLE_SCHEMA_V2,
    unavailable: list | None = None,
    candidate: bool = False,
):
    """R3 of a run whose spec binds ``envelope`` and, for a model run, ``TASK_LIST``; a
    ``candidate`` (oracle) run's spec names the candidate catalog instead (``catalog_sha256``
    null, as chutes-api writes it), and the export carries the served task list the statement
    signs."""
    envelope = _catalog_statement() if envelope is None else envelope
    members = {"catalog/sets.statement.json": envelope}
    if task_list is not None:
        members["catalog/sets.json"] = task_list
    spec = {
        "schema": "chutes.sandbox-run-spec.v2",
        "created_at": CREATED_AT,
        "set": {
            "set_id": "terminal_bench_2",
            "catalog_sha256": None if candidate else hashlib.sha256(TASK_LIST).hexdigest(),
            "candidate_catalog_sha256": CANDIDATE_CATALOG if candidate else None,
            "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
        },
    }
    spec.update(spec_changes or {})
    document = {"schema": schema, "unavailable": unavailable or []}
    state = verify.Bundle(
        export=ev.Export("0" * 64, members),
        document=document,
        trust=trust or e2.keys().trust("vms"),
        at=None,
        now=verify.dt.datetime(2026, 10, 30, tzinfo=verify.dt.UTC),
    )
    return verify._r3(state, _Run(spec, tasks or ["regex-log"]))


def test_r3_verifies_the_catalog_statement_the_run_binds() -> None:
    check = _r3()
    assert check.result == "pass" and "catalog statement sequence 3 for vms" in check.detail
    assert verify._sequence(check.detail) == 3


@pytest.mark.parametrize(
    ("options", "result", "needle"),
    [
        (
            {
                "envelope": _catalog_statement(
                    issued_at=CREATED - 91 * 86400 + 1, lifetime=90 * 86400 - 2
                )
            },
            "fail",
            "has expired",
        ),
        ({"envelope": _catalog_statement(issued_at=CREATED + 60)}, "fail", "not yet valid"),
        (
            {
                "spec_changes": {
                    "set": {
                        "set_id": "terminal_bench_2",
                        "catalog_sha256": None,
                        "catalog_statement_sha256": "0" * 64,
                    }
                }
            },
            "fail",
            "not the statement the run spec binds",
        ),
        ({"task_list": TASK_LIST + b" "}, "fail", "not the task list the run spec binds"),
        (
            {"tasks": ["regex-log", "elsewhere"]},
            "fail",
            "trial tasks outside set terminal_bench_2: elsewhere",
        ),
        (
            {"envelope": _catalog_statement(key=ec.derive_private_key(7, ec.SECP256R1()))},
            "fail",
            "signature does not verify",
        ),
        (
            {"envelope": _catalog_statement(environment="sandbox-dev")},
            "fail",
            "not for environment vms",
        ),
        (
            {"spec_changes": {"schema": "chutes.sandbox-run-spec.v1"}},
            "unverifiable",
            "binds no catalog statement",
        ),
        (
            {
                "spec_changes": {
                    "set": {
                        "set_id": "terminal_bench_2",
                        "catalog_sha256": None,
                        "catalog_statement_sha256": None,
                    }
                }
            },
            "unverifiable",
            "names no catalog statement",
        ),
        (
            {"trust": replace(roots.default_trust("vms"), catalog_keys=())},
            "unverifiable",
            "pass --catalog-key",
        ),
        (
            {"trust": roots.default_trust("vms")},
            "fail",
            "signature does not verify",
        ),
        ({"task_list": None}, "fail", "carries no catalog statement or task list"),
        (
            {
                "task_list": None,
                "unavailable": [{"what": "catalog", "name": "sets.json", "reason": "not_stored"}],
            },
            "unverifiable",
            "not_stored",
        ),
    ],
    ids=[
        "expired",
        "not-yet-valid",
        "other-statement",
        "other-task-list",
        "task-outside-set",
        "other-key",
        "other-environment",
        "spec-v1",
        "no-statement",
        "no-key",
        "vms-key",
        "missing",
        "unavailable",
    ],
)
def test_r3_refuses_what_the_api_would_and_names_what_it_cannot_judge(
    options, result, needle
) -> None:
    check = _r3(**options)
    assert check.result == result and needle in check.detail, check


# The OpenShell variant's run spec (v4's shape: v4, and v7 under its own id) signs the catalog
# statement, the TEE and an isolated boundary as v3 does (its schema requires them): R3 and R4
# hold a variant run to them.
VARIANT_SPEC_IDS = [verify.ss.RUN_SPEC_SCHEMA_V4, verify.ss.RUN_SPEC_SCHEMA_V7]


def _variant(schema: str, **changes: object) -> dict:
    return {"schema": schema, "sandbox_variant": "openshell", **changes}


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
def test_r3_verifies_a_variant_runs_catalog_statement(schema) -> None:
    check = _r3(spec_changes=_variant(schema))
    assert check.result == "pass" and "catalog statement sequence 3 for vms" in check.detail


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
@pytest.mark.parametrize(
    ("options", "result", "needle"),
    [
        ({"task_list": None}, "fail", "carries no catalog statement or task list"),
        (
            {
                "set": {
                    "set_id": "terminal_bench_2",
                    "catalog_sha256": None,
                    "catalog_statement_sha256": "0" * 64,
                }
            },
            "fail",
            "not the statement the run spec binds",
        ),
        (
            {
                "set": {
                    "set_id": "terminal_bench_2",
                    "catalog_sha256": None,
                    "catalog_statement_sha256": None,
                }
            },
            "unverifiable",
            "names no catalog statement",
        ),
    ],
    ids=["missing", "other-statement", "no-statement"],
)
def test_r3_refuses_a_variant_run_without_its_catalog_statement(
    schema, options, result, needle
) -> None:
    """A variant export that does not carry the statement its spec binds, or carries another, is
    refused (R3 fail); one whose spec names none is unverifiable, never passed."""
    options = dict(options)
    changes = {"set": options.pop("set")} if "set" in options else {}
    check = _r3(spec_changes=_variant(schema, **changes), **options)
    assert check.result == result and needle in check.detail, check


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
def test_r4_holds_a_variant_run_to_its_signed_tee(schema) -> None:
    """R4 on a variant run: its TEE as its spec signs it (requested ``any`` or ``tdx``, resolved
    ``tdx``) and every TD's session on it passes; a spec without the TEE, one that resolved
    another, or a TD on another TEE is refused."""
    tees = {"runner": "tdx", "agent": "tdx"}
    for requested in ("any", "tdx"):
        spec = _variant(schema, tee_requested=requested, tee_type="tdx")
        check = verify._r4(_Run(spec), tees)
        assert check.result == "pass", check
        assert check.detail == (
            f"the run asked for {requested}, ran on tdx, and every TD's session names tdx"
        )
    for spec, td_tees, needle in (
        (_variant(schema), tees, "tee_requested or tee_type is not a TEE"),
        (_variant(schema, tee_requested="any"), tees, "tee_requested or tee_type is not a TEE"),
        (
            _variant(schema, tee_requested="sev-snp", tee_type="tdx"),
            tees,
            "the run asked for sev-snp and was placed on tdx",
        ),
        (
            _variant(schema, tee_requested="any", tee_type="tdx"),
            {**tees, "agent": "sev-snp"},
            "TD agent's session is not on the run's tdx",
        ),
    ):
        check = verify._r4(_Run(spec), td_tees)
        assert check.result == "fail" and needle in check.detail, (spec, check)


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
def test_a_variant_runs_boundary_is_the_one_its_spec_signs(schema) -> None:
    spec = _variant(schema, boundary={"mode": "isolated"}, agent="terminus-2")
    assert verify.run_boundary(spec) == {"mode": "isolated"}
    assert verify.run_boundary_details(spec) == (
        "run boundary: Isolated VM (signed by the run spec); agent terminus-2"
    )


def test_r3_is_not_carried_by_a_bundle_v1() -> None:
    check = _r3(schema=ev.BUNDLE_SCHEMA_V1)
    assert (check.result, check.carried) == ("unverifiable", False)


# R3 of a run planned from a candidate catalog. Every hosted oracle run is planned from a
# candidate catalog, so chutes-api writes the spec's catalog_sha256 null while binding the catalog
# statement in force; client 0.3.9 compared catalog/sets.json with that null and failed every one.


def test_r3_passes_a_candidate_oracle_run_whose_tasks_the_signed_list_holds() -> None:
    check = _r3(candidate=True, tasks=["regex-log", "train-fasttext"])
    assert check.result == "pass", check
    assert check.detail.startswith("catalog statement sequence 3 for vms")
    assert "every trial's task" in check.detail and CANDIDATE_CATALOG in check.detail
    assert verify._sequence(check.detail) == 3


def test_r3_leaves_a_task_only_in_the_candidate_catalog_unverifiable() -> None:
    """A task outside the signed list (an oracle run may seed one its candidate catalog alone
    lists) is unverifiable, never a pass, and the verdict names it and why; the tasks the signed
    list holds are not named."""
    check = _r3(candidate=True, tasks=["regex-log", "new-task", "another-task"])
    assert check.result == "unverifiable", check
    assert "trial tasks another-task, new-task are not in the signed set terminal_bench_2" in (
        check.detail
    )
    assert "regex-log" not in check.detail
    assert f"candidate catalog {CANDIDATE_CATALOG}, which no catalog statement signs" in (
        check.detail
    )
    # The statement itself verified, and says so.
    assert check.detail.startswith("catalog statement sequence 3 for vms")


def test_r3_names_at_most_three_tasks_outside_the_signed_list() -> None:
    check = _r3(candidate=True, tasks=[f"t{n}" for n in range(5)])
    assert check.result == "unverifiable"
    assert "trial tasks t0, t1, t2 and 2 more are not in the signed set" in check.detail


def test_r3_fails_a_candidate_runs_tampered_task_list() -> None:
    """A candidate run's spec names no task list digest: the statement's own binding of the task
    list's bytes refuses a tampered catalog/sets.json, here one that would list the trial's
    unsigned task."""
    check = _r3(candidate=True, task_list=OTHER_TASK_LIST, tasks=["new-task"])
    assert check.result == "fail", check
    assert "task list's bytes are not the ones the catalog statement signs" in check.detail


@pytest.mark.parametrize("candidate", [True, False], ids=["candidate", "model"])
def test_r3_fails_a_statement_that_does_not_sign_the_exported_task_list(candidate) -> None:
    """The bound statement verifies under the key but signs another task list than
    catalog/sets.json (the export's list is the one a model run's spec names)."""
    check = _r3(_catalog_statement(task_list=OTHER_TASK_LIST), candidate=candidate)
    assert check.result == "fail", check
    assert "task list's bytes are not the ones the catalog statement signs" in check.detail


def test_r3_of_a_candidate_run_needs_the_exported_task_list() -> None:
    """An export that carries only the statement for a candidate run: R3 fails (the API exports the
    task list), and is unverifiable when sandbox-api says why."""
    check = _r3(candidate=True, task_list=None)
    assert check.result == "fail" and "carries no catalog statement or task list" in check.detail
    missing = [{"what": "catalog", "name": "sets.json", "reason": "not_stored"}]
    check = _r3(candidate=True, task_list=None, unavailable=missing)
    assert check.result == "unverifiable" and "not_stored" in check.detail


def test_r3_fails_a_spec_that_names_neither_task_list_nor_candidate_catalog() -> None:
    envelope = _catalog_statement()
    spec_set = {
        "set_id": "terminal_bench_2",
        "catalog_sha256": None,
        "candidate_catalog_sha256": None,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    check = _r3(envelope, spec_changes={"set": spec_set})
    assert check.result == "fail", check
    assert "names neither its task list nor a candidate catalog" in check.detail


def test_r3_fails_a_model_run_task_outside_the_signed_set_even_with_a_candidate_named() -> None:
    """Only a spec planned from a candidate catalog (catalog_sha256 null) makes an unlisted task
    unverifiable: a spec that names the served task list keeps it a failure."""
    envelope = _catalog_statement()
    spec_set = {
        "set_id": "terminal_bench_2",
        "catalog_sha256": hashlib.sha256(TASK_LIST).hexdigest(),
        "candidate_catalog_sha256": CANDIDATE_CATALOG,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    check = _r3(envelope, spec_changes={"set": spec_set}, tasks=["new-task"])
    assert check.result == "fail" and "trial tasks outside set terminal_bench_2: new-task" in (
        check.detail
    )


# R3 of a candidate run also compares each listed trial task's images: an oracle run's spec pins its
# candidate's images for every task, listed ones included, so a listed task whose pinned agent or
# grader image is not the signed entry's image or grader_image (chutes-api tasklist._same_identity:
# repository and manifest digest, plus the build record sha for a build entry, an import for an
# import entry) ran an image only the unsigned candidate names: unverifiable, never a pass.

_BUILT = {
    "repository": "sandbox/tasks/terminal_bench_2/regex-log/agent_ready",
    "manifest_digest": "sha256:" + "1" * 64,
    "build_record_sha256": "2" * 64,
    "upstream_reference": None,
}
_IMPORTED = {
    "repository": "sandbox/docker.io/library/python",
    "manifest_digest": "sha256:" + "3" * 64,
    "build_record_sha256": None,
    "upstream_reference": "docker.io/library/python:3.12-slim",
}
_GRADER = {
    "repository": "sandbox/tasks/terminal_bench_2/train-fasttext/grader_ready",
    "manifest_digest": "sha256:" + "4" * 64,
    "build_record_sha256": "5" * 64,
    "upstream_reference": None,
}
# The served task list with images, as the real one carries them: regex-log a build entry with no
# grader image, train-fasttext an import entry with a built grader image.
IMAGED_TASK_LIST = (
    json.dumps(
        {
            "schema": "chutes.sandbox-task-list.v1",
            "reviewed_at": "2026-10-01",
            "source_commit": None,
            "sets": [
                {
                    "set_id": "terminal_bench_2",
                    "harness": "harbor",
                    "grading": {"mode": "shared"},
                    "tasks": [
                        {"task_id": "regex-log", "image": _BUILT, "grader_image": None},
                        {"task_id": "train-fasttext", "image": _IMPORTED, "grader_image": _GRADER},
                    ],
                    "excluded_tasks": [],
                }
            ],
        },
        indent=2,
    )
    + "\n"
).encode()


def _pin(image: dict | None, **changes) -> dict | None:
    """A run spec v2 image pin naming ``image`` (``kind`` build for a build entry, import
    otherwise), with ``changes`` applied."""
    if image is None:
        return None
    pin = {
        "repository": image["repository"],
        "manifest_digest": image["manifest_digest"],
        "kind": "build" if image["build_record_sha256"] else "import",
    }
    if image["build_record_sha256"]:
        pin["build_record_sha256"] = image["build_record_sha256"]
    pin.update(changes)
    return pin


def _spec_task(task_id: str, agent: dict | None, grader: dict | None) -> dict:
    return {"task_id": task_id, "order": 0, "images": {"agent": agent, "grader": grader}}


SIGNED_PINS = [
    _spec_task("regex-log", _pin(_BUILT), None),
    _spec_task("train-fasttext", _pin(_IMPORTED), _pin(_GRADER)),
]


def _imaged_r3(spec_tasks: list[dict], tasks: list[str], *, candidate: bool = True):
    envelope = _catalog_statement(task_list=IMAGED_TASK_LIST)
    spec_set = {
        "set_id": "terminal_bench_2",
        "catalog_sha256": None if candidate else hashlib.sha256(IMAGED_TASK_LIST).hexdigest(),
        "candidate_catalog_sha256": CANDIDATE_CATALOG if candidate else None,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    return _r3(
        envelope,
        task_list=IMAGED_TASK_LIST,
        spec_changes={"set": spec_set, "tasks": spec_tasks},
        tasks=tasks,
    )


def test_r3_passes_a_candidate_run_that_pins_the_signed_entries_images() -> None:
    check = _imaged_r3(SIGNED_PINS, ["regex-log", "train-fasttext"])
    assert check.result == "pass", check
    assert "every trial's task with the images the spec pins" in check.detail
    assert CANDIDATE_CATALOG in check.detail


# A listed task's pins that are not its signed entry's images: (task, agent pin, grader pin).
UNSIGNED_PINS = pytest.mark.parametrize(
    ("task", "agent", "grader"),
    [
        ("regex-log", _pin(_BUILT, manifest_digest="sha256:" + "9" * 64), None),
        ("regex-log", _pin(_BUILT, build_record_sha256="9" * 64), None),
        ("regex-log", _pin(_BUILT, repository="sandbox/tasks/other/agent_ready"), None),
        ("regex-log", _pin(_BUILT, kind="import"), None),
        ("regex-log", _pin(_BUILT), _pin(_GRADER)),
        ("regex-log", None, None),
        (
            "train-fasttext",
            _pin(_IMPORTED, kind="build", build_record_sha256="9" * 64),
            _pin(_GRADER),
        ),
        ("train-fasttext", _pin(_IMPORTED), _pin(_GRADER, manifest_digest="sha256:" + "9" * 64)),
        ("train-fasttext", _pin(_IMPORTED), None),
    ],
    ids=[
        "agent-digest",
        "agent-build-record",
        "agent-repository",
        "build-pinned-as-import",
        "grader-not-signed",
        "agent-missing",
        "import-pinned-as-build",
        "grader-digest",
        "grader-missing",
    ],
)


@UNSIGNED_PINS
def test_r3_leaves_a_listed_task_run_on_candidate_images_unverifiable(task, agent, grader) -> None:
    """A listed task (regex-log) whose candidate pins an agent_ready image the signed entry does not
    name is unverifiable under R3, never a pass."""
    pins = [p if p["task_id"] != task else _spec_task(task, agent, grader) for p in SIGNED_PINS]
    check = _imaged_r3(pins, ["regex-log", "train-fasttext"])
    assert check.result == "unverifiable", check
    other = "train-fasttext" if task == "regex-log" else "regex-log"
    assert f"trial task {task} is in the signed set terminal_bench_2" in check.detail
    assert "are not the signed entry's image and grader_image" in check.detail
    assert other not in check.detail
    assert f"candidate catalog {CANDIDATE_CATALOG}, which no catalog statement signs" in (
        check.detail
    )
    assert check.detail.startswith("catalog statement sequence 3 for vms")


def test_r3_leaves_a_listed_task_the_spec_pins_no_images_for_unverifiable() -> None:
    """A trial task the spec lists no images for cannot be shown to have run the signed ones."""
    check = _imaged_r3([SIGNED_PINS[1]], ["regex-log", "train-fasttext"])
    assert check.result == "unverifiable", check
    assert "trial task regex-log is in the signed set terminal_bench_2" in check.detail


def test_r3_names_both_unlisted_tasks_and_listed_tasks_on_candidate_images() -> None:
    pins = [
        _spec_task("regex-log", _pin(_BUILT, manifest_digest="sha256:" + "9" * 64), None),
        SIGNED_PINS[1],
        _spec_task("new-task", _pin(_BUILT), None),
    ]
    check = _imaged_r3(pins, ["regex-log", "train-fasttext", "new-task"])
    assert check.result == "unverifiable", check
    assert "trial task new-task is not in the signed set terminal_bench_2" in check.detail
    assert "trial task regex-log is in the signed set terminal_bench_2" in check.detail
    assert "train-fasttext" not in check.detail


# R3 of a model run compares each listed trial task's images too. A model run's spec binds the
# signed served list, from which chutes-api pins its listed images (runner_td._listed_images), so a
# spec whose pins are not the signed entry's images, or pins none, contradicts the list it claims:
# R3 fails, naming the task.


def test_r3_passes_a_model_run_that_pins_the_signed_entries_images() -> None:
    check = _imaged_r3(SIGNED_PINS, ["regex-log", "train-fasttext"], candidate=False)
    assert check.result == "pass", check
    assert "it signs the task list the spec binds, which lists every trial's task with the " in (
        check.detail
    )
    assert "candidate" not in check.detail


@UNSIGNED_PINS
def test_r3_fails_a_model_run_task_on_images_its_entry_does_not_sign(task, agent, grader) -> None:
    """A model run's listed task whose spec pins an image the signed entry does not name fails
    R3."""
    pins = [p if p["task_id"] != task else _spec_task(task, agent, grader) for p in SIGNED_PINS]
    check = _imaged_r3(pins, ["regex-log", "train-fasttext"], candidate=False)
    assert check.result == "fail", check
    other = "train-fasttext" if task == "regex-log" else "regex-log"
    assert check.detail == (
        f"trial task {task} is in the signed set terminal_bench_2 with images the spec pins "
        "that are not the signed entry's image and grader_image"
    )
    assert other not in check.detail and "candidate" not in check.detail


def test_r3_fails_a_model_run_task_the_spec_pins_no_images_for() -> None:
    check = _imaged_r3([SIGNED_PINS[1]], ["regex-log", "train-fasttext"], candidate=False)
    assert check.result == "fail", check
    assert "trial task regex-log is in the signed set terminal_bench_2" in check.detail
    assert "train-fasttext" not in check.detail


def test_r3_of_a_model_run_fails_naming_every_task_on_unsigned_images() -> None:
    pins = [
        _spec_task("regex-log", _pin(_BUILT, kind="import"), None),
        _spec_task("train-fasttext", _pin(_IMPORTED), None),
    ]
    check = _imaged_r3(pins, ["regex-log", "train-fasttext"], candidate=False)
    assert check.result == "fail", check
    assert "trial tasks regex-log, train-fasttext are in the signed set terminal_bench_2" in (
        check.detail
    )
    assert "the signed entries' image and grader_image" in check.detail


def test_r3_of_a_model_run_still_fails_a_task_outside_the_signed_set_with_images() -> None:
    """A task outside the signed list stays a failure for a model run, whatever its pins."""
    pins = [*SIGNED_PINS, _spec_task("new-task", _pin(_BUILT), None)]
    check = _imaged_r3(pins, ["regex-log", "new-task"], candidate=False)
    assert check.result == "fail" and "trial tasks outside set terminal_bench_2: new-task" in (
        check.detail
    )


def test_r3_of_a_model_run_names_tasks_outside_the_set_and_on_unsigned_images() -> None:
    """Both kinds of task are named in the one failure."""
    pins = [
        _spec_task("regex-log", _pin(_BUILT, manifest_digest="sha256:" + "9" * 64), None),
        _spec_task("new-task", _pin(_BUILT), None),
    ]
    check = _imaged_r3(pins, ["regex-log", "new-task"], candidate=False)
    assert check.result == "fail", check
    assert check.detail == (
        "trial tasks outside set terminal_bench_2: new-task; and trial task regex-log is in the "
        "signed set terminal_bench_2 with images the spec pins that are not the signed entry's "
        "image and grader_image"
    )


# An OpenShell variant run's agent runs the task's openshell_ready build, which the signed entry
# names as ``openshell_image``: R3 holds a variant run's agent pins to it, and a standard
# run's to ``image``, as before. regex-log has one; train-fasttext has none.
_OPENSHELL_READY = {
    "repository": "sandbox/tasks/terminal_bench_2/regex-log/openshell_ready",
    "manifest_digest": "sha256:" + "6" * 64,
    "build_record_sha256": "7" * 64,
    "upstream_reference": None,
}
VARIANT_TASK_LIST = (
    json.dumps(
        {
            "schema": "chutes.sandbox-task-list.v1",
            "reviewed_at": "2026-10-01",
            "source_commit": None,
            "sets": [
                {
                    "set_id": "terminal_bench_2",
                    "harness": "harbor",
                    "grading": {"mode": "shared"},
                    "tasks": [
                        {
                            "task_id": "regex-log",
                            "image": _BUILT,
                            "grader_image": None,
                            "openshell_image": _OPENSHELL_READY,
                        },
                        {"task_id": "train-fasttext", "image": _IMPORTED, "grader_image": None},
                    ],
                    "excluded_tasks": [],
                }
            ],
        },
        indent=2,
    )
    + "\n"
).encode()


def _variant_r3(spec_tasks: list[dict], tasks: list[str], schema: str | None):
    """R3 of a model run over ``VARIANT_TASK_LIST``: a variant run (``schema`` of v4's shape) or,
    with ``schema`` None, a standard run spec v2."""
    envelope = _catalog_statement(task_list=VARIANT_TASK_LIST)
    spec_set = {
        "set_id": "terminal_bench_2",
        "catalog_sha256": hashlib.sha256(VARIANT_TASK_LIST).hexdigest(),
        "candidate_catalog_sha256": None,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    changes: dict = {"set": spec_set, "tasks": spec_tasks}
    if schema is not None:
        changes = _variant(schema, **changes)
    return _r3(envelope, task_list=VARIANT_TASK_LIST, spec_changes=changes, tasks=tasks)


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
def test_r3_passes_a_variant_run_whose_agent_pins_the_signed_openshell_image(schema) -> None:
    check = _variant_r3(
        [_spec_task("regex-log", _pin(_OPENSHELL_READY), None)], ["regex-log"], schema
    )
    assert check.result == "pass", check
    assert "lists every trial's task with the images the spec pins" in check.detail


@pytest.mark.parametrize("schema", VARIANT_SPEC_IDS)
@pytest.mark.parametrize(
    ("task", "agent"),
    [
        ("regex-log", _pin(_BUILT)),
        ("regex-log", _pin(_OPENSHELL_READY, manifest_digest="sha256:" + "9" * 64)),
        ("regex-log", _pin(_OPENSHELL_READY, build_record_sha256="9" * 64)),
        ("regex-log", _pin(_OPENSHELL_READY, kind="import")),
        ("regex-log", None),
        ("train-fasttext", _pin(_IMPORTED)),
    ],
    ids=["agent-ready", "digest", "build-record", "as-import", "missing", "task-without-one"],
)
def test_r3_fails_a_variant_run_whose_agent_is_not_the_signed_openshell_image(
    schema, task, agent
) -> None:
    """A variant run's agent pinned to the task's agent_ready (``image``), to another build, or
    for a task whose entry names no openshell_ready image, did not run what the statement signs
    for the variant."""
    check = _variant_r3([_spec_task(task, agent, None)], [task], schema)
    assert check.result == "fail", check
    assert check.detail == (
        f"trial task {task} is in the signed set terminal_bench_2 with images the spec pins "
        "that are not the signed entry's openshell_image and grader_image"
    )


def test_r3_holds_a_standard_run_to_image_beside_an_openshell_image() -> None:
    """A standard run of a task that has an openshell_ready image still runs its ``image``."""
    standard = _variant_r3([_spec_task("regex-log", _pin(_BUILT), None)], ["regex-log"], None)
    assert standard.result == "pass", standard
    other = _variant_r3(
        [_spec_task("regex-log", _pin(_OPENSHELL_READY), None)], ["regex-log"], None
    )
    assert other.result == "fail", other
    assert other.detail.endswith("not the signed entry's image and grader_image")


# With --allow-incomplete, the verdict line names the trial tasks an accepted R3 could not
# decide.


def _incomplete_report(*checks: verify.Check) -> verify.VerifyReport:
    return verify.VerifyReport(
        kind="run",
        id="run-1",
        trust=e2.keys().trust("vms"),
        bundle_environment="vms",
        bundle_schema=ev.BUNDLE_SCHEMA_V2,
        checks=[("run", check) for check in checks],
        allow_incomplete=True,
    )


def _allowed_line(*checks: verify.Check) -> str:
    report = _incomplete_report(*checks)
    assert report.verified
    return report.line()


def test_the_allowed_line_names_a_candidate_only_task_beside_r3() -> None:
    pins = [
        _spec_task("regex-log", _pin(_BUILT, manifest_digest="sha256:" + "9" * 64), None),
        SIGNED_PINS[1],
        _spec_task("new-task", _pin(_BUILT), None),
    ]
    r3 = _imaged_r3(pins, ["regex-log", "train-fasttext", "new-task"])
    line = _allowed_line(r3, verify.unverifiable("D2", "no serving certificate"))
    assert line.endswith(
        "; unverifiable, accepted by --allow-incomplete: R3 (trial task new-task not in the "
        "signed set terminal_bench_2; trial task regex-log on images its signed entry does not "
        "name), D2"
    ), line


def test_allow_incomplete_does_not_accept_a_model_runs_task_on_unsigned_images() -> None:
    """A model run's R3 failure is not an unverifiable check: --allow-incomplete leaves the run
    not verified, and the line names the task."""
    pins = [SIGNED_PINS[0], _spec_task("train-fasttext", _pin(_IMPORTED), None)]
    r3 = _imaged_r3(pins, ["regex-log", "train-fasttext"], candidate=False)
    report = _incomplete_report(r3)
    assert not report.verified
    line = report.line()
    assert line.startswith("not verified: run run-1 (environment vms"), line
    assert line.endswith(
        "): trial task train-fasttext is in the signed set terminal_bench_2 with images the spec "
        "pins that are not the signed entry's image and grader_image"
    ), line


def test_the_allowed_line_names_only_the_id_of_a_check_that_names_no_task() -> None:
    line = _allowed_line(verify.unverifiable("R3", "the run spec names no catalog statement"))
    assert line.endswith("; unverifiable, accepted by --allow-incomplete: R3"), line


def test_a_development_catalog_statement_fails_r3_under_the_vms_keys() -> None:
    """A bundle claiming vms but signed with development keys fails R3 under the vms keys, the
    built-in ones from client 0.3.10 (the default trust)."""
    envelope = _catalog_statement(environment="vms", audience="https://vms.chutes.ai")
    check = _r3(envelope, trust=roots.default_trust())
    assert check.result == "fail" and "signature does not verify" in check.detail


# R3 and online grading (client 0.5.1): for a patch-transfer set, the spec's grader plan (to which
# J5 binds every grader TD's own) must be the one the signed list gives each trial task
# (``plans.grader_plan`` of ``catalog.grader_entry``: listed, or excluded grading_needs_network;
# model and oracle runs alike); the label is {label, hosts, reason, plan_sha256,
# leaderboard_eligible, ineligible_reason}.

ONLINE = [{"host": "httpbin.org", "ports": [80, 443]}, {"host": "www.google.com", "ports": [443]}]
REASON = "the tests call httpbin.org while they grade"


def _network(hosts: list) -> dict:
    return {"label": "online_grading", "hosts": hosts, "reason": REASON}


def _pt_list(
    networks: dict[str, list | None], excluded: dict[str, tuple[str, list | None]] | None = None
) -> bytes:
    """A served list of one patch-transfer set: one task per ``networks`` entry, with that
    ``grading_network`` (none for None), and one excluded entry per ``excluded`` item, its
    ``(reason, grading_network rules)``."""
    tasks = []
    for task_id, rules in networks.items():
        entry = {"task_id": task_id, "image": None, "grader_image": None}
        if rules is not None:
            entry["grading_network"] = _network(rules)
        tasks.append(entry)
    left_out = []
    for task_id, (reason, rules) in (excluded or {}).items():
        entry = {"task_id": task_id, "upstream_reference": None, "reason": reason, "detail": "x"}
        if rules is not None:
            entry["grading_network"] = _network(rules)
        left_out.append(entry)
    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "reviewed_at": "2026-10-01",
        "source_commit": None,
        "sets": [
            {
                "set_id": "swebench-verified",
                "harness": "harbor",
                "grading": {"mode": "patch_transfer"},
                "tasks": tasks,
                "excluded_tasks": left_out,
            }
        ],
    }
    return (json.dumps(document, indent=2) + "\n").encode()


def _pt_r3(
    networks: dict,
    plan_rules: list | None,
    *,
    candidate: bool = False,
    tasks=None,
    excluded=None,
):
    """R3 of a patch-transfer run over ``_pt_list(networks, excluded)`` whose spec signs the
    grader plan of ``plan_rules`` (the ``none`` plan for None)."""
    from chutes_sandboxes import plans

    task_list = _pt_list(networks, excluded)
    envelope = _catalog_statement(task_list=task_list)
    grader = plans.grader_plan(
        {} if plan_rules is None else {plans.GRADING_NETWORK: _network(plan_rules)}
    )
    spec_set = {
        "set_id": "swebench-verified",
        "catalog_sha256": None if candidate else hashlib.sha256(task_list).hexdigest(),
        "candidate_catalog_sha256": CANDIDATE_CATALOG if candidate else None,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    changes = {"set": spec_set, "egress": {"allow": [], "plans": {"agent": {}, "grader": grader}}}
    return _r3(
        envelope,
        task_list=task_list,
        spec_changes=changes,
        tasks=tasks or [*networks, *(excluded or {})],
    )


OFFLINE_DETAIL = (
    "catalog statement sequence 3 for vms (https://vms.chutes.ai) verifies under the "
    "catalog key and was in force at the run's creation; it signs the task list the spec binds, "
    "which lists every trial's task with the images the spec pins"
)


def test_r3_passes_an_offline_patch_transfer_run_as_before() -> None:
    check = _pt_r3({"psf__requests-1": None, "psf__requests-2": None}, None)
    assert (check.result, check.detail) == ("pass", OFFLINE_DETAIL)


def test_r3_passes_an_online_grading_run_whose_entries_give_its_grader_plan() -> None:
    check = _pt_r3({"psf__requests-1": ONLINE, "psf__requests-2": ONLINE}, ONLINE)
    assert check.result == "pass", check
    assert check.detail == (
        f"{OFFLINE_DETAIL}, and the grader plan their entries give (online grading: "
        "httpbin.org:80/443, www.google.com:443)"
    )


@pytest.mark.parametrize(
    ("networks", "plan", "named"),
    [
        ({"psf__requests-1": None}, ONLINE, "trial task psf__requests-1 has"),
        ({"psf__requests-1": ONLINE}, None, "trial task psf__requests-1 has"),
        ({"psf__requests-1": ONLINE}, ONLINE[:1], "trial task psf__requests-1 has"),
        ({"psf__requests-1": ONLINE, "psf__requests-2": None}, ONLINE, "task psf__requests-2 has"),
        (
            {"psf__requests-1": ONLINE, "psf__requests-2": None, "psf__requests-3": None},
            ONLINE,
            "trial tasks psf__requests-2, psf__requests-3 have",
        ),
    ],
    ids=["unsigned-network", "network-dropped", "network-narrowed", "mixed", "mixed-two"],
)
def test_r3_fails_a_model_run_whose_grader_plan_its_entries_do_not_give(networks, plan, named):
    """A model run's spec binds the signed list: a grader plan that is not the trial task's
    entry's (a network the list does not give it, one it gives dropped or changed, or a run
    mixing tasks of different plans) fails R3, naming the tasks and ``grader_plan_mismatch``."""
    check = _pt_r3(networks, plan)
    assert check.result == "fail", check
    assert named in check.detail and verify.GRADER_PLAN_MISMATCH in check.detail
    assert (
        "a grader plan the spec signs that is not the one the signed set swebench-verified gives"
        in check.detail
    )


@pytest.mark.parametrize(
    ("networks", "excluded", "plan"),
    [
        ({"psf__requests-1": None}, None, ONLINE),
        ({"psf__requests-1": ONLINE}, None, None),
        ({"psf__requests-1": ONLINE}, None, ONLINE[:1]),
        ({}, {"psf__requests-1": ("grading_needs_network", ONLINE)}, None),
        ({}, {"psf__requests-1": ("grading_needs_network", None)}, ONLINE),
        ({"psf__requests-0": None}, None, ONLINE),
    ],
    ids=[
        "listed-offline",
        "listed-online-dropped",
        "listed-online-narrowed",
        "excluded-online-dropped",
        "excluded-offline",
        "unknown-task",
    ],
)
def test_r3_fails_an_oracle_runs_grader_plan_the_signed_list_does_not_give(
    networks, excluded, plan
) -> None:
    """An oracle run (planned from a candidate catalog) takes its grader plan from the signed list
    exactly as a model run: a plan the list does not give the task fails R3: a task the list gives
    no hosts has the ``none`` plan, whatever the request asked."""
    check = _pt_r3(networks, plan, candidate=True, excluded=excluded, tasks=["psf__requests-1"])
    assert check.result == "fail", check
    assert "trial task psf__requests-1 has a grader plan" in check.detail
    assert verify.GRADER_PLAN_MISMATCH in check.detail


def test_r3_gives_an_oracle_run_of_an_excluded_grading_needs_network_task_its_signed_hosts():
    """A re-admission oracle run of a task the list excludes with the reason grading_needs_network
    grades online with the hosts that entry signs: R3 does not fail its plan (the task is only the
    candidate's, so R3 is unverifiable for that), and the label takes that entry's reason."""
    excluded = {"psf__requests-2": ("grading_needs_network", ONLINE)}
    check = _pt_r3({}, ONLINE, candidate=True, excluded=excluded)
    assert check.result == "unverifiable", check
    assert verify.GRADER_PLAN_MISMATCH not in check.detail
    assert check.names == "trial task psf__requests-2 not in the signed set swebench-verified"
    # The entry's hosts are the plan: the none plan for that task fails, it is not unverifiable.
    dropped = _pt_r3({}, None, candidate=True, excluded=excluded)
    assert dropped.result == "fail" and verify.GRADER_PLAN_MISMATCH in dropped.detail, dropped
    assert _pt_r3({"psf__requests-1": ONLINE}, ONLINE, candidate=True).result == "pass"
    assert _pt_r3({"psf__requests-1": None}, None, candidate=True).result == "pass"


def test_r3_keeps_the_entries_that_give_the_grader_plans_for_the_label() -> None:
    """R3's statement-checked entries for the label: each trial task's listed entry, else its
    excluded grading_needs_network one; never an excluded entry of another reason."""
    from chutes_sandboxes import plans

    task_list = _pt_list(
        {"psf__requests-1": ONLINE},
        {"psf__requests-2": ("grading_needs_network", ONLINE), "psf__requests-3": ("x", None)},
    )
    envelope = _catalog_statement(task_list=task_list)
    members = {"catalog/sets.statement.json": envelope, "catalog/sets.json": task_list}
    spec = {
        "schema": "chutes.sandbox-run-spec.v2",
        "created_at": CREATED_AT,
        "set": {
            "set_id": "swebench-verified",
            "catalog_sha256": None,
            "candidate_catalog_sha256": CANDIDATE_CATALOG,
            "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
        },
        "egress": {"allow": [], "plans": {"agent": {}, "grader": _plan(ONLINE)}},
    }
    state = verify.Bundle(
        export=ev.Export("0" * 64, members),
        document={"schema": ev.BUNDLE_SCHEMA_V2, "unavailable": []},
        trust=e2.keys().trust("vms"),
        at=None,
        now=verify.dt.datetime(2026, 10, 30, tzinfo=verify.dt.UTC),
    )
    tasks = ["psf__requests-1", "psf__requests-2", "psf__requests-3"]
    check = verify._r3(state, _Run(spec, tasks))
    assert check.result == "fail" and "trial task psf__requests-3 has" in check.detail
    signed = state.cache[verify.SIGNED_ENTRIES]
    assert sorted(signed) == ["psf__requests-1", "psf__requests-2"]
    assert signed["psf__requests-2"]["reason"] == "grading_needs_network"
    assert verify.grading_label(_plan(ONLINE), signed["psf__requests-2"])["reason"] == REASON
    assert plans.GRADING_NETWORK in signed["psf__requests-1"]


def test_r3_ignores_the_grader_plan_of_a_shared_set() -> None:
    """A shared set's trials have no grader TD: R3 reads no grader plan for them."""
    assert _r3(spec_changes={"egress": {"plans": {"grader": {"schema": "x"}}}}).result == "pass"


def _plan(hosts: list | None) -> dict:
    from chutes_sandboxes import plans

    return plans.grader_plan({} if hosts is None else {plans.GRADING_NETWORK: _network(hosts)})


def test_an_online_trials_label_is_its_signed_entrys_object_with_the_plans_digest() -> None:
    from chutes_sandboxes import plans

    plan = _plan(ONLINE)
    entry = {"task_id": "t", plans.GRADING_NETWORK: _network(ONLINE)}
    digest = canonical_sha256(plan)
    assert verify.grading_label(plan, entry) == {
        "label": "online_grading",
        "hosts": ONLINE,
        "reason": REASON,
        "plan_sha256": digest,
        "leaderboard_eligible": True,
        "ineligible_reason": None,
    }
    # No signed entry gives the plan (a list R3 could not verify, or a plan R3 refuses): the
    # plan's hosts, a null reason.
    for other in (
        None,
        {"task_id": "t"},
        {"task_id": "t", "grading_network": _network(ONLINE[:1])},
    ):
        assert verify.grading_label(plan, other) == {
            "label": "online_grading",
            "hosts": ONLINE,
            "reason": None,
            "plan_sha256": digest,
            "leaderboard_eligible": True,
            "ineligible_reason": None,
        }
    assert verify.grading_label(_plan(None), entry) is None
    assert verify.grading_label(None) is None and verify.grading_label("none") is None


@pytest.mark.parametrize(
    ("plan", "hosts", "text"),
    [
        (None, None, None),
        ("none", None, None),
        ({"schema": "s", "setup": None, "agent": {"allow": []}, "grading": None}, None, None),
        (
            {"schema": "s", "setup": None, "agent": {"allow": ONLINE}, "grading": None},
            ONLINE,
            "online grading: httpbin.org:80/443, www.google.com:443",
        ),
        (
            {
                "schema": "s",
                "setup": {"allow": [{"host": "a.example"}]},
                "agent": {"allow": []},
                "grading": {"allow": [{"host": "a.example"}, {"host": "b.example", "ports": 8}]},
            },
            [{"host": "a.example"}, {"host": "b.example", "ports": 8}],
            "online grading: a.example:443, b.example:8",
        ),
    ],
    ids=["null", "shorthand", "none", "online", "other-shape"],
)
def test_the_label_names_every_host_the_grader_plan_reaches(plan, hosts, text) -> None:
    """The label never says offline for a plan that reaches a host: a plan of another shape (which
    R3 refuses) is labelled with the hosts of every phase."""
    assert verify.plan_hosts(plan) == hosts
    label = verify.grading_label(plan)
    assert (label["hosts"] if label else None) == hosts
    assert (verify.grading_network_text(label) if label else None) == text


def test_r3_fails_a_patch_transfer_spec_without_a_grader_plan() -> None:
    """A patch-transfer spec that signs no ``egress.plans.grader`` (absent or null) is no offline
    run: every trial task's signed entry gives a plan, so R3 fails, naming them."""
    task_list = _pt_list({"psf__requests-1": None, "psf__requests-2": None})
    envelope = _catalog_statement(task_list=task_list)
    spec_set = {
        "set_id": "swebench-verified",
        "catalog_sha256": hashlib.sha256(task_list).hexdigest(),
        "candidate_catalog_sha256": None,
        "catalog_statement_sha256": hashlib.sha256(envelope).hexdigest(),
    }
    for egress in (
        {"allow": [], "plans": {"agent": {}}},
        {"allow": [], "plans": {"agent": {}, "grader": None}},
        {"allow": []},
    ):
        check = _r3(
            envelope,
            task_list=task_list,
            spec_changes={"set": spec_set, "egress": egress},
            tasks=["psf__requests-1", "psf__requests-2"],
        )
        assert check.result == "fail", (egress, check)
        assert "trial tasks psf__requests-1, psf__requests-2 have" in check.detail
        assert verify.GRADER_PLAN_MISMATCH in check.detail


def test_r3_fails_a_signed_entry_whose_grading_network_the_lists_rules_refuse() -> None:
    """R3 applies the list's own rules to each trial task's signed ``grading_network``
    (``catalog.grading_network_entry_problem``), whatever the digests: an entry outside them fails
    R3 even when the spec's plan is exactly its plan."""
    for hosts, needle in (
        ([{"host": "*.example.com", "ports": [443]}], "an exact host name only"),
        ([{"host": "httpbin.org"}], "exactly {host, ports}"),
        ([{"host": "httpbin.org", "ports": [443, 80]}], "ascending"),
    ):
        check = _pt_r3({"psf__requests-1": hosts}, hosts)
        assert check.result == "fail", check
        assert "carries a signed grading_network the list's rules refuse" in check.detail
        assert needle in check.detail, check.detail


def test_a_label_carries_known_fields_only() -> None:
    """The label is built from the constant, the plan's hosts and digest and the entry's reason,
    never copied: an entry's other label text or extra keys do not reach it."""
    from chutes_sandboxes import plans

    plan = _plan(ONLINE)
    entry = {
        "task_id": "t",
        plans.GRADING_NETWORK: {**_network(ONLINE), "label": "offline_grading", "extra": "x"},
    }
    assert verify.grading_label(plan, entry) == {
        "label": "online_grading",
        "hosts": ONLINE,
        "reason": REASON,
        "plan_sha256": canonical_sha256(plan),
        "leaderboard_eligible": True,
        "ineligible_reason": None,
    }
    bad_reason = {"task_id": "t", plans.GRADING_NETWORK: {**_network(ONLINE), "reason": 7}}
    assert verify.grading_label(plan, bad_reason)["reason"] is None


def test_a_grader_plan_with_no_digest_is_never_an_entrys() -> None:
    """A spec grader plan that has no canonical digest (a float) matches no entry, also one whose
    own plan has none (a grading_network naming no hosts): both are named."""
    from chutes_sandboxes import plans

    chosen = {"grading": {"mode": "patch_transfer"}}
    spec = {
        "egress": {"plans": {"grader": {"agent": {"allow": [{"host": "a.b", "ports": [0.5]}]}}}}
    }
    entries = {
        "nohosts": {"task_id": "nohosts", plans.GRADING_NETWORK: {"hosts": []}},
        "offline": {"task_id": "offline"},
    }
    assert verify.entry_grader_digest(entries["nohosts"]) is None
    assert verify.grader_plan_mismatches(spec, chosen, entries, set(entries)) == [
        "nohosts",
        "offline",
    ]
    # A task no entry gives a plan has the none plan (``catalog.grader_entry``).
    none_spec = {"egress": {"plans": {"grader": plans.grader_plan({})}}}
    assert verify.grader_plan_mismatches(none_spec, chosen, {}, {"unlisted"}) == []
    online_spec = {"egress": {"plans": {"grader": _plan(ONLINE)}}}
    assert verify.grader_plan_mismatches(online_spec, chosen, {}, {"unlisted"}) == ["unlisted"]


def test_r3_fails_an_excluded_entrys_grading_network_the_lists_rules_refuse() -> None:
    """Defence in depth: an excluded entry of a trial task carries ``grading_network`` only with the
    reason grading_needs_network and within its limits; R3 applies the list's own rules to it as to
    a listed entry's."""
    for reason, hosts, needle in (
        ("oracle_failed", ONLINE, "only with the reason grading_needs_network"),
        ("grading_needs_network", [{"host": "httpbin.org"}], "exactly {host, ports}"),
    ):
        excluded = {"psf__requests-1": (reason, hosts)}
        check = _pt_r3({}, None, candidate=True, excluded=excluded)
        assert check.result == "fail", check
        assert "carries a signed grading_network the list's rules refuse" in check.detail
        assert needle in check.detail, check.detail


# A grader that can reach a host that can serve the task
# project's own later source leaves its trial graded and labelled, but not leaderboard-eligible.
SOURCE = [{"host": "httpbin.org", "ports": [443]}, {"host": "registry.npmjs.org", "ports": [443]}]


@pytest.mark.parametrize("host", ["packages.nodebb.org", "raw.githubusercontent.com"])
def test_a_trial_graded_through_a_source_serving_host_is_not_leaderboard_eligible(host) -> None:
    from chutes_sandboxes import plans

    for rules in (SOURCE, [{"host": host, "ports": [443]}]):
        plan = _plan(rules)
        label = verify.grading_label(plan, {"task_id": "t", plans.GRADING_NETWORK: _network(rules)})
        assert label == {
            "label": "online_grading",
            "hosts": rules,
            "reason": REASON,
            "plan_sha256": canonical_sha256(plan),
            "leaderboard_eligible": False,
            "ineligible_reason": "grading_host_can_serve_source",
        }
        text = verify.grading_network_text(label)
        assert text.startswith(
            "online grading, not leaderboard-eligible (a grading host can serve the project's own "
            "later source): "
        )
        spec = {"egress": {"plans": {"grader": plan}}}
        assert verify.grading_ineligible_reason(spec) == "grading_host_can_serve_source"
        assert verify.boundary_leaderboard_eligible(spec) is True
        assert verify.leaderboard_eligible(spec) is False
    assert verify.grading_network_text(SOURCE) == (
        "online grading, not leaderboard-eligible (a grading host can serve the project's own "
        "later source): httpbin.org:443, registry.npmjs.org:443"
    )


def test_every_other_online_graded_trial_stays_leaderboard_eligible() -> None:
    """A look-alike, another domain that ends in one's letters, is not a source-serving host; an
    offline run and an isolated online one stay eligible; a shared_vm run is not, whatever its
    grader plan."""
    for rules in (ONLINE, [{"host": "notgithubusercontent.com", "ports": [443]}]):
        spec = {"egress": {"plans": {"grader": _plan(rules)}}}
        assert verify.grading_label(_plan(rules))["leaderboard_eligible"] is True
        assert verify.grading_ineligible_reason(spec) is None
        assert verify.leaderboard_eligible(spec) is True
        assert verify.grading_network_text(rules).startswith("online grading: ")
    assert verify.leaderboard_eligible({"egress": {"plans": {"grader": _plan(None)}}}) is True
    assert verify.leaderboard_eligible({}) is True
    shared = {
        "schema": verify.ss.RUN_SPEC_SCHEMA_V3,
        "boundary": {"mode": "shared_vm", "scope": "trial"},
        "egress": {"plans": {"grader": _plan(ONLINE)}},
    }
    assert verify.leaderboard_eligible(shared) is False
    assert verify.boundary_leaderboard_eligible(shared) is False
    assert verify.grading_ineligible_reason(shared) is None


# An OpenShell variant run (run spec v4) is kept on its own board (INTEGRATE section 7;
# verify-batch labels an OpenShell batch "not counted").
VARIANT_SPECS = (
    {"schema": verify.ss.RUN_SPEC_SCHEMA_V4, "sandbox_variant": "openshell"},
    {
        "schema": verify.ss.RUN_SPEC_SCHEMA_V4,
        "sandbox_variant": "openshell",
        "boundary": {"mode": "isolated"},
        "egress": {"plans": {"grader": None}},
    },
    {"schema": verify.ss.RUN_SPEC_SCHEMA_V4},
    {"schema": verify.ss.RUN_SPEC_SCHEMA_V3, "sandbox_variant": "openshell"},
)


def test_an_openshell_variant_run_is_not_leaderboard_eligible_and_its_label_says_why() -> None:
    """Whatever its boundary (isolated: a run spec v4's only one) and grader plan, a variant run
    is ``leaderboard_eligible: false`` with the reason ``sandbox_variant``; a label of its trials
    is not eligible and says so, a source-serving host's reason first; a standard run is as
    before."""
    for spec in VARIANT_SPECS:
        assert verify.variant_ineligible_reason(spec) == "sandbox_variant", spec
        assert verify.boundary_leaderboard_eligible(spec) is True
        assert verify.grading_ineligible_reason(spec) is None
        assert verify.leaderboard_eligible(spec) is False
        online = {**spec, "egress": {"plans": {"grader": _plan(ONLINE)}}}
        assert verify.leaderboard_eligible(online) is False
    for spec in (
        {},
        {"schema": verify.ss.RUN_SPEC_SCHEMA_V3, "boundary": {"mode": "isolated"}},
        {"schema": verify.ss.RUN_SPEC_SCHEMA_V3, "sandbox_variant": "standard"},
    ):
        assert verify.variant_ineligible_reason(spec) is None
        assert verify.leaderboard_eligible(spec) is True
    plan = _plan(ONLINE)
    label = verify.grading_label(plan, None, "sandbox_variant")
    assert label is not None
    assert (label["leaderboard_eligible"], label["ineligible_reason"]) == (False, "sandbox_variant")
    hosts = verify.grading_network_text(ONLINE).split(": ", 1)[1]
    assert verify.grading_network_text(label) == (
        f"online grading, not leaderboard-eligible (an OpenShell variant run): {hosts}"
    )
    source = verify.grading_label(_plan(SOURCE), None, "sandbox_variant")
    assert source is not None and source["ineligible_reason"] == "grading_host_can_serve_source"
    assert verify.grading_network_text(source).startswith(verify.ONLINE_GRADING_INELIGIBLE_TEXT)
    assert verify.grading_label(_plan(None), None, "sandbox_variant") is None
    standard = verify.grading_label(plan)
    assert standard is not None
    assert (standard["leaderboard_eligible"], standard["ineligible_reason"]) == (True, None)
