"""A pin set v2 listing the OpenShell variant's member release beside its TEE's standard one, and
the variant release's own release statement, as chutes-api's ``pins.parse`` and
``release_statement`` take them. These need only ``cryptography``; the bundle-level D11 is
``test_verify_bundle.py``'s.

* ``parse_pin_set`` takes the variant release (``sandbox_variant: "openshell"``, TDX) and keeps its
  TEE's standard release ``release(tee)``; a pin set without it parses as before.
* It refuses: two releases of one (TEE, variant), an unknown variant, a variant release on a TEE
  the table (``VARIANT_TEE_TYPES``) does not name, a variant pin naming the standard release's
  measurement, a variant release alone (no standard one of its TEE), under another release's id or
  image or pinning a shared shape, more releases than the table holds.
* The variant table is the shared module's (``OPENSHELL_TEE_TYPES``) and the isolated shapes the
  member shapes that are not shared.
* ``verify_statement`` takes a variant statement (``sandbox_variant``) and refuses one naming
  ``standard``, an unknown variant or a TEE the variant does not name; ``check_entry`` holds each
  statement to the pin set's release of its TEE and variant.
* Client 0.7.0 (the TDX identity text and the variant's names from signed data): a pin set states
  the TDX identity text of pin set v12 or the one of v11 and earlier, never a third
  (``PinSet.v12``); a v12 pin set's variant release names ``platform_names`` (a sorted list of 1 to
  64 distinct host names), no other release does, and a v11 pin set carries none.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.trust import releases
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v2 as e2

NOW = float(e2.STATEMENT_ISSUED + 86400)
VARIANT_NAME = "cpu-gcp-tdx-1.15.0-os1-4vcpu"


def _release(tee_type: str, *, variant: str | None = None) -> tuple[dict, bytes]:
    session = e2.sessions_v3()[tee_type]["session"]
    release = e2.release_for(tee_type, session)
    if variant is not None:
        release.release_id = f"{variant}-{release.release_id}"
        release.image_sha256 = e2.sha256(f"{variant} image {tee_type}".encode())
        release.pin = dict(release.pin, measurement_name=VARIANT_NAME)
        release.row = dict(release.row, name=VARIANT_NAME)
    payload = e2.provenance_bytes(tee_type, [release.row], release.image_sha256)
    entry = {
        "tee_type": tee_type,
        "release_id": release.release_id,
        "image_sha256": release.image_sha256,
        "provenance_sha256": hashlib.sha256(payload).hexdigest(),
        "pins": [release.pin],
    }
    if variant is not None:
        entry["sandbox_variant"] = variant
    return entry, payload


def _document(*, snp: bool = True) -> dict:
    tdx, _ = _release("tdx")
    variant, _ = _release("tdx", variant="openshell")
    entries = [tdx] + ([_release("sev-snp")[0]] if snp else []) + [variant]
    return json.loads(e2.pin_set_bytes(entries))


def _raw(document: dict) -> bytes:
    return json.dumps(document, indent=2, sort_keys=True).encode()


def _refused(document: dict, message: str) -> None:
    with pytest.raises(releases.PinSetError, match=message):
        releases.parse_pin_set(_raw(document))


def _registry() -> dict[str, bytes]:
    return dict(e2.keys().trust().release_keys)


# ------------------------------------------------------------------ pin sets


def test_a_pin_set_with_the_variant_release_parses_and_keeps_the_standard_release() -> None:
    pin_set = releases.parse_pin_set(_raw(_document()))
    assert [(r["tee_type"], releases.release_variant(r)) for r in pin_set.releases] == [
        ("tdx", "standard"),
        ("sev-snp", "standard"),
        ("tdx", "openshell"),
    ]
    standard, variant = pin_set.release("tdx"), pin_set.release_of("tdx", "openshell")
    assert standard is not None and variant is not None
    assert "sandbox_variant" not in standard and variant["sandbox_variant"] == "openshell"
    assert pin_set.release_of("tdx", "standard") is standard
    assert pin_set.release_of("sev-snp", "openshell") is None
    assert pin_set.entry(VARIANT_NAME) == (variant, variant["pins"][0])
    # Without the variant release the pin set is as before; "standard" named is the same release.
    plain = _document()
    plain["releases"].pop()
    parsed = releases.parse_pin_set(_raw(plain))
    assert [r["tee_type"] for r in parsed.releases] == ["tdx", "sev-snp"]
    plain["releases"][0]["sandbox_variant"] = "standard"
    assert (
        releases.parse_pin_set(_raw(plain)).release("tdx")["release_id"] == standard["release_id"]
    )


def test_the_variant_release_listed_before_its_standard_release_changes_neither() -> None:
    """The releases' order is not their meaning. With the variant release listed first,
    ``release(tee)`` is still the TEE's standard release, ``release_of`` the variant's, and each
    release's own statement activates it (``check_entry``)."""
    tdx, tdx_payload = _release("tdx")
    variant, payload = _release("tdx", variant="openshell")
    raw = e2.pin_set_bytes([variant, tdx])
    pin_set = releases.parse_pin_set(raw)
    assert [releases.release_variant(r) for r in pin_set.releases] == ["openshell", "standard"]
    standard = pin_set.release("tdx")
    assert standard is not None and "sandbox_variant" not in standard
    assert standard["release_id"] == tdx["release_id"] != variant["release_id"]
    assert pin_set.release_of("tdx", "standard") is standard
    found = pin_set.release_of("tdx", "openshell")
    assert found is not None and found["release_id"] == variant["release_id"]
    own = _verify(e2.release_statement(pin_set=raw, release=tdx))
    assert releases.check_entry(own, tdx_payload, pin_set) is standard
    statement = _verify(e2.release_statement(pin_set=raw, release=variant))
    assert releases.check_entry(statement, payload, pin_set) is found


def _twice(d: dict) -> None:
    """A second TDX variant release in place of the SEV-SNP release (three releases: within the
    bound, so the (TEE, variant) rule decides)."""
    other = copy.deepcopy(d["releases"][2])
    other["release_id"] = "another-openshell-release"
    other["image_sha256"] = "0e" * 32
    other["pins"][0]["measurement_name"] = "cpu-gcp-tdx-1.15.0-os2-4vcpu"
    del d["releases"][1]
    d["releases"].append(other)
    d["statements"].pop("sev-snp")


def _snp_variant(d: dict) -> None:
    """An SEV-SNP variant release in place of the TDX one."""
    snp = copy.deepcopy(d["releases"][1])
    snp.update(release_id="snp-openshell", sandbox_variant="openshell", image_sha256="0f" * 32)
    snp["pins"][0]["measurement_name"] = "cpu-gcp-snp-milan-1.15.0-os1-4vcpu"
    d["releases"][2] = snp


def _shared_pin(d: dict) -> None:
    pin = copy.deepcopy(d["releases"][2]["pins"][0])
    pin.update(
        measurement_name="cpu-gcp-tdx-1.15.0-os1-8vcpu-pd1",
        machine_type="c3-standard-8",
        vcpus=8,
        memory_mib=32768,
        lower_layers="per_slot_copy",
    )
    d["releases"][2]["pins"].append(pin)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_twice, "at most one release per TEE and variant"),
        (
            lambda d: d["releases"][2].__setitem__("sandbox_variant", "gvisor"),
            "not a sandbox variant",
        ),
        (lambda d: d["releases"][2].__setitem__("sandbox_variant", 1), "not a sandbox variant"),
        (_snp_variant, "the openshell variant has no sev-snp release"),
        (
            lambda d: d["releases"][2]["pins"][0].__setitem__(
                "measurement_name", d["releases"][0]["pins"][0]["measurement_name"]
            ),
            "names each measurement once",
        ),
        (lambda d: d["releases"].pop(0), "listed beside its TEE's standard release"),
        (
            lambda d: d["releases"][2].__setitem__("release_id", d["releases"][0]["release_id"]),
            "the tdx openshell release's id is another release's",
        ),
        (_shared_pin, "pins only the isolated shape c3-standard-4"),
        (lambda d: d["releases"][2].__setitem__("extra", 1), "is not exactly"),
        (
            lambda d: d["releases"][2].__setitem__(
                "image_sha256", d["releases"][0]["image_sha256"]
            ),
            "the tdx openshell release's image is another release's",
        ),
        (
            lambda d: d["releases"][2].__setitem__(
                "image_sha256", d["releases"][1]["image_sha256"]
            ),
            "the tdx openshell release's image is another release's",
        ),
        (lambda d: d["releases"].append(copy.deepcopy(d["releases"][0])), "one to 3 releases"),
    ],
    ids=[
        "two-of-one-tee-and-variant",
        "unknown-variant",
        "variant-not-a-string",
        "variant-on-a-tee-the-table-does-not-name",
        "variant-pin-naming-the-standard-measurement",
        "variant-alone",
        "variant-under-another-releases-id",
        "variant-pinning-a-shared-shape",
        "unknown-key",
        "variant-on-the-standard-image",
        "variant-on-another-tees-image",
        "more-releases-than-the-table-holds",
    ],
)
def test_a_variant_pin_set_chutes_api_refuses_is_refused(change, message) -> None:
    document = _document()
    change(document)
    _refused(document, message)


# ---------------------------------- client 0.7.0: the identity text and platform_names (v12)

V10 = REPO_ROOT / "tests/fixtures/verify/pin-set-v10/pin-set.json"
NEW_TEXT = (
    "MRCONFIGID and MROWNERCONFIG are zero; MROWNER is non-zero and equals the value bound to the "
    "machine at its first verified enrollment."
)
OLD_TEXT = NEW_TEXT[:-1] + " (GCP TDX rule, chutes-api TEE F25)."


def _v12(document: dict) -> dict:
    """``document`` (a pin set of v11's form) in v12's: the new TDX identity text, and the
    variant release naming the platform names its image adds."""
    out = copy.deepcopy(document)
    out["statements"]["tdx"]["identity"] = NEW_TEXT
    for release in out["releases"]:
        if release.get("sandbox_variant", "standard") != "standard":
            release["platform_names"] = ["telemetry.data.nvidia.com"]
    return out


def test_the_identity_texts_are_exactly_the_two_rulings() -> None:
    """The v12 text verbatim, and v11's (the text pin sets v11 and earlier
    state, which the live pin set v10 fixture carries) kept beside it."""
    assert releases.TD_IDENTITY_STATEMENT == NEW_TEXT
    assert releases.TD_IDENTITY_STATEMENT_V11 == OLD_TEXT
    assert releases.STATEMENTS["tdx"]["identity"] == NEW_TEXT
    assert releases.STATEMENTS_V11["tdx"]["identity"] == OLD_TEXT
    assert releases.STATEMENTS_V11["sev-snp"] == releases.STATEMENTS["sev-snp"]
    assert json.loads(V10.read_bytes())["statements"]["tdx"]["identity"] == OLD_TEXT


def test_the_live_v10_pin_set_parses_as_v11_form_and_its_v12_form_parses_too() -> None:
    """The real pin set v10 (the old text, no platform_names) parses as before and is not v12;
    the same pin set in v12's form parses as v12, its variant release naming its platform names,
    and only that release; ``platform_names`` gives them, None for every other release."""
    old = releases.parse_pin_set(V10.read_bytes())
    assert old.v12 is False
    variant = old.release_of("tdx", "openshell")
    assert variant is not None and releases.platform_names(variant) is None
    assert releases.platform_names(None) is None
    new = releases.parse_pin_set(_raw(_v12(json.loads(V10.read_bytes()))))
    assert new.v12 is True
    assert releases.platform_names(new.release_of("tdx", "openshell")) == [
        "telemetry.data.nvidia.com"
    ]
    assert releases.platform_names(new.release("tdx")) is None
    assert releases.platform_names(new.release("sev-snp")) is None
    # The fakes write both forms: v11's by default, v12's on request.
    assert releases.parse_pin_set(_raw(_document())).v12 is False
    tdx, _ = _release("tdx")
    variant_entry, _ = _release("tdx", variant="openshell")
    written = releases.parse_pin_set(e2.pin_set_bytes([tdx, variant_entry], v12=True))
    assert written.v12 is True
    assert releases.platform_names(written.release_of("tdx", "openshell")) == (
        e2.VARIANT_PLATFORM_NAMES
    )
    # An SEV-SNP-only pin set states no TDX text and is never v12.
    snp, _ = _release("sev-snp")
    assert releases.parse_pin_set(e2.pin_set_bytes([snp], v12=True)).v12 is False


def _third_text(d: dict) -> None:
    d["statements"]["tdx"]["identity"] = NEW_TEXT.replace("first verified", "first")


def _mixed(d: dict) -> None:
    d["statements"]["tdx"]["firmware"] = "RTMR1-3 equal the published pin."


@pytest.mark.parametrize(
    ("v12", "change", "message"),
    [
        (False, _third_text, "tdx statements differ from the fixed texts"),
        (True, _third_text, "tdx statements differ from the fixed texts"),
        (True, _mixed, "tdx statements differ from the fixed texts"),
        (
            True,
            lambda d: d["releases"][2].pop("platform_names"),
            "a v12 pin set's variant release names its platform_names",
        ),
        (
            False,
            lambda d: d["releases"][2].__setitem__("platform_names", ["telemetry.data.nvidia.com"]),
            "platform_names comes with pin set v12's statements",
        ),
        (
            True,
            lambda d: d["releases"][0].__setitem__("platform_names", ["telemetry.data.nvidia.com"]),
            "is not exactly",
        ),
        (
            True,
            lambda d: d["releases"][0].update(
                sandbox_variant="standard", platform_names=["telemetry.data.nvidia.com"]
            ),
            "is not exactly",
        ),
        (True, lambda d: d["releases"][2].__setitem__("platform_names", []), "sorted list of 1"),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", ["b.example", "a.example"]),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", ["a.example", "a.example"]),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", ["Telemetry.Example"]),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", ["a..example"]),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", "telemetry.data.nvidia.com"),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__("platform_names", [1]),
            "sorted list of 1",
        ),
        (
            True,
            lambda d: d["releases"][2].__setitem__(
                "platform_names", [f"n{i:03d}.example" for i in range(65)]
            ),
            "sorted list of 1",
        ),
    ],
    ids=[
        "a-third-text",
        "a-third-text-v12",
        "another-firmware-text",
        "v12-variant-without-names",
        "names-in-a-v11-pin-set",
        "names-on-a-standard-release",
        "names-on-a-release-naming-standard",
        "no-names",
        "unsorted",
        "repeated",
        "upper-case",
        "empty-label",
        "not-a-list",
        "not-a-string",
        "over-64",
    ],
)
def test_a_pin_set_with_the_wrong_text_or_platform_names_is_refused(v12, change, message) -> None:
    document = _v12(_document()) if v12 else _document()
    releases.parse_pin_set(_raw(document))  # the unchanged form parses
    change(document)
    _refused(document, message)


def test_the_most_platform_names_and_single_label_names_parse() -> None:
    """64 names, and a name of one label (the stack's platform names include ``internal``)."""
    document = _v12(_document())
    document["releases"][2]["platform_names"] = sorted(
        ["internal", *[f"n{i:03d}.example" for i in range(63)]]
    )
    parsed = releases.parse_pin_set(_raw(document))
    assert len(releases.platform_names(parsed.release_of("tdx", "openshell"))) == 64


# ------------------------------------------------------------------ release statements


def _variant_statement(**changes) -> tuple[dict, releases.PinSet, dict, bytes]:
    tdx, _ = _release("tdx")
    variant, payload = _release("tdx", variant="openshell")
    raw = e2.pin_set_bytes([tdx, variant])
    pin_set = releases.parse_pin_set(raw)
    envelope = e2.release_statement(pin_set=raw, release=variant, **changes)
    return envelope, pin_set, variant, payload


def _resign(envelope: dict, change) -> dict:
    payload = json.loads(base64.b64decode(envelope["payload"]))
    change(payload)
    raw = canonical_bytes(payload)
    return {
        "payload": base64.b64encode(raw).decode(),
        "signature": base64.b64encode(e2.keys().release.sign(raw)).decode(),
    }


def _verify(envelope: dict) -> releases.ReleaseStatement:
    return releases.verify_statement(envelope, keys=_registry(), environment="vms", now=NOW)


def test_a_variant_statement_verifies_and_activates_only_its_release() -> None:
    envelope, pin_set, variant, payload = _variant_statement()
    statement = _verify(envelope)
    assert (statement.tee_type, statement.sandbox_variant, statement.release_id) == (
        "tdx",
        "openshell",
        variant["release_id"],
    )
    assert statement.label == "tdx openshell"
    assert releases.check_entry(statement, payload, pin_set) is pin_set.release_of(
        "tdx", "openshell"
    )
    # The same statement without its variant is the standard release's: it does not activate it.
    standard = _verify(_resign(envelope, lambda p: p.pop("sandbox_variant")))
    assert standard.sandbox_variant == "standard"
    with pytest.raises(releases.StatementError, match="the tdx release statement is for release"):
        releases.check_entry(standard, payload, pin_set)
    # A variant statement naming the standard release is refused.
    standard_release = pin_set.release("tdx")
    named = _verify(
        _resign(envelope, lambda p: p.update(release_id=standard_release["release_id"]))
    )
    with pytest.raises(
        releases.StatementError, match="the tdx openshell release statement is for release"
    ):
        releases.check_entry(named, payload, pin_set)
    # A variant statement for a pin set without the variant release.
    tdx, _ = _release("tdx")
    plain = releases.parse_pin_set(e2.pin_set_bytes([tdx]))
    with pytest.raises(releases.StatementError, match="holds no tdx openshell release"):
        releases.check_entry(statement, payload, plain)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda p: p.__setitem__("sandbox_variant", "standard"), "not a sandbox variant"),
        (lambda p: p.__setitem__("sandbox_variant", "gvisor"), "not a sandbox variant"),
        (lambda p: p.__setitem__("sandbox_variant", ["openshell"]), "not a sandbox variant"),
        (
            lambda p: p.__setitem__("tee_type", "sev-snp"),
            "openshell variant has no sev-snp release",
        ),
        (lambda p: p.__setitem__("extra", 1), "keys are not the statement's"),
    ],
)
def test_a_variant_statement_chutes_api_refuses_is_refused(change, message) -> None:
    envelope, *_ = _variant_statement()
    with pytest.raises(releases.StatementError, match=message):
        _verify(_resign(envelope, change))


def test_the_variant_table_is_the_shared_modules_and_the_isolated_shapes_are_not_shared() -> None:
    from chutes_sandboxes import sandbox_session as ss

    assert releases.VARIANT_TEE_TYPES == {ss.OPENSHELL_VARIANT: tuple(ss.OPENSHELL_TEE_TYPES)}
    assert releases.ISOLATED_MACHINE_TYPES == {"tdx": "c3-standard-4", "sev-snp": "n2d-standard-4"}
    assert set(releases.ISOLATED_MACHINE_TYPES.items()) == set(ss.SHAPES_V3)
    assert releases.MAX_RELEASES == 3
