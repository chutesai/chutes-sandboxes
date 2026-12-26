"""Client 0.4.0's verifier over evidence bundles v3, with 0.4.2's control CPU rule in D14: a sandbox
in an Isolated VM and one in a Shared VM, for each TEE, laid out as ``tests/fakes/evidence_v3.py``
writes them, then tampered; D14 (the member ledger) and D15 (the boundary and the co-tenant set,
predecessors and quarantined slots included); ``--expect-cotenants``; the boundary in the verdict
line with the escape sentence; and run bundles over the J14 views (R6, the run's boundary label and
``leaderboard_eligible``).

As in ``test_verify_bundle.py``, the hardware roots are synthetic and pinned in place of
chutes-attest's (``tests/fakes/tee.py``); with ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` a missing
extra fails these tests, without it they are skipped."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import os
import socket
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import evidence as ev
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify
from chutes_sandboxes.client import ESCAPE_SENTENCE
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import online_grading as og
from tests.fakes import tee

TEES = ("tdx", "sev-snp")
CHECKED_AT = "(checked once for its VM at 2026-10-08T12:00:05Z)"
LABEL = (
    "Shared VM (trust domain `fixture-graders`): 4 other sandboxes ran in its VM before or "
    "during its life"
)


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    """The synthetic roots, pinned; and no socket at all (loopback included): offline."""
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    return pinned


def _sid(tee_type: str) -> str:
    return e3.sandbox_ids(tee_type)["T"]


def _report(members, trust=None, **options) -> verify.VerifyReport:
    trust = trust or e2.keys().trust("vms")
    return verify.verify_bundle(e2.tar(members), trust=trust, **options)


def _cli(capsys, tmp_path, members, *argv):
    path = tmp_path / "bundle.tar"
    path.write_bytes(e2.tar(members))
    keys = e2.keys().argv(tmp_path / "keys")
    code = verify.main([str(path), "--environment", "vms", *keys, *argv])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _td(report: verify.VerifyReport, sid: str) -> dict[str, Any]:
    return {c.id: c for s, c in report.checks if s == f"td:{sid}"}


def _expect(tmp_path, ids) -> str:
    path = tmp_path / "cotenants.json"
    path.write_text(json.dumps(sorted(ids)))
    return str(path)


def _shared(tee_type, synthetic, **options) -> dict[str, bytes]:
    return e3.shared_members(tee_type, synthetic, options=e3.Shared(**options))


# ------------------------------------------------------------------ an Isolated VM


@pytest.mark.parametrize("tee_type", TEES)
def test_an_isolated_td_passes_14_checks_and_the_line_says_isolated_vm(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """An isolated TD passes D1-D13 and D15 (14 checks), D14 is not applicable; the
    verdict line names the Isolated VM (16 checks with R0 and R1)."""
    members = e3.isolated_members(tee_type, synthetic)
    sid = json.loads(members["bundle.json"])["sandbox_id"]
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    assert lines == [
        f"verified: sandbox {sid} (environment vms, custom keys; {tee_type}; Isolated "
        "VM): 16 checks pass (1 service-asserted)"
    ]
    checks = _td(_report(members), sid)
    passing = sorted(
        (c.id for c in checks.values() if c.result in ("pass", "service_asserted")),
        key=lambda k: int(k[1:]),
    )
    assert passing == [f"D{n}" for n in range(1, 16) if n != 14] and len(passing) == 14
    assert checks["D14"].result == "not_applicable"
    assert checks["D15"].detail.startswith(
        f"Isolated VM: shape {'c3-standard-4' if tee_type == 'tdx' else 'n2d-standard-4'} (4 "
        "vCPUs, the pin's) is single-use by the image's measured rule"
    )
    assert all(c.evaluated_on == "sandbox" for c in checks.values())


@pytest.mark.parametrize("tee_type", TEES)
def test_accept_bundle_v1_changes_nothing_for_a_bundle_v3(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """``--accept-bundle-v1`` reads a bundle v1 and nothing else. A bundle
    v3, isolated or shared, has the same checks and the same line with it and without it."""
    for members in (e3.isolated_members(tee_type, synthetic), _shared(tee_type, synthetic)):
        assert json.loads(members["bundle.json"])["schema"] == "chutes.sandbox-evidence-bundle.v3"
        plain, accepting = _report(members), _report(members, accept_bundle_v1=True)
        assert plain.verified and accepting.verified
        assert (plain.line(), plain.checks) == (accepting.line(), accepting.checks)
        code, lines, _ = _cli(capsys, tmp_path, members, "--accept-bundle-v1")
        assert (code, lines) == (0, [plain.line()])


@pytest.mark.parametrize("tee_type", TEES)
def test_a_v4_session_in_a_bundle_v2_is_refused(synthetic, tee_type) -> None:
    """No stack exports a v4 session in a bundle v2 (a v2 reader cannot verify it)."""
    members = e3.isolated_members(tee_type, synthetic)
    document = json.loads(members["bundle.json"])
    document["schema"] = "chutes.sandbox-evidence-bundle.v2"
    members["bundle.json"] = ss.canonical(document)
    report = _report(members)
    assert not report.verified and "bundle v2 holds a v4 session" in report.line()


# ------------------------------------------------------------------ a Shared VM


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_td_verifies_and_the_line_names_the_shared_vm_and_the_escape_sentence(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """D1-D15 pass for a shared TD (D9 and D15's same-account claim are
    service-asserted); the line names the Shared VM, its trust domain's name from
    ``trust_domain.json``, the four sandboxes that ran in its VM before or during its life, and
    carries the escape sentence."""
    members = _shared(tee_type, synthetic)
    sid = _sid(tee_type)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    assert lines == [
        f"verified: sandbox {sid} (environment vms, custom keys; {tee_type}; {LABEL}): "
        "17 checks pass (2 service-asserted). " + ESCAPE_SENTENCE.format(others=4)
    ]
    report = _report(members)
    checks = _td(report, sid)
    assert {k: c.result for k, c in checks.items()} == {
        **{f"D{n}": "pass" for n in range(1, 16)},
        "D9": "service_asserted",
        "D15": "service_asserted",
    }
    for check_id in verify.MEMBER_CHECKS:
        assert checks[check_id].evaluated_on == "member", check_id
        assert checks[check_id].detail.endswith(CHECKED_AT), check_id
    assert checks["D3"].detail.startswith(f"member {e3.member_id(tee_type)}'s quote binds")
    assert "memberd's serving leaf is the boot key's leaf for this member" in checks["D3"].detail
    assert "with KSM off" in checks["D13"].detail
    assert checks["D13"].detail.endswith(
        "with KSM off and image layers shared read-only between its sandboxes (idmapped_shared), "
        "the mode its release declares for its shape"
    )
    assert checks["D14"].detail.endswith(
        "it opened slot 3 (medium) for this session at seq 6, chained on its "
        "ledger_head_at_start (seq 5), with 1 other slots live then"
    )
    assert "4 other sandboxes (1 before, 3 during its life, 1 of them quarantined)" in (
        checks["D15"].detail
    )
    assert "service-asserted (pass --expect-cotenants FILE" in checks["D15"].detail


@pytest.mark.parametrize("tee_type", TEES)
def test_a_td_started_in_a_prepared_slot_verifies_and_d14_names_the_slot_prepare(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """Client 0.4.2: the member ledger holds a ``slot_prepare`` of T's index before T's
    session; T's ``slot_open`` takes it. Every check passes as for a cold slot, D14's detail names
    the prepared slot with its seq and signed time, and the prepared slot is no co-tenant."""
    members = _shared(tee_type, synthetic, prepared=True)
    sid = _sid(tee_type)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    assert lines[0].startswith(f"verified: sandbox {sid} ")
    assert "4 other sandboxes ran in its VM before or during its life" in lines[0]
    checks = _td(_report(members), sid)
    assert checks["D14"].result == "pass"
    image = e3.vector(tee_type)["session"]["task_image"]["manifest_digest"]
    assert image != e3.IMAGE
    assert checks["D14"].detail.endswith(
        "it opened slot 3 (medium) for this session at seq 7, chained on its "
        "ledger_head_at_start (seq 6), with 1 other slots live then; the slot was prepared "
        "ahead as slot-3-0 (slot_prepare seq 6, 2026-10-08T12:00:06.000000Z), holding a "
        f"created container of image {_reference(tee_type, e3.IMAGE)}, and this session's "
        f"slot_open took it; this session's container is not that one: its image is {image}, so "
        "it was created at its start, after the take"
    )
    assert checks["D15"].result == "service_asserted"


@pytest.mark.parametrize("tee_type", TEES)
def test_a_prepared_slot_holding_no_container_is_named_so_in_d14(synthetic, tee_type) -> None:
    """Client 0.4.3: a ``slot_prepare`` whose ``container_image`` is null
    (its container could not be made ahead) verifies; D14 says the slot held none."""
    members = _shared(tee_type, synthetic, prepared=True, prepared_container_image=None)
    checks = _td(_report(members), _sid(tee_type))
    assert checks["D14"].result == "pass"
    assert checks["D14"].detail.endswith(
        "(slot_prepare seq 6, 2026-10-08T12:00:06.000000Z), holding no container, and this "
        "session's slot_open took it; this session's container was created at its start, after "
        "the take"
    )


def _default_process(session: dict) -> None:
    session["process"]["requested"] = ss.process_summary(None, None, {})


@pytest.mark.parametrize("tee_type", TEES)
def test_d14_says_a_session_of_the_prepared_containers_image_and_default_process_took_it(
    synthetic, tee_type
) -> None:
    """D14 says whether this session's container is the one its slot's ``slot_prepare`` names. The
    session's image is that container's and its process names no user, workdir or environment, so
    the VM's agent gave it that container."""
    image = e3.vector(tee_type)["session"]["task_image"]["manifest_digest"]
    members = _shared(
        tee_type,
        synthetic,
        prepared=True,
        prepared_container_image=image,
        prepared_images=sorted({e3.IMAGE, image}),
        session=_default_process,
    )
    checks = _td(_report(members), _sid(tee_type))
    assert checks["D14"].result == "pass", checks["D14"].detail
    assert checks["D14"].detail.endswith(
        f"holding a created container of image {_reference(tee_type, image)}, and this "
        "session's slot_open took it; this session's container is that one (its image "
        "reference, with the image's default process), created before the slot_prepare"
    )


@pytest.mark.parametrize("tee_type", TEES)
def test_d14_says_a_session_with_its_own_process_did_not_take_the_prepared_container(
    synthetic, tee_type
) -> None:
    """The session's image is the prepared container's, but its process names its own environment:
    its container was created at its start, after the take."""
    image = e3.vector(tee_type)["session"]["task_image"]["manifest_digest"]
    members = _shared(
        tee_type,
        synthetic,
        prepared=True,
        prepared_container_image=image,
        prepared_images=sorted({e3.IMAGE, image}),
    )
    checks = _td(_report(members), _sid(tee_type))
    assert checks["D14"].result == "pass", checks["D14"].detail
    assert checks["D14"].detail.endswith(
        f"holding a created container of image {_reference(tee_type, image)}, and this "
        "session's slot_open took it; this session's container is not that one: its process "
        "names its own user, workdir or environment, so it was created at its start, after the "
        "take"
    )


def _reference(tee_type: str, digest: str) -> str:
    """The prepared container's image reference the fake's ``slot_prepare`` records: the session
    template's mirror and repository at ``digest``."""
    image = e3.vector(tee_type)["session"]["task_image"]
    return f"{image['mirror']}/{image['repository']}@{digest}"


@pytest.mark.parametrize("tee_type", TEES)
def test_d14_says_a_session_of_the_digest_under_another_repository_did_not_take_it(
    synthetic, tee_type
) -> None:
    """The VM's agent takes the prepared container only for a start whose ``podman create`` is its
    own, the image reference included: a session of the prepared container's digest under another
    repository of the mirror, with the default process, got a container of its own, and D14 says so
    from ``container_reference``."""
    image = e3.vector(tee_type)["session"]["task_image"]["manifest_digest"]
    other = _reference(tee_type, image).replace("@", "-copy@")
    members = _shared(
        tee_type,
        synthetic,
        prepared=True,
        prepared_container_image=image,
        prepared_images=sorted({e3.IMAGE, image}),
        prepared_container_reference=other,
        session=_default_process,
    )
    checks = _td(_report(members), _sid(tee_type))
    assert checks["D14"].result == "pass", checks["D14"].detail
    assert checks["D14"].detail.endswith(
        f"holding a created container of image {other}, and this session's slot_open took it; "
        "this session's container is not that one: its image is the same digest under another "
        f"reference ({_reference(tee_type, image)}), so it was created at its start, after the "
        "take"
    )


@pytest.mark.parametrize("tee_type", TEES)
@pytest.mark.parametrize(
    "reference",
    [None, "sha256:" + "a" * 64, "198.51.100.10:5002/sandbox/library/python@sha256:" + "d" * 64],
)
def test_a_prepared_container_reference_out_of_form_fails_d14(
    synthetic, tee_type, reference
) -> None:
    """Client 0.4.3: ``container_reference`` is ``<mirror>/<repository>@<container_image>``, null
    exactly when ``container_image`` is; any other value makes the ledger invalid (``schema`` at the
    ``slot_prepare``) and D14 fails."""
    members = _shared(tee_type, synthetic, prepared=True, prepared_container_reference=reference)
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(
        f"member {e3.member_id(tee_type)}'s ledger is invalid: schema at seq 6"
    )


LOWER_LAYER_WORDS = {
    "idmapped_shared": "image layers shared read-only between its sandboxes (idmapped_shared)",
    "per_slot_copy": "a copy of the image in each sandbox's own storage (per_slot_copy)",
}


@pytest.mark.parametrize("tee_type", TEES)
@pytest.mark.parametrize(
    "declared,signed",
    [("idmapped_shared", "per_slot_copy"), ("per_slot_copy", "idmapped_shared")],
)
def test_a_member_whose_signed_mode_is_not_its_releases_fails_d13(
    synthetic, tee_type, declared, signed
) -> None:
    """Client 0.4.3: the member_open's signed lower-layer mode must be the one
    its release declares for its shape (the shared pin's ``lower_layers``, signed in the release
    provenance; sandbox-api refuses such a member at its claim): D13 fails, naming both, in
    either direction (the release declaring ``per_slot_copy`` beside a member signing
    ``idmapped_shared`` too)."""
    members = _shared(tee_type, synthetic, lower_layers=signed, release_lower_layers=declared)
    checks = _td(_report(members), _sid(tee_type))
    assert checks["D13"].result == "fail", checks["D13"].detail
    assert checks["D13"].detail.endswith(
        f"states {LOWER_LAYER_WORDS[signed]}, but its release declares "
        f"{LOWER_LAYER_WORDS[declared]} for its shape"
    )
    assert checks["D10"].result == "pass"


@pytest.mark.parametrize("tee_type", TEES)
def test_a_prepared_container_of_an_image_the_slot_does_not_hold_fails_d14(
    synthetic, tee_type
) -> None:
    """Client 0.4.3: ``container_image`` is one of the slot's images or null; any other value
    makes the ledger invalid (``schema`` at the ``slot_prepare``) and D14 fails."""
    members = _shared(
        tee_type, synthetic, prepared=True, prepared_container_image="sha256:" + "c" * 64
    )
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(
        f"member {e3.member_id(tee_type)}'s ledger is invalid: schema at seq 6"
    )


@pytest.mark.parametrize("tee_type", TEES)
def test_a_prepared_slot_of_another_domain_in_the_ledger_fails_d14(synthetic, tee_type) -> None:
    """A signed ``slot_prepare`` naming another trust domain id than the VM's makes the ledger
    invalid (``trust_domain``): D14 fails, as for a ``slot_open`` of another domain."""
    members = _shared(tee_type, synthetic, prepared=True, prepared_domain_id="e" * 64)
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(
        f"member {e3.member_id(tee_type)}'s ledger is invalid: trust_domain at seq 6"
    )


@pytest.mark.parametrize("tee_type", TEES)
def test_the_cotenant_set_has_the_predecessor_and_the_quarantined_slot_not_a_later_one(
    synthetic, tee_type
) -> None:
    """Every sandbox whose slot_open seq is at most b's (``E`` opened at b),
    predecessors (``P``, before) and quarantined slots (``Q``, during) included; ``X``, opened
    after the container was killed, is not one. ``--json`` reports each with its relation."""
    report = _report(_shared(tee_type, synthetic))
    info = report.to_json()["tds"][_sid(tee_type)]
    ids = e3.cotenants(tee_type)
    names = {value: key for key, value in ids.items()}
    assert [(names[c["sandbox_id"]], c["relation"], c["status"]) for c in info["cotenants"]] == [
        ("P", "before", "released"),
        ("Q", "during", "teardown_failed"),
        ("D", "during", "released"),
        ("E", "during", "live"),
    ]
    assert e3.sandbox_ids(tee_type)["X"] not in {c["sandbox_id"] for c in info["cotenants"]}
    assert info["cotenant_set"] == {
        "a": info["cotenant_set"]["a"],
        "b": info["cotenant_set"]["b"],
        "b_source": "cotenancy",
        "complete": True,
        "incomplete": [],
    }
    assert (info["cotenant_set"]["a"]["seq"], info["cotenant_set"]["b"]["seq"]) == (6, 7)
    assert info["trust_domain"] == {
        "id": e3.domain_id(),
        "kind": "direct",
        "name": "fixture-graders",
    }
    report_json = report.to_json()
    assert (report_json["boundaries"], report_json["members"]) == (
        ["shared_vm"],
        [e3.member_id(tee_type)],
    )
    assert report_json["release_statements"][f"member:{e3.member_id(tee_type)}"]["sequence"] == 1
    member_checks = [c for c in report_json["checks"] if c["evaluated_on"] == "member"]
    assert sorted(c["id"] for c in member_checks) == sorted(verify.MEMBER_CHECKS)


@pytest.mark.parametrize("tee_type", TEES)
def test_expect_cotenants_passes_with_every_cotenant_listed(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """With ``--expect-cotenants`` listing every co-tenant (and other ids of the
    caller's), D15 passes on signed data: no longer service-asserted."""
    members = _shared(tee_type, synthetic)
    listed = [*e3.cotenants(tee_type).values(), e3.uuid4("another sandbox of mine")]
    code, lines, _ = _cli(
        capsys, tmp_path, members, "--expect-cotenants", _expect(tmp_path, listed)
    )
    assert code == 0
    assert lines[0].endswith(
        f"17 checks pass (1 service-asserted). {ESCAPE_SENTENCE.format(others=4)}"
    )
    d15 = _td(_report(members, expect_cotenants=frozenset(listed)), _sid(tee_type))["D15"]
    assert d15.result == "pass" and d15.detail.endswith("every one is listed by --expect-cotenants")


@pytest.mark.parametrize("left_out", ["P", "Q", "D", "E"])
@pytest.mark.parametrize("tee_type", TEES)
def test_expect_cotenants_fails_on_any_cotenant_not_listed(
    capsys, tmp_path, synthetic, tee_type, left_out
) -> None:
    """A co-tenant not listed fails D15, a predecessor that closed before the TD
    opened (``P``) and a quarantined slot (``Q``) included."""
    members = _shared(tee_type, synthetic)
    ids = e3.cotenants(tee_type)
    listed = [value for key, value in ids.items() if key != left_out]
    code, lines, _ = _cli(
        capsys, tmp_path, members, "--expect-cotenants", _expect(tmp_path, listed)
    )
    assert code == 1
    relation = "before" if left_out == "P" else "during"
    assert (
        f"TD {_sid(tee_type)} D15: --expect-cotenants does not list 1 of the sandboxes that ran "
        f"in this sandbox's VM: {ids[left_out]} ({relation})" in lines[0]
    )
    report = _report(members, expect_cotenants=frozenset(listed), allow_incomplete=True)
    assert _td(report, _sid(tee_type))["D15"].result == "fail" and not report.verified


def test_expect_cotenants_must_be_a_json_list_of_ids(capsys, tmp_path, synthetic) -> None:
    members = _shared("tdx", synthetic)
    bad = tmp_path / "bad.json"
    for text in ('{"ids": []}', "[1, 2]", "not json", '[""]'):
        bad.write_text(text)
        code, lines, err = _cli(capsys, tmp_path, members, "--expect-cotenants", str(bad))
        assert (code, lines) == (2, []) and "--expect-cotenants: " in err
    code, lines, err = _cli(
        capsys, tmp_path, members, "--expect-cotenants", str(tmp_path / "missing.json")
    )
    assert (code, lines) == (2, []) and "missing.json" in err


@pytest.mark.parametrize(
    ("options", "bound"),
    [
        ({"container_stopped": False}, "co-tenants up to 9 (the sandbox's stop was not recorded)"),
        ({"ledger_head": False}, "co-tenants up to 9 (the sandbox's stop was not recorded)"),
        (
            {"ledger_records": 7},
            "co-tenants up to 7 (the bundle's member ledger stops before that head)",
        ),
    ],
    ids=["container-not-stopped", "ledger-head-null", "ledger-short-of-b"],
)
@pytest.mark.parametrize("tee_type", TEES)
def test_an_incomplete_cotenant_set_is_unverifiable_never_a_pass(
    capsys, tmp_path, synthetic, tee_type, options, bound
) -> None:
    """The cotenants_of contract: a set that is not proven whole (the stop was
    not recorded, so b falls back to the TD's slot_close, or the ledger prefix stops before b) is
    unverifiable, labelled so, never a pass, even with every co-tenant listed. With
    ``--allow-incomplete`` it verifies and the line names the bound."""
    members = _shared(tee_type, synthetic, **options)
    ids = e3.sandbox_ids(tee_type)
    everyone = frozenset(ids.values())
    report = _report(members, expect_cotenants=everyone)
    d15 = _td(report, _sid(tee_type))["D15"]
    assert (d15.result, report.verified) == ("unverifiable", False), d15.detail
    assert d15.detail.startswith(f"{bound}: Shared VM: ")
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0
    # The fallback b (the TD's slot_close, seq 9) also covers X; a prefix that stops before b
    # shows only the slots opened in it (not E, at seq 7).
    others = 5 if bound.startswith("co-tenants up to 9") else 3
    assert (
        f"; Shared VM (trust domain `fixture-graders`): {bound}: {others} other sandboxes ran in "
        "its VM before or during its life): " in lines[0]
    )
    assert "unverifiable, accepted by --allow-incomplete: D15" in lines[0]
    if bound.startswith("co-tenants up to 9"):
        # The fallback b is the TD's own slot_close: X, opened before it, is counted.
        info = report.to_json()["tds"][_sid(tee_type)]
        assert ids["X"] in {c["sandbox_id"] for c in info["cotenants"]}


@pytest.mark.parametrize("tee_type", TEES)
def test_a_ledger_prefix_short_of_the_tds_slot_is_unverifiable(synthetic, tee_type) -> None:
    report = _report(_shared(tee_type, synthetic, ledger_records=6), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "unverifiable"
    assert "stops at seq 5, before this sandbox's slot_open (seq 6)" in checks["D14"].detail
    assert checks["D15"].result == "unverifiable"


@pytest.mark.parametrize("tee_type", TEES)
def test_a_ledger_sandbox_api_did_not_export_leaves_d13_to_d15_unverifiable(
    synthetic, tee_type
) -> None:
    """A ledger past the export cap is named in ``unavailable`` (``member_ledger``),
    and D14 and D15 are then unverifiable (and D13's member half)."""
    mid = e3.member_id(tee_type)

    def drop(out: dict[str, bytes]) -> None:
        del out[f"members/{mid}/ledger.jsonl"]

    unavailable = [{"what": "member_ledger", "name": mid, "reason": "export_size_cap"}]
    members = _shared(tee_type, synthetic, edit=drop, unavailable=unavailable)
    report = _report(members, allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    for check_id in ("D13", "D14", "D15"):
        assert checks[check_id].result == "unverifiable", check_id
    assert "(export_size_cap)" in checks["D14"].detail
    assert report.verified  # accepted by --allow-incomplete, and named
    assert not _report(members).verified


# ------------------------------------------------------------------ tampered copies


def _ledger_line(members, tee_type, seq, change) -> None:
    path = f"members/{e3.member_id(tee_type)}/ledger.jsonl"
    lines = members[path].splitlines(keepends=True)
    entry = json.loads(lines[seq])
    change(entry["record"])
    lines[seq] = ss.canonical(entry) + b"\n"
    members[path] = b"".join(lines)


def _json_member(members, path, change) -> None:
    document = json.loads(members[path])
    change(document)
    members[path] = ss.canonical(document)


def _flip_quote(members, tee_type) -> None:
    def edit(attestation):
        quote = attestation["quote"]
        key = "quote_b64" if quote["tee_type"] == "tdx" else "report_b64"
        raw = bytearray(base64.b64decode(quote[key]))
        raw[48 + 520 if len(raw) != 1184 else 0x50] ^= 1
        quote[key] = base64.b64encode(bytes(raw)).decode()
        quote["sha256"] = hashlib.sha256(bytes(raw)).hexdigest()

    _json_member(members, f"members/{e3.member_id(tee_type)}/attestation.json", edit)


TAMPERS = {
    # A co-tenant's signed slot_open rewritten (another image): its signature fails.
    "ledger-slot-open": (
        lambda m, t: _ledger_line(
            m, t, 7, lambda r: r["data"].__setitem__("image_manifest_digest", "sha256:" + "0" * 64)
        ),
        "D14",
    ),
    # A predecessor's slot_close rewritten as released at another seq: its signature fails.
    "ledger-slot-close": (
        lambda m, t: _ledger_line(m, t, 4, lambda r: r["data"].__setitem__("status", "lost")),
        "D14",
    ),
    # The ledger's member_open (KSM, isolation): D13's member half and D14.
    "member-open": (
        lambda m, t: _ledger_line(m, t, 0, lambda r: r.__setitem__("mono_ns", r["mono_ns"] + 1)),
        "D13",
    ),
    # A ledger record removed: the chain has a gap.
    "ledger-gap": (
        lambda m, t: _ledger_line(m, t, 3, lambda r: r.__setitem__("seq", 30)),
        "D14",
    ),
    "member-quote": (lambda m, t: _flip_quote(m, t), "D3"),
    "member-session": (
        lambda m, t: _json_member(
            m,
            f"members/{e3.member_id(t)}/session.json",
            lambda s: s.__setitem__("lifetime_max_seconds", 3600),
        ),
        "D3",
    ),
    "td-session": (
        lambda m, t: _json_member(
            m, f"tds/{_sid(t)}/session.json", lambda s: s.__setitem__("lifetime_max_seconds", 60)
        ),
        "D1",
    ),
    "trust-domain-id": (
        lambda m, t: _json_member(
            m,
            f"members/{e3.member_id(t)}/trust_domain.json",
            lambda d: d.__setitem__("uuid", e3.uuid4("another domain")),
        ),
        "D15",
    ),
    "member-missing": (
        lambda m, t: [m.pop(p) for p in [p for p in m if p.startswith("members/")]],
        "D3",
    ),
}


@pytest.mark.parametrize("tamper", sorted(TAMPERS))
@pytest.mark.parametrize("tee_type", TEES)
def test_a_tampered_copy_of_each_shared_fixture_is_not_verified(
    capsys, tmp_path, synthetic, tee_type, tamper
) -> None:
    change, check = TAMPERS[tamper]
    members = _shared(tee_type, synthetic)
    change(members, tee_type)
    members = e3.relist(members)
    code, lines, err = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert (code, err) == (1, "")
    assert lines[0].startswith(f"not verified: sandbox {_sid(tee_type)} ")
    report = _report(members, allow_incomplete=True)
    failing = {c.id for s, c in report.checks if c.result == "fail"}
    assert check in failing, (tamper, failing, lines[0])


@pytest.mark.parametrize("tee_type", TEES)
def test_a_tampered_ledger_record_fails_d14_and_leaves_no_cotenant_set(synthetic, tee_type) -> None:
    """A tampered ledger record fails D14 (the ledger is invalid at that record),
    and D15 has no co-tenant set to report."""
    members = _shared(tee_type, synthetic)
    _ledger_line(members, tee_type, 5, lambda r: r["data"].__setitem__("role", "agent"))
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(f"member {e3.member_id(tee_type)}'s ledger is invalid: ")
    assert checks["D15"].result == "fail" and "no co-tenant set is established" in (
        checks["D15"].detail
    )
    assert report.to_json()["tds"][_sid(tee_type)]["cotenants"] is None


@pytest.mark.parametrize("tee_type", TEES)
def test_a_ledger_whose_control_processes_ran_on_app_cpus_fails_d14(synthetic, tee_type) -> None:
    """Client 0.4.2: each ``slot_open`` signs the effective CPUs of the slices every sandboxd,
    memberd and egress broker runs under; D14 checks that they are the shape's control CPUs, so a
    member whose egress slice ran on the slots' CPUs (an unpinned slice) is not verified, its ledger
    otherwise valid and signed. The fixture's own ledger, on the control CPUs, passes (every other
    shared test)."""
    row = ss.SHAPES_V4[(tee_type, e3.SHARED_MACHINES[tee_type])]
    every = f"0-{row['vcpus'] - 1}"
    members = _shared(
        tee_type,
        synthetic,
        control_cpus={"control_slice": row["control_cpus"], "egress_slice": every},
    )
    report = _report(members, allow_incomplete=True)
    assert not report.verified
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(
        f"member {e3.member_id(tee_type)}'s ledger is invalid: control_cpus at seq 1 (the "
        f"egress_slice runs on CPUs outside the shape's control CPUs {row['control_cpus']})"
    )
    passing = _report(_shared(tee_type, synthetic))
    assert passing.verified
    assert _td(passing, _sid(tee_type))["D14"].result == "pass"


@pytest.mark.parametrize("tee_type", TEES)
def test_d13_names_the_lower_layer_mode_the_member_open_signs(synthetic, tee_type) -> None:
    """Client 0.4.3: ``member_open`` signs the VM's lower-layer mode, as
    its agent detected it at the claim; D13 names it, ``idmapped_shared`` or ``per_slot_copy``,
    and says it is the mode its release declares."""
    report = _report(
        _shared(
            tee_type,
            synthetic,
            lower_layers="per_slot_copy",
            release_lower_layers="per_slot_copy",
        )
    )
    assert report.verified
    d13 = _td(report, _sid(tee_type))["D13"]
    assert d13.result == "pass"
    assert d13.detail.endswith(
        "with KSM off and a copy of the image in each sandbox's own storage (per_slot_copy), the "
        "mode its release declares for its shape"
    )


@pytest.mark.parametrize("signed", [None, "idmapped", "", 1])
@pytest.mark.parametrize("tee_type", TEES)
def test_a_member_open_without_a_known_lower_layer_mode_fails_d13_and_d14(
    synthetic, tee_type, signed
) -> None:
    """The verifier checks the field: a ``member_open`` that names no mode (an earlier
    agent's) or one outside ``idmapped_shared`` and ``per_slot_copy``, signed by
    the member's ledger key, is a ledger whose seq 0 does not meet member record v1: D14 fails
    with ``schema`` at seq 0 and D13 finds no verified ``member_open``."""
    report = _report(_shared(tee_type, synthetic, lower_layers=signed), allow_incomplete=True)
    assert not report.verified
    checks = _td(report, _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert checks["D14"].detail.startswith(
        f"member {e3.member_id(tee_type)}'s ledger is invalid: schema at seq 0"
    ), checks["D14"].detail
    assert "lower_layers" in checks["D14"].detail
    assert checks["D13"].result == "fail"
    assert "member_open is not in a verified ledger" in checks["D13"].detail


@pytest.mark.parametrize("tee_type", TEES)
def test_a_trust_domain_document_whose_id_does_not_recompute_fails_d15(synthetic, tee_type) -> None:
    """The verifier recomputes the document's id from its uuid; another uuid (or
    another id than the member session's) fails D15, and the name is not shown."""
    for change in (
        lambda d: d.__setitem__("uuid", e3.uuid4("another domain")),
        lambda d: d.update(
            uuid=e3.uuid4("another domain"),
            id=ss.trust_domain_id("direct", e3.uuid4("another domain")),
        ),
    ):
        report = _report(_shared(tee_type, synthetic, document=change), allow_incomplete=True)
        d15 = _td(report, _sid(tee_type))["D15"]
        assert d15.result == "fail" and "trust_domain.json" in d15.detail, d15.detail
        assert report.to_json()["tds"][_sid(tee_type)]["trust_domain"]["name"] is None


@pytest.mark.parametrize("expect", [False, True], ids=["service-asserted", "expect-cotenants"])
@pytest.mark.parametrize("tee_type", TEES)
def test_a_missing_trust_domain_document_fails_d15_and_one_unavailable_names_is_unverifiable(
    synthetic, tee_type, expect
) -> None:
    """The verifier recomputes the trust-domain document's id, and only the member
    ledger may be named in ``unavailable``. A document missing outright fails D15; one that
    ``unavailable`` names (``trust_domain``) leaves its id unrecomputed, so D15 is unverifiable,
    never service-asserted or a pass, even with every co-tenant listed."""
    mid = e3.member_id(tee_type)
    listed = frozenset(e3.cotenants(tee_type).values()) if expect else None

    def drop(out: dict[str, bytes]) -> None:
        del out[f"members/{mid}/trust_domain.json"]

    report = _report(_shared(tee_type, synthetic, edit=drop), expect_cotenants=listed)
    d15 = _td(report, _sid(tee_type))["D15"]
    assert d15.result == "fail" and "carries no trust_domain.json" in d15.detail
    unavailable = [{"what": "trust_domain", "name": mid, "reason": "not_stored"}]
    members = _shared(tee_type, synthetic, edit=drop, unavailable=unavailable)
    report = _report(members, expect_cotenants=listed)
    d15 = _td(report, _sid(tee_type))["D15"]
    assert (d15.result, report.verified) == ("unverifiable", False), d15.detail
    assert "its document was not exported: not_stored" in d15.detail
    assert d15.detail.endswith(
        "the trust-domain document was not exported, so its id is not recomputed against the "
        "member session's"
    )
    accepted = _report(members, expect_cotenants=listed, allow_incomplete=True)
    assert accepted.verified and "accepted by --allow-incomplete: D15" in accepted.line()


@pytest.mark.parametrize("check_id", ["D3", "D4", "D6"])
@pytest.mark.parametrize("shared", [False, True], ids=["isolated", "shared"])
@pytest.mark.parametrize("tee_type", TEES)
def test_d15_rests_on_d3_d4_and_d6_as_well_as_d8(
    monkeypatch, synthetic, tee_type, shared, check_id
) -> None:
    """The shape D15 reads is a measured one only when a genuine quote binding the session (or
    its VM's member session) measures it: D3 (the binding), D4 (the hardware signature) and D6
    (TDX RTMR0 over the platform profile, SEV-SNP the per-vCPU launch measurement), on the TD's
    own evidence or its member's. While any of them is not ``pass``, D15 is unverifiable, not a
    pass on the session's own claim."""
    withheld = verify.unverifiable(check_id, "withheld by this test")
    monkeypatch.setattr(verify, f"_d{check_id[1:]}", lambda *_args: withheld)
    members = _shared(tee_type, synthetic) if shared else e3.isolated_members(tee_type, synthetic)
    sid = json.loads(members["bundle.json"])["sandbox_id"]
    report = _report(members)
    checks = _td(report, sid)
    assert checks[check_id].result == "unverifiable"
    d15 = checks["D15"]
    assert (d15.result, d15.carried, report.verified) == ("unverifiable", True, False), d15.detail
    rests = d15.detail.split("; the shape it ran on rests on D3, D4, D6 and D8: ")[1]
    assert f"{check_id} unverifiable" in rests.split(", ")
    assert "withheld by this test" in checks[check_id].detail
    if (tee_type, check_id) != ("sev-snp", "D3"):
        # (On SEV-SNP D3 also reads the vTPM quote that D8's Secure Boot needs: D8 fails then.)
        line = _report(members, allow_incomplete=True).line()
        assert line.startswith("verified: "), line
        assert "D15" in line.split("accepted by --allow-incomplete")[1]


@pytest.mark.parametrize("shared", [False, True], ids=["isolated", "shared"])
@pytest.mark.parametrize("tee_type", TEES)
def test_without_collateral_d15_does_not_pass_on_d8_alone(synthetic, tee_type, shared) -> None:
    """An export whose TD (or, for a Shared VM, whose member) carries no
    collateral leaves D4 and D6 unverifiable. D8 still matches the session's shape with the pin,
    but D15 is unverifiable with them, and the line accepts it only with ``--allow-incomplete``."""
    members = _shared(tee_type, synthetic) if shared else e3.isolated_members(tee_type, synthetic)
    sid = json.loads(members["bundle.json"])["sandbox_id"]
    prefix = f"members/{e3.member_id(tee_type)}/collateral/" if shared else f"tds/{sid}/collateral/"
    for path in [p for p in members if p.startswith(prefix)]:
        del members[path]
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, sid)
    assert (checks["D6"].result, checks["D8"].result) == ("unverifiable", "pass")
    assert "the bundle carries no collateral for this TD" in checks["D6"].detail
    d15 = checks["D15"]
    assert d15.result == "unverifiable", d15.detail
    rests = d15.detail.split("; the shape it ran on rests on D3, D4, D6 and D8: ")[1]
    assert "D6 unverifiable" in rests.split(", ") and "D8" not in rests
    assert not _report(e3.relist(members)).verified


@pytest.mark.parametrize("missing", ["member_ledger", "member"])
@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_line_carries_the_escape_sentence_when_no_cotenant_set_is_established(
    capsys, tmp_path, synthetic, tee_type, missing
) -> None:
    """Every Shared VM verdict carries the sentence. When sandbox-api did not
    export the member's ledger, or the member, there is no co-tenant set to count: the verified
    line (``--allow-incomplete``) and ``--details`` still carry it, with "an unknown number of
    others"."""
    mid = e3.member_id(tee_type)

    def drop(out: dict[str, bytes]) -> None:
        for path in [p for p in out if p.startswith(f"members/{mid}/")]:
            if missing == "member" or path.endswith("/ledger.jsonl"):
                del out[path]

    unavailable = [{"what": missing, "name": mid, "reason": "not_stored"}]
    members = _shared(tee_type, synthetic, edit=drop, unavailable=unavailable)
    sentence = ESCAPE_SENTENCE.format(others="an unknown number of")
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--details")
    assert code == 0, lines[0]
    assert lines[0].startswith(f"verified: sandbox {_sid(tee_type)} ")
    assert "; Shared VM (trust domain `" in lines[0]
    assert lines[0].endswith(f"D14, D15. {sentence}"), lines[0]
    assert f"TD {_sid(tee_type)}: {sentence}" in [line.strip() for line in lines[1:]]
    assert _report(members).line().startswith("not verified: ")


@pytest.mark.parametrize("tee_type", TEES)
def test_a_slot_session_states_its_own_clocksource_and_memtotal(synthetic, tee_type) -> None:
    """The agent reads the clocksource and MemTotal again at every slot's start, so a long-lived
    member's later sessions may state others than its member session (a clocksource switched
    after the claim). D3 binds the shape (machine type and vCPUs), not those readings: such an
    export verifies."""

    def drift(session: dict[str, Any]) -> None:
        session["platform"]["clocksource"] = "hpet"
        session["platform"]["mem_total_bytes"] -= 1 << 20

    report = _report(_shared(tee_type, synthetic, session=drift))
    d3 = _td(report, _sid(tee_type))["D3"]
    assert (d3.result, report.verified) == ("pass", True), d3.detail


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_tds_leaf_is_checked_at_its_admission_not_the_verifiers_clock(
    synthetic, tee_type
) -> None:
    """A shared TD carries no quote, so no ``fetched_at``: its D2 (the slot's serving leaf) is
    judged at sandbox-api's verdict of its admission (``verified_at``), never at the verifier's
    clock while that is stated. The fixture's leaves expire on 2027-10-01; the
    verifier's clock here is 2030."""
    later = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
    sid = _sid(tee_type)

    def verdict(change):
        def edit(out: dict[str, bytes]) -> None:
            _json_member(out, f"tds/{sid}/attestation.json", lambda a: change(a["verdict"]))

        return edit

    for change, at in (
        (lambda v: None, "2026-10-08T12:00:05Z"),
        (
            lambda v: v.__setitem__("verified_at", "2026-10-08T12:30:00.000000Z"),
            "2026-10-08T12:30:00Z",
        ),
    ):
        report = _report(_shared(tee_type, synthetic, edit=verdict(change)), now=later)
        d2 = _td(report, sid)["D2"]
        assert (d2.result, report.verified) == ("pass", True), d2.detail
        assert d2.detail.endswith(f"valid at {at}")


@pytest.mark.parametrize("tee_type", TEES)
def test_the_callers_admission_floor_is_on_a_shared_tds_vm(synthetic, tee_type) -> None:
    """D11 of a TD in a Shared VM is its VM's, judged at the VM's admission (the member
    quote's ``fetched_at``), so ``--admitted-after`` is a floor on that instant: a VM admitted
    before it fails D11 for each of its TDs, reported as its VM's check."""
    members = _shared(tee_type, synthetic)  # the VM admitted at 2026-10-08T12:00:05Z
    sid = _sid(tee_type)
    admitted = dt.datetime(2026, 10, 8, 12, 0, 5, tzinfo=dt.UTC)
    report = _report(members, admitted_after=admitted)
    assert report.verified and "admitted at or after your floor" in _td(report, sid)["D11"].detail
    report = _report(members, admitted_after=admitted + dt.timedelta(hours=1))
    d11 = _td(report, sid)["D11"]
    assert (d11.result, d11.evaluated_on, report.verified) == ("fail", "member", False)
    assert d11.detail.startswith(
        "the TD was admitted at 2026-10-08T12:00:05Z, before your floor (--admitted-after "
        "2026-10-08T13:00:05Z)"
    )


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_td_without_verified_at_is_not_judged_at_its_members_admission(
    synthetic, tee_type
) -> None:
    """A slot opens after its member's claim, and sek8s's slot leaf begins 5 minutes before the
    slot's issue time, so the leaf may not yet be valid at the member quote's ``fetched_at``. A
    shared TD whose verdict names no ``verified_at`` states no admission of its own: its D2 is
    judged at ``--at``, else at the verifier's clock, as an isolated TD's without a
    ``fetched_at`` is, never at its member's admission. The fixture's slot
    leaves begin at 11:55 and expire on 2027-10-01."""
    sid, mid = _sid(tee_type), e3.member_id(tee_type)
    clock = dt.datetime(2026, 10, 8, 13, 0, tzinfo=dt.UTC)

    def edit(member_admitted: str | None):
        def change(out: dict[str, bytes]) -> None:
            _json_member(
                out, f"tds/{sid}/attestation.json", lambda a: a["verdict"].pop("verified_at")
            )
            if member_admitted is not None:
                _json_member(
                    out,
                    f"members/{mid}/attestation.json",
                    lambda a: a["quote"].__setitem__("fetched_at", member_admitted),
                )

        return change

    # The member admitted at 11:50, before the slot's leaf begins: D2 passes at the clock or at
    # --at; the member's own checks keep the member's admission.
    early = _shared(tee_type, synthetic, edit=edit("2026-10-08T11:50:00.000000Z"))
    d2 = _td(_report(early, now=clock), sid)["D2"]
    assert d2.result == "pass", d2.detail
    assert d2.detail.endswith("valid at 2026-10-08T13:00:00Z")
    at = dt.datetime(2026, 10, 8, 12, 30, tzinfo=dt.UTC)
    report = _report(early, now=clock, at=at)
    d2 = _td(report, sid)["D2"]
    assert d2.result == "pass", d2.detail
    assert d2.detail.endswith("valid at 2026-10-08T12:30:00Z")
    assert _td(report, sid)["D4"].detail.endswith(
        "(checked once for its VM at 2026-10-08T11:50:00Z)"
    )
    # The member admitted at the fixture's 12:00:05: the TD's leaf is judged at the clock too.
    report = _report(_shared(tee_type, synthetic, edit=edit(None)), now=clock)
    d2 = _td(report, sid)["D2"]
    assert (d2.result, report.verified) == ("pass", True), d2.detail
    assert d2.detail.endswith("valid at 2026-10-08T13:00:00Z")
    # After the leaf expires, the verifier's clock fails it: never the member's admission.
    d2 = _td(_report(early, now=dt.datetime(2030, 1, 1, tzinfo=dt.UTC)), sid)["D2"]
    assert d2.result == "fail"
    assert d2.detail.startswith("the serving leaf does not verify at 2030-01-01T00:00:00Z")


def test_a_pin_whose_rtmr0_profile_is_not_the_shapes_fails_d15(synthetic) -> None:
    """On TDX the shape is in RTMR0's platform profile. A release that signs a shared
    pin whose template names another profile than the shape's (``pd1``) does not identify the
    shared shape: D15 fails, though D6 (the template's events) and D10 (the signed row) pass."""

    def wrong_profile(pin: dict[str, Any]) -> None:
        if pin["machine_type"] == "c3-standard-8":
            pin["firmware_policy"]["rtmr0_template"]["profile_id"] = "tdx-c3-standard-8"

    report = _report(_shared("tdx", synthetic, edit_pin=wrong_profile), allow_incomplete=True)
    checks = _td(report, _sid("tdx"))
    assert (checks["D6"].result, checks["D10"].result) == ("pass", "pass")
    assert (checks["D15"].result, report.verified) == ("fail", False)
    assert checks["D15"].detail == (
        "pin cpu-gcp-tdx-1.15.0-8vcpu-pd1's RTMR0 template is not platform profile "
        "tdx-c3-standard-8-pd1's"
    )


def test_pin_shape_reads_the_shape_from_the_measurement() -> None:
    pin = e3.pin_for(dict(e2.sessions_v3()["tdx"]["session"], platform=e3.PLATFORMS_V4["tdx"]))
    row, problem = verify.pin_shape("tdx", pin)
    assert problem is None and row["class"] == "shared_vm"
    wrong = copy.deepcopy(pin)
    wrong["firmware_policy"]["rtmr0_alternatives"][0]["profile_id"] = "tdx-c3-standard-4-acpi3"
    assert "alternatives are not ACPI variants" in str(verify.pin_shape("tdx", wrong)[1])
    assert verify.pin_shape("tdx", dict(pin, vcpus=4))[1] == (
        "pin cpu-gcp-tdx-1.15.0-4vcpu's vCPUs are not shape c3-standard-8's 8"
    )
    assert verify.pin_shape("tdx", dict(pin, machine_type="c3-standard-22"))[1] == (
        "pin cpu-gcp-tdx-1.15.0-4vcpu names c3-standard-22, no tdx shape (SHAPES_V4)"
    )
    snp = e3.pin_for(
        dict(e2.sessions_v3()["sev-snp"]["session"], platform=e3.PLATFORMS_V4["sev-snp"])
    )
    assert verify.pin_shape("sev-snp", snp)[0]["class"] == "shared_vm"
    assert verify.acpi_base_profile("tdx-c3-standard-8-acpi3-pd1") == "tdx-c3-standard-8-pd1"
    assert verify.acpi_base_profile("tdx-c3-standard-4-acpi3") == "tdx-c3-standard-4"
    assert verify.acpi_base_profile("tdx-c3-standard-4") is None


@pytest.mark.parametrize("tee_type", TEES)
def test_a_session_naming_another_member_session_fails_d3(synthetic, tee_type) -> None:
    """D3: the TD's session, signed by its VM's boot key, must name the member
    session the member quote binds."""

    def other(boundary: dict[str, Any]) -> None:
        boundary["member"]["member_session_sha256"] = "ab" * 32

    report = _report(_shared(tee_type, synthetic, boundary=other), allow_incomplete=True)
    d3 = _td(report, _sid(tee_type))["D3"]
    assert (d3.result, d3.detail) == ("fail", "this session names another member session")


@pytest.mark.parametrize("tee_type", TEES)
def test_cotenants_at_start_miscounted_fails_d14(synthetic, tee_type) -> None:
    """``cotenants_at_start`` must be the number of slots live at the session's
    ``ledger_head_at_start`` (one: ``D``), checked from the ledger."""

    def miscount(boundary: dict[str, Any]) -> None:
        boundary["member"]["cotenants_at_start"] = 2

    report = _report(_shared(tee_type, synthetic, boundary=miscount), allow_incomplete=True)
    d14 = _td(report, _sid(tee_type))["D14"]
    assert d14.result == "fail"
    assert d14.detail.endswith(
        "cotenants_at_start is not the number of slots live at ledger_head_at_start"
    )


def test_without_memberds_leaf_the_binding_still_holds(synthetic) -> None:
    report = _report(_shared("sev-snp", synthetic, leaf=False))
    d3 = _td(report, _sid("sev-snp"))["D3"]
    assert report.verified and d3.result == "pass"
    assert "memberd's serving leaf is not carried" in d3.detail


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda d: d.__setitem__("boundaries", ["isolated"]),
            "bundle.json's boundaries are not its sessions' (shared_vm)",
        ),
        (lambda d: d.__setitem__("members", []), "bundle.json's members are not the members"),
    ],
    ids=["boundaries", "members"],
)
def test_bundle_json_must_state_the_boundaries_and_members_it_carries(
    synthetic, change, reason
) -> None:
    members = _shared("tdx", synthetic)
    document = json.loads(members.pop("bundle.json"))
    change(document)
    report = _report(e3.finish(members, document))
    assert not report.verified and reason in report.line()


def test_a_member_none_of_the_tds_ran_in_is_refused(synthetic) -> None:
    members = _shared("tdx", synthetic)
    other = e3.uuid4("a member of another bundle")
    for path in [p for p in members if p.startswith(f"members/{e3.member_id('tdx')}/")]:
        members[path.replace(e3.member_id("tdx"), other)] = members[path]
    report = _report(e3.relist(members))
    assert not report.verified
    assert f"the bundle carries member {other}, which none of its TDs ran in" in report.line()


# ------------------------------------------------------------------ --details and --json


def test_details_print_the_cotenants_and_the_escape_sentence(capsys, tmp_path, synthetic) -> None:
    members = _shared("sev-snp", synthetic)
    sid = _sid("sev-snp")
    code, lines, _ = _cli(capsys, tmp_path, members, "--details")
    assert code == 0
    text = "\n".join(line.strip() for line in lines[1:])
    assert f"TD {sid}: {LABEL}" in text
    assert f"TD {sid}: {ESCAPE_SENTENCE.format(others=4)}" in text
    ids = e3.cotenants("sev-snp")
    assert (
        f"TD {sid}: co-tenant {ids['P']} (before its life; console, slot opened at seq 1, " in text
    )
    assert (
        f"TD {sid}: co-tenant {ids['Q']} (during its life; console, slot opened at seq 3, " in text
    )
    assert "closed at seq 4 teardown_failed" in text
    assert f"td:{sid} D4 pass (its VM's member evidence): " in text
    assert "N2D (AMD Milan) has no protected TSC" in text


# ------------------------------------------------------------------ run bundles (R6)


# R7 (client 0.4.5) on the shared run, whose model the recorded list does not mark TEE.
NOT_ATTESTED_TEE = "model calls: not attested (a Chutes model without confidential compute); "
SHARED_RUN_LABEL = (
    "Shared VM per trial; grader shared a VM with the agent, not for leaderboard claims"
)


def _run_report(name, synthetic, **options) -> verify.VerifyReport:
    return _report(e3.run_members(synthetic, name), allow_incomplete=True, **options)


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_run_verifies_and_its_line_says_the_grader_shared_a_vm_with_the_agent(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """A complete hosted run (GT-02, a model agent's patch transfer) whose agent and grader shared
    one VM of the trial's domain, on the caller's opt-in: R2 over J1-J12 and J14, R6 (J14 recomputed
    offline, the member's ledger included) passes, and the line names the run's boundary with
    "grader shared a VM with the agent, not for leaderboard claims"; ``--json`` states
    ``leaderboard_eligible: false``. Its spec binds no catalog statement, so R3 is accepted only
    with ``--allow-incomplete``, as for every golden run."""
    members = e3.shared_run_members(synthetic, tee_type=tee_type)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0, lines
    assert lines[0].startswith(
        f"verified: run run-gt-02 (environment vms, custom keys; {tee_type}; "
        f"{SHARED_RUN_LABEL}; client_nonce None): "
    ), lines[0]
    assert "; unverifiable, accepted by --allow-incomplete: R3; " in lines[0]
    # Its model is a Chutes model the recorded list does not mark TEE (``e3.PLAIN_MODEL``): J13
    # has a not_applicable row, so the line names J1-J14, and R7 says its calls are not attested
    # (client 0.4.5).
    assert lines[0].endswith(
        "runner chain complete to its signed close, no J1-J14 rule fails, evidence "
        "complete; model calls: not attested (a Chutes model without confidential compute); "
        "1 trials (signed by the runner: completed 1)"
    )
    report = _report(members, allow_incomplete=True)
    run_checks = {c.id: c for s, c in report.checks if s == "run"}
    assert {k: c.result for k, c in run_checks.items()} == {
        "R0": "pass",
        "R1": "pass",
        "R2": "pass",
        "R3": "unverifiable",
        "R4": "pass",
        "R6": "pass",
        "R7": "not_applicable",
    }
    assert run_checks["R6"].detail == (
        f"J14 recomputed offline: {SHARED_RUN_LABEL}; the runner TD is isolated, every agent and "
        "grader TD runs the spec's boundary, and every co-tenant of each is a TD of this run, of "
        "the same trial, named by the runner's dispositions"
    )
    document = report.to_json()
    assert document["leaderboard_eligible"] is False
    assert document["boundaries"] == ["isolated", "shared_vm"]
    roles = {}
    for sid, info in document["tds"].items():
        checks = _td(report, sid)
        assert all(
            c.result in ("pass", "service_asserted", "not_applicable") for c in checks.values()
        )
        if info["boundary"] == "shared_vm":
            roles[sid] = [c["role"] for c in info["cotenants"]]
            assert info["trust_domain"]["kind"] == "trial" and checks["D15"].result == "pass"
            assert "R6 (J14 rule 5) checks each" in checks["D15"].detail
        else:
            assert checks["D14"].result == "not_applicable"
    # The agent's co-tenant is the grader, and the grader's the agent.
    assert sorted(roles.values()) == [["agent"], ["grader"]]


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_run_without_the_opt_in_fails_j14_rule_1(synthetic, tee_type) -> None:
    """R13 and J14 rule 1: a model agent's trial scope without ``agent_grader_opt_in`` is not a
    boundary the API may run; the signed spec says so, and R6 fails."""
    report = _report(
        e3.shared_run_members(synthetic, opt_in=False, tee_type=tee_type), allow_incomplete=True
    )
    run_checks = {c.id: c for s, c in report.checks if s == "run"}
    assert (run_checks["R6"].result, report.verified) == ("fail", False)
    assert "failing rules: J14" in run_checks["R2"].detail


def _shared_sids(members: dict[str, bytes]) -> set[str]:
    """The run export's TDs in a Shared VM (their sessions say so)."""
    out = set()
    for path, data in members.items():
        parts = path.split("/")
        if len(parts) == 3 and parts[0] == "tds" and parts[2] == "session.json":
            session = json.loads(data)
            if (session.get("boundary") or {}).get("mode") == "shared_vm":
                out.add(parts[1])
    return out


def _collateral_gaps(flags: dict[str, Any]) -> set[str]:
    return {
        item["sandbox_id"]
        for item in flags.get("missing") or []
        if item.get("reason") == "collateral_not_captured"
    }


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_runs_tds_take_their_members_collateral(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """Client 0.4.1: a hosted run's TDs in a Shared VM have no quote and no ``tds/<id>/collateral/``
    of their own, as chutes-api exports them; the completeness flags take each one's collateral from
    its member (``members/<member_id>/collateral/``), in the client's own evaluation as in the API's
    statement. No TD is ``collateral_not_captured`` and the run's evidence is complete; client 0.4.0
    named every shared TD of the run."""
    members = e3.shared_run_members(synthetic, tee_type=tee_type)
    shared = _shared_sids(members)
    assert len(shared) == 2
    for sid in shared:
        assert not [p for p in members if p.startswith(f"tds/{sid}/collateral/")]
    assert [p for p in members if p.startswith("members/") and p.endswith("collateral.json")]
    report = _report(members, allow_incomplete=True)
    assert report.run is not None
    assert _collateral_gaps(report.run.evaluated_flags) == set()
    assert report.run.flags["missing"] == []
    assert report.run.flags["execution_evidence_complete"] is True
    assert all(t["execution_evidence_complete"] for t in report.run.flags["trials"].values())
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0 and f"evidence complete; {NOT_ATTESTED_TEE}1 trials" in lines[0], lines


@pytest.mark.parametrize("tee_type", TEES)
def test_a_member_without_collateral_still_leaves_its_tds_not_captured(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """The other side, from the client's own evaluation: an export whose member carries no
    collateral (its capture failed) names each of its TDs ``collateral_not_captured`` with its
    trial, even where ``bundle.json``'s ``missing`` (the API's statement) names none, and the
    run's evidence is incomplete; the isolated runner TD keeps its own collateral. An API
    statement more cautious than the evaluation (one that names the TDs, as chutes-api before
    0.4.1's fix did) still counts."""
    members = e3.shared_run_members(synthetic, tee_type=tee_type)
    shared = _shared_sids(members)
    for path in [p for p in members if p.startswith("members/") and "/collateral/" in p]:
        del members[path]
    members = e3.relist(members)
    assert json.loads(members["bundle.json"])["missing"] == []
    report = _report(members, allow_incomplete=True)
    assert report.run is not None
    assert _collateral_gaps(report.run.evaluated_flags) == shared
    assert _collateral_gaps(report.run.flags) == shared
    assert report.run.flags["execution_evidence_complete"] is False
    trials = {
        item["trial_id"]
        for item in report.run.evaluated_flags["missing"]
        if item["reason"] == "collateral_not_captured"
    }
    for trial_id in trials:
        assert report.run.flags["trials"][trial_id]["execution_evidence_complete"] is False
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0 and f"evidence incomplete; {NOT_ATTESTED_TEE}1 trials" in lines[0], lines
    # A statement naming the shared TDs (an export of an API before the fix) narrows a run whose
    # member's collateral is present: the more cautious one counts.
    stated = e3.shared_run_members(synthetic, tee_type=tee_type)
    document = json.loads(stated["bundle.json"])
    runner = document["terminal"]["runner_sandbox_id"]
    trial_of = {sid: json.loads(stated[f"tds/{sid}/session.json"])["trial_id"] for sid in shared}
    document["missing"] = [
        {
            "what": "collateral",
            "sandbox_id": sid,
            "call_id": None,
            "request_id": None,
            "trial_id": trial_of[sid],
            "reason": "collateral_not_captured",
        }
        for sid in sorted(shared)
    ]
    stated["bundle.json"] = ss.canonical(document)
    report = _report(stated, allow_incomplete=True)
    assert _collateral_gaps(report.run.evaluated_flags) == set()
    assert _collateral_gaps(report.run.flags) == shared and runner not in shared
    assert report.run.flags["execution_evidence_complete"] is False


@pytest.mark.parametrize(
    ("name", "tee_type", "label"),
    [
        ("pass_model_agent_trial_scope_opted_in", "tdx", SHARED_RUN_LABEL),
        ("pass_oracle_trial_scope_without_opt_in", "sev-snp", SHARED_RUN_LABEL),
        (
            "pass_oracle_run_scope_two_trials",
            "tdx",
            "Shared VM per run; grader shared a VM with the agent, not for leaderboard claims",
        ),
        ("pass_isolated", "tdx", "Isolated VM"),
        ("pass_cotenant_unadmitted_by_the_runner", "tdx", SHARED_RUN_LABEL),
    ],
)
def test_the_j14_run_views_recompute_as_r6_on_each_tee(synthetic, name, tee_type, label) -> None:
    """The J14 run views (J14-only vectors: their runner chains are not complete runs, so R2
    fails them): exported as bundle v3, R6 recomputes J14 from the export's bytes, the members'
    ledgers included, on each TEE; each shared TD's D14 binds it to its member's ledger and its
    D15 is closed by R6 (a trial or run domain)."""
    expected = e3.run_view(name)["expected"]["j14"]["result"]
    assert expected == "pass"
    report = _run_report(name, synthetic)
    r6 = next(c for s, c in report.checks if c.id == "R6")
    assert r6.result == "pass" and r6.detail.startswith(f"J14 recomputed offline: {label}; ")
    assert report.tee_types == [tee_type]
    assert report.to_json()["leaderboard_eligible"] is (label == "Isolated VM")
    for sid, info in report.to_json()["tds"].items():
        checks = _td(report, sid)
        if info["boundary"] == "shared_vm":
            assert checks["D3"].result == "pass", (sid, checks["D3"].detail)
            assert checks["D14"].result == "pass", (sid, checks["D14"].detail)
            assert checks["D15"].result == "pass", (sid, checks["D15"].detail)
            assert "R6 (J14 rule 5) checks each" in checks["D15"].detail
        else:
            assert checks["D14"].result == "not_applicable"


@pytest.mark.parametrize(
    "name",
    ["fail_predecessor_of_another_trial", "fail_cotenant_of_another_run", "fail_runner_td_v3"],
)
def test_a_run_whose_j14_fails_fails_r6_and_is_not_verified(synthetic, name) -> None:
    """J14 rule 5: a co-tenant of another trial (a predecessor included) or of another run fails
    J14, and so R6; rule 2: a runner TD on session v3 under run spec v3 fails it too."""
    report = _run_report(name, synthetic)
    r6 = next(c for s, c in report.checks if c.id == "R6")
    assert (r6.result, report.verified) == ("fail", False), r6.detail
    assert r6.detail.startswith("J14 fails (first at ")
    r2 = next(c for s, c in report.checks if c.id == "R2")
    assert r2.result == "fail" and "J14" in r2.detail


@pytest.mark.parametrize(
    ("name", "tee_type"),
    [("unproven_no_cotenancy_record", "tdx"), ("unproven_ledger_head_null", "sev-snp")],
)
def test_an_unproven_j14_leaves_r6_unverifiable(synthetic, name, tee_type) -> None:
    """J14 never passes on missing evidence: a shared TD whose stop was not recorded leaves J14
    unproven, so R6 is unverifiable (its gap named), never a pass."""
    members = e3.run_members(synthetic, name)
    report = _report(members)
    r6 = next(c for s, c in report.checks if c.id == "R6")
    assert (r6.result, report.verified) == ("unverifiable", False), r6.detail
    assert "J14 is unproven" in r6.detail and "stop_not_recorded" in r6.detail
    assert report.tee_types == [tee_type]


def test_a_tampered_member_ledger_in_a_run_fails_d14_and_r6(synthetic) -> None:
    name = "pass_model_agent_trial_scope_opted_in"
    view = e3.run_view(name)["view"]
    (mid,) = view["members"]

    def tamper(out: dict[str, bytes]) -> None:
        path = f"members/{mid}/ledger.jsonl"
        lines = out[path].splitlines(keepends=True)
        entry = json.loads(lines[1])
        entry["record"]["data"]["image_manifest_digest"] = "sha256:" + "1" * 64
        lines[1] = ss.canonical(entry) + b"\n"
        out[path] = b"".join(lines)

    report = _report(e3.run_members(synthetic, name, edit=tamper), allow_incomplete=True)
    failing = {(s.split(":")[0], c.id) for s, c in report.checks if c.result == "fail"}
    assert ("td", "D14") in failing and ("run", "R6") in failing
    assert not report.verified


def test_a_run_spec_before_v3_has_r6_not_applicable(synthetic) -> None:
    report = _report(e2.run_members(synthetic), allow_incomplete=True)
    r6 = next(c for s, c in report.checks if c.id == "R6")
    assert (r6.result, report.verified) == ("not_applicable", True)
    assert report.to_json()["leaderboard_eligible"] is True
    assert report.to_json()["run_boundary"] == {"mode": "isolated"}
    assert verify.run_boundary_details(report.run.spec) == (
        f"run boundary: Isolated VM (a run spec before v3); agent {report.run.spec['agent']}"
    )


@pytest.mark.parametrize("j14", [None, "not_applicable"], ids=["no-row", "not-applicable"])
def test_a_run_spec_v3_without_an_applicable_j14_fails_r6(monkeypatch, synthetic, j14) -> None:
    """R6 is ``not_applicable`` only for a run spec of v1's or v2's shape, which signs no
    boundary. A run spec of v3's shape (the synthetic shared run's v9) whose cross-check has no J14
    row (or one that is not applicable) fails R6, never passes it."""
    members = e3.shared_run_members(synthetic)
    rule = ev.VerifiedRun.rule

    def without_j14(self, rule_id: str, trial_id: str | None = None) -> str | None:
        return j14 if rule_id == "J14" else rule(self, rule_id, trial_id)

    monkeypatch.setattr(ev.VerifiedRun, "rule", without_j14)
    report = _report(members, allow_incomplete=True)
    r6 = next(c for s, c in report.checks if c.id == "R6")
    assert (r6.result, report.verified) == ("fail", False), r6.detail
    assert r6.detail.startswith(f"run spec {ss.RUN_SPEC_SCHEMA_V9} signs a boundary, but ")


@pytest.mark.parametrize(
    ("name", "opt_in"),
    [("shared", True), ("pass_oracle_trial_scope_without_opt_in", False)],
)
def test_json_and_details_show_the_signed_run_boundary_and_the_agent(
    capsys, tmp_path, synthetic, name, opt_in
) -> None:
    """The evidence shows whether the caller opted in to the grader sharing a VM
    with the agent. ``--json`` gives the run spec's signed ``run_boundary`` and its ``agent``,
    and ``--details`` names both, so an oracle run and an opted-in model run read apart."""
    members = (
        e3.shared_run_members(synthetic) if name == "shared" else e3.run_members(synthetic, name)
    )
    report = _report(members, allow_incomplete=True)
    spec = report.run.spec
    assert spec["boundary"]["agent_grader_opt_in"] is opt_in
    document = report.to_json()
    assert document["run_boundary"] == spec["boundary"]
    assert document["agent"] == spec["agent"]
    if name != "shared":
        assert spec["agent"] == "oracle"
    consent = (
        "the caller opted in to the grader sharing a VM with the agent (agent_grader_opt_in true)"
        if opt_in
        else "no opt-in for the grader to share a VM with the agent (agent_grader_opt_in false)"
    )
    expected = (
        f"run boundary: Shared VM per {spec['boundary']['scope']}, slot class "
        f"{spec['boundary']['slot_class']} (signed by the run spec); agent {spec['agent']}; "
        f"{consent}"
    )
    _code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--details")
    assert expected in [line.strip() for line in lines[1:]]


# ------------------------------------------------------------------ client 0.4.3: the declared mode


def _pin_set_document(members: dict[str, bytes]) -> dict:
    return json.loads(members["pins/pin-set.json"])


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_pin_declares_its_releases_mode_and_an_isolated_pin_none(
    synthetic, tee_type
) -> None:
    """Client 0.4.3: the pin set reads as chutes-api's ``pins.parse``: a shared
    shape's pin carries ``lower_layers`` (one of the two modes), an isolated pin none."""
    from chutes_sandboxes.trust import releases

    members = _shared(tee_type, synthetic)
    document = _pin_set_document(members)
    (release,) = [r for r in document["releases"] if r["tee_type"] == tee_type]
    shared = [p for p in release["pins"] if p["machine_type"] in e3.SHARED_MACHINES.values()]
    isolated = [p for p in release["pins"] if p not in shared]
    assert [p["lower_layers"] for p in shared] == ["idmapped_shared"]
    assert all("lower_layers" not in p for p in isolated)
    assert releases.parse_pin_set(members["pins/pin-set.json"])

    def refused(change) -> None:
        bad = copy.deepcopy(document)
        (target,) = [r for r in bad["releases"] if r["tee_type"] == tee_type]
        change(target["pins"])
        with pytest.raises(releases.PinSetError):
            releases.parse_pin_set(json.dumps(bad).encode())

    shared_index = release["pins"].index(shared[0])
    refused(lambda pins: pins[shared_index].pop("lower_layers"))
    for value in (None, "idmapped", "IDMAPPED_SHARED", 1):
        refused(lambda pins, value=value: pins[shared_index].update(lower_layers=value))
    if isolated:
        isolated_index = release["pins"].index(isolated[0])
        refused(lambda pins: pins[isolated_index].update(lower_layers="per_slot_copy"))


@pytest.mark.parametrize("tee_type", TEES)
def test_a_shared_pin_whose_mode_is_not_its_signed_provenances_fails_d10(
    synthetic, tee_type
) -> None:
    """The release provenance signs the build's lower-layer mode (``sandbox_lower_layers``); a
    shared pin declaring another mode is not that provenance's pin: D10 fails for the member."""

    def other_mode(pin: dict) -> None:
        if "lower_layers" in pin:
            pin["lower_layers"] = "per_slot_copy"

    members = _shared(tee_type, synthetic, edit_pin=other_mode)
    report = _report(e3.relist(members), allow_incomplete=True)
    checks = _td(report, _sid(tee_type))
    assert checks["D10"].result == "fail", checks["D10"].detail
    assert "lower_layers differs from the signed sandbox_lower_layers mode" in (
        checks["D10"].detail
    )


# ----------------------------------------------- online grading over a whole run (client 0.5.1)

# GT-02 whose spec binds a signed served list and whose grader plan is its task's grading network's
# (``tests/fakes/online_grading.py``).
ONLINE = og.ONLINE
ONLINE_TEXT = og.ONLINE_TEXT
REASON = og.REASON
CANDIDATE_SHA = og.CANDIDATE_SHA
_network = og.network
_label = og.label
_signed_list = og.signed_list
_grader_session = og.grader_session


def _online_run(synthetic, tee_type: str, **options: Any) -> dict[str, bytes]:
    return og.online_run_members(synthetic, tee_type, **options)


@pytest.mark.parametrize("tee_type", TEES)
def test_an_online_grading_run_verifies_and_every_output_labels_its_trial(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """The grader TD ran exactly the grading network the signed list gives its task: the run
    verifies with no unverifiable check (R3 passes over the bound list), the line and the trial's
    ``--details`` line say "online grading: <host:ports, ...>", and ``--json`` gives the trial's
    ``grading_network``."""
    from chutes_sandboxes import plans

    members = _online_run(synthetic, tee_type, entry=ONLINE, plan=ONLINE)
    grader = _grader_session(members)
    assert grader["egress"]["plan"] == plans.grader_plan({plans.GRADING_NETWORK: _network(ONLINE)})
    report = _report(members)
    assert report.verified, report.problems()
    run_checks = {c.id: c for s, c in report.checks if s == "run"}
    assert {k: c.result for k, c in run_checks.items()} == {
        "R0": "pass",
        "R1": "pass",
        "R2": "pass",
        "R3": "pass",
        "R4": "pass",
        "R6": "pass",
        "R7": "not_applicable",
    }
    assert run_checks["R3"].detail.endswith(
        f"with the images the spec pins, and the grader plan their entries give ({ONLINE_TEXT})"
    )
    assert report.line().endswith(
        f"; {NOT_ATTESTED_TEE}{ONLINE_TEXT}; 1 trials (signed by the runner: completed 1)"
    )
    assert report.to_json()["grading_network"] == {"t1": _label(ONLINE)}
    code, lines, _ = _cli(capsys, tmp_path, members, "--details")
    assert code == 0 and ONLINE_TEXT in lines[0], lines
    (trial,) = [line for line in lines if line.strip().startswith("trial t1: ")]
    assert trial.endswith(f"; {ONLINE_TEXT}"), trial
    code, lines, _ = _cli(capsys, tmp_path, members, "--json")
    assert code == 0 and json.loads("\n".join(lines))["grading_network"] == {"t1": _label(ONLINE)}


@pytest.mark.parametrize("tee_type", TEES)
def test_an_offline_run_whose_spec_binds_its_list_verifies_with_no_label(
    synthetic, tee_type
) -> None:
    """The offline form with the catalog bound: the ``none`` plan, an entry without a grading
    network; R3's detail and the line are as before, and the trial's label is null."""
    report = _report(_online_run(synthetic, tee_type, entry=None, plan=None))
    assert report.verified, report.problems()
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.detail.endswith("which lists every trial's task with the images the spec pins")
    assert "online grading" not in report.line()
    assert report.line().endswith(
        f"; {NOT_ATTESTED_TEE}1 trials (signed by the runner: completed 1)"
    )
    assert report.to_json()["grading_network"] == {"t1": None}


@pytest.mark.parametrize(
    ("entry", "plan"),
    [(None, ONLINE), (ONLINE, None), (ONLINE, ONLINE[1:]), (ONLINE[:1], ONLINE)],
    ids=["unsigned-network", "network-dropped", "network-narrowed", "network-widened"],
)
def test_a_grader_plan_the_signed_list_does_not_give_its_task_is_refused(
    capsys, tmp_path, synthetic, entry, plan
) -> None:
    """The run's records are consistent (the grader TD ran the spec's plan, J5 holds) but the
    signed list gives the task another grader plan: R3 fails, naming the task and
    ``grader_plan_mismatch``; ``--allow-incomplete`` does not accept it."""
    members = _online_run(synthetic, "tdx", entry=entry, plan=plan)
    report = _report(members, allow_incomplete=True)
    assert not report.verified
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "fail" and verify.GRADER_PLAN_MISMATCH in r3.detail, r3
    assert "trial task astropy__astropy-12907 has a grader plan the spec signs" in r3.detail
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 1 and lines[0].startswith("not verified: run run-gt-02 ")
    assert verify.GRADER_PLAN_MISMATCH in lines[0]


def test_a_grader_plan_edited_in_the_export_is_refused(synthetic) -> None:
    """A tamperer who rewrites the exported spec's grader plan (to the ``none`` plan, so the run
    reads offline) and relists the export: the spec is no longer the one the runner session
    binds, and the run is not verified; the same edit of the grader TD's signed session fails
    its signature."""
    from chutes_sandboxes import plans

    members = _online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE)
    spec = json.loads(members["request/spec.json"])
    spec["egress"]["plans"]["grader"] = plans.grader_plan({})
    edited = dict(members, **{"request/spec.json": json.dumps(spec).encode()})
    report = _report(e3.relist(edited), allow_incomplete=True)
    assert not report.verified
    grader = _grader_session(members)
    path = next(
        p for p, d in members.items() if p.endswith("/session.json") and json.loads(d) == grader
    )
    grader["egress"]["plan"] = plans.grader_plan({})
    edited = dict(members, **{path: json.dumps(grader).encode()})
    report = _report(e3.relist(edited), allow_incomplete=True)
    assert not report.verified
    sid = path.split("/")[1]
    assert _td(report, sid)["D1"].result == "fail"


@pytest.mark.parametrize(
    ("entry", "excluded"),
    [
        (None, None),
        (ONLINE[:1], None),
        (None, "grading_needs_network"),
        (None, "oracle_failed"),
    ],
    ids=["listed-offline", "listed-other-network", "excluded-no-hosts", "excluded-other-reason"],
)
def test_an_oracle_runs_grader_plan_the_signed_list_does_not_give_fails_r3(
    synthetic, entry, excluded
) -> None:
    """An oracle run (planned from a candidate catalog) takes its grader plan from the signed list
    as a model run does, so a plan the list does not give the task fails R3, also with
    --allow-incomplete (no longer unverifiable): a task the list gives no hosts has the ``none``
    plan, whatever the request asked."""
    members = _online_run(
        synthetic, "tdx", entry=entry, plan=ONLINE, candidate=True, excluded=excluded
    )
    report = _report(members, allow_incomplete=True)
    assert not report.verified
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "fail" and verify.GRADER_PLAN_MISMATCH in r3.detail, r3
    assert "trial task astropy__astropy-12907 has a grader plan the spec signs" in r3.detail


def test_an_oracle_run_of_a_listed_task_takes_the_signed_entrys_plan(synthetic) -> None:
    """The listed task's signed hosts, or the ``none`` plan for a listed offline task: R3 passes
    and the trial is labelled with the verified entry's reason (null offline)."""
    listed = _report(_online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE, candidate=True))
    assert listed.verified, listed.problems()
    assert listed.to_json()["grading_network"] == {"t1": _label(ONLINE)}
    offline = _report(_online_run(synthetic, "tdx", entry=None, plan=None, candidate=True))
    assert offline.verified, offline.problems()
    assert offline.to_json()["grading_network"] == {"t1": None}


def test_an_oracle_run_of_an_excluded_grading_needs_network_task_gets_the_signed_hosts(
    synthetic,
) -> None:
    """A re-admission oracle run of a task the list excludes with the reason
    grading_needs_network grades online with the hosts that excluded entry signs. R3 does not
    fail the plan; the task is not listed, so its images are only the candidate's and R3 is
    unverifiable for that alone (named); with --allow-incomplete the run verifies and its label
    takes the signed excluded entry's reason."""
    members = _online_run(
        synthetic,
        "tdx",
        entry=ONLINE,
        plan=ONLINE,
        candidate=True,
        excluded="grading_needs_network",
    )
    report = _report(members)
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "unverifiable", r3
    assert verify.GRADER_PLAN_MISMATCH not in r3.detail
    assert "trial task astropy__astropy-12907 is not in the signed set" in r3.detail
    accepted = _report(members, allow_incomplete=True)
    assert accepted.verified, accepted.problems()
    assert accepted.to_json()["grading_network"] == {"t1": _label(ONLINE)}
    assert ONLINE_TEXT in accepted.line()
    # The same excluded entry with the none plan: the signed hosts were not the ones it ran.
    offline = _online_run(
        synthetic, "tdx", entry=ONLINE, plan=None, candidate=True, excluded="grading_needs_network"
    )
    r3 = next(c for s, c in _report(offline).checks if s == "run" and c.id == "R3")
    assert r3.result == "fail" and verify.GRADER_PLAN_MISMATCH in r3.detail, r3


def test_an_excluded_entry_of_another_reason_with_hosts_fails_r3(synthetic) -> None:
    """Defence in depth: only a grading_needs_network excluded entry carries hosts; a signed list
    whose excluded entry of another reason carries them fails R3 by the list's own rules (and its
    hosts give no plan)."""
    members = _online_run(
        synthetic, "tdx", entry=ONLINE, plan=ONLINE, candidate=True, excluded="oracle_failed"
    )
    r3 = next(c for s, c in _report(members).checks if s == "run" and c.id == "R3")
    assert r3.result == "fail" and "only with the reason grading_needs_network" in r3.detail, r3


# ------------------------------------------------ a task's storage class over a whole run

UNSET = og.UNSET
R3_CASES = {
    # (the signed entry's class, the spec's, R3's result, what its detail holds)
    "neither": (UNSET, UNSET, "pass", None),
    "both": ("scratch", "scratch", "pass", "the storage class their entries give (scratch: "),
    "unsigned": (UNSET, "scratch", "fail", "storage_class_mismatch"),
    "dropped": ("scratch", UNSET, "fail", "storage_class_mismatch"),
    "unknown-in-the-spec": (UNSET, "disk", "fail", "storage_class_mismatch"),
    "null-in-the-spec": (UNSET, None, "fail", "storage_class_mismatch"),
    "unknown-in-the-list": ("disk", "disk", "fail", "the list's rules refuse"),
    "null-in-the-list": (None, UNSET, "fail", "the list's rules refuse"),
}


@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
@pytest.mark.parametrize("name", R3_CASES)
def test_r3_holds_the_specs_storage_class_to_the_signed_entrys(synthetic, name, candidate) -> None:
    """Model and oracle runs alike: the class is the signed list's, never a request's or the
    candidate's."""
    signed, ran, result, needle = R3_CASES[name]
    members = _online_run(
        synthetic,
        "tdx",
        entry=None,
        plan=None,
        storage=signed,
        ran_storage=ran,
        candidate=candidate,
    )
    report = _report(members, allow_incomplete=True)
    (r3,) = [c for s, c in report.checks if s == "run" and c.id == "R3"]
    assert r3.result == result, r3
    assert report.verified is (result == "pass"), report.problems()
    if needle is None:
        assert "storage class" not in r3.detail
    else:
        assert needle in r3.detail and "astropy__astropy-12907" in r3.detail


@pytest.mark.parametrize("value", [None, "disk"])
def test_a_shared_run_whose_spec_names_an_unknown_class_fails_j5(synthetic, value) -> None:
    """A shared VM's TDs take their slot's storage, so the class changes nothing there; a null or
    unknown one fails J5 all the same, as the runner's pre-use check (``test_runner_binding``)
    and R3 (above) refuse it."""

    def edit(spec: dict) -> None:
        for task in spec["tasks"]:
            task["storage_class"] = value

    honest = _report(e3.shared_run_members(synthetic), allow_incomplete=True)
    assert honest.verified, honest.problems()
    members = e3.shared_run_members(synthetic, spec_edit=edit)
    report = _report(members, allow_incomplete=True)
    assert not report.verified and report.run is not None
    failed = {r["id"] for r in report.run.report["rules"] if r["result"] == "fail"}
    assert "J5" in failed, failed


def test_r3_reads_an_excluded_entrys_storage_class(synthetic) -> None:
    """A re-admission oracle run of an excluded task uses the storage its excluded entry signs,
    whatever the reason: only the images leave R3 unverifiable, and with --allow-incomplete the run
    verifies; the same entry with another class in the spec fails R3."""
    options = {"entry": None, "plan": None, "candidate": True, "excluded": "sandbox_restriction"}
    members = _online_run(synthetic, "tdx", storage="scratch", ran_storage="scratch", **options)
    (r3,) = [c for s, c in _report(members).checks if s == "run" and c.id == "R3"]
    assert r3.result == "unverifiable" and "storage class" not in r3.detail, r3
    assert _report(members, allow_incomplete=True).verified
    members = _online_run(synthetic, "tdx", storage="scratch", **options)
    report = _report(members, allow_incomplete=True)
    (r3,) = [c for s, c in report.checks if s == "run" and c.id == "R3"]
    assert r3.result == "fail" and verify.STORAGE_CLASS_MISMATCH in r3.detail, r3
    assert not report.verified


def test_the_new_source_serving_hosts_leave_a_run_out_of_the_leaderboard(synthetic) -> None:
    """The five online-graded swebench-verified tasks' hosts: sphinx-10435's keep a trial's label
    eligible, the other four's name their project's documentation site and do not."""
    for hosts, eligible in (
        ([("www.google.com", [443]), ("www.python.org", [443])], True),
        ([("matplotlib.org", [443])], False),
        (
            [("www.google.com", [443]), ("www.sphinx-doc.org", [80, 443]), ("www.w3.org", [443])],
            False,
        ),
    ):
        rules = [{"host": host, "ports": ports} for host, ports in hosts]
        report = _report(_online_run(synthetic, "tdx", entry=rules, plan=rules))
        assert report.verified, report.problems()
        label = report.to_json()["grading_network"]["t1"]
        assert label == _label(rules) and label["leaderboard_eligible"] is eligible
        assert ("not leaderboard-eligible" in report.line()) is not eligible


SOURCE = [
    {"host": "httpbin.org", "ports": [443]},
    {"host": "raw.githubusercontent.com", "ports": [443]},
]
SOURCE_TEXT = (
    "online grading, not leaderboard-eligible (a grading host can serve the project's own later "
    "source): httpbin.org:443, raw.githubusercontent.com:443"
)


@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
def test_a_run_graded_through_a_source_serving_host_verifies_but_is_not_leaderboard_eligible(
    capsys, tmp_path, synthetic, candidate
) -> None:
    """A source-serving task: the run verifies with its signed hosts and is labelled,
    but its trial's label is not leaderboard-eligible and the text says why; the exported spec's
    grader plan alone makes the run ineligible (GT-02 converted is a shared_vm run, ineligible by
    its boundary too: the same spec isolated is still not eligible), while the same run graded
    through other hosts is ineligible by its boundary only."""
    members = _online_run(synthetic, "tdx", entry=SOURCE, plan=SOURCE, candidate=candidate)
    report = _report(members)
    assert report.verified, report.problems()
    document = report.to_json()
    assert document["grading_network"] == {"t1": _label(SOURCE)}
    assert document["grading_network"]["t1"]["leaderboard_eligible"] is False
    assert document["grading_network"]["t1"]["ineligible_reason"] == "grading_host_can_serve_source"
    assert document["leaderboard_eligible"] is False
    spec = json.loads(members["request/spec.json"])
    assert verify.grading_ineligible_reason(spec) == "grading_host_can_serve_source"
    isolated = {**spec, "boundary": {"mode": "isolated"}}
    assert verify.boundary_leaderboard_eligible(isolated) is True
    assert verify.leaderboard_eligible(isolated) is False
    assert f"{SOURCE_TEXT}; " in report.line()
    code, lines, _ = _cli(capsys, tmp_path, members, "--details")
    assert code == 0 and SOURCE_TEXT in lines[0], lines
    (trial,) = [line for line in lines if line.strip().startswith("trial t1: ")]
    assert trial.endswith(f"; {SOURCE_TEXT}"), trial
    members = _online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE, candidate=candidate)
    online = _report(members)
    assert online.to_json()["grading_network"]["t1"]["leaderboard_eligible"] is True
    spec = json.loads(members["request/spec.json"])
    assert verify.grading_ineligible_reason(spec) is None
    assert verify.leaderboard_eligible({**spec, "boundary": {"mode": "isolated"}}) is True
    assert "not leaderboard-eligible" not in online.line()


class _RunWithSpec:
    """A verified run read under another spec (``spec``): no synthetic export holds a hosted
    OpenShell variant run, so the report's eligibility, labels and lines are read over a verified
    run's evidence with the spec a variant run signs."""

    def __init__(self, run: Any, spec: dict[str, Any]) -> None:
        self._run, self._spec = run, spec

    def __getattr__(self, name: str) -> Any:
        return getattr(self._run, name)

    @property
    def spec(self) -> dict[str, Any]:
        return self._spec


def test_an_openshell_variant_runs_report_is_not_leaderboard_eligible_and_says_why(
    synthetic,
) -> None:
    """As verify-batch's B7 reads it: the report of an OpenShell variant run (v4's shape, run spec
    v7, isolated) has ``leaderboard_eligible: false``, its line says the run is kept on its own
    board, and its trial's label is not eligible with the reason ``sandbox_variant``; the same run
    under a standard isolated spec is eligible."""
    members = _online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE)
    report = _report(members)
    assert report.verified, report.problems()
    run = report.run
    standard = {**run.spec, "boundary": {"mode": "isolated"}}
    report.run = _RunWithSpec(run, standard)
    assert report.to_json()["leaderboard_eligible"] is True
    assert report.to_json()["grading_network"]["t1"]["ineligible_reason"] is None
    assert verify.VARIANT_RUN_TEXT not in report.line()
    variant = {**standard, "schema": verify.ss.RUN_SPEC_SCHEMA_V7, "sandbox_variant": "openshell"}
    report.run = _RunWithSpec(run, variant)
    document = report.to_json()
    assert document["leaderboard_eligible"] is False
    label = document["grading_network"]["t1"]
    assert (label["leaderboard_eligible"], label["ineligible_reason"]) == (False, "sandbox_variant")
    assert document["run_boundary"] == {"mode": "isolated"}
    assert (
        "; Isolated VM; OpenShell variant run, kept on its own board, not for leaderboard claims; "
        in report.line()
    ), report.line()
    (trial,) = [
        line
        for line in verify._run_details(report.run, report.signed_entries)
        if line.startswith("trial t1: ")
    ]
    assert trial.endswith(
        "; online grading, not leaderboard-eligible (an OpenShell variant run): "
        "httpbin.org:80/443, www.google.com:443"
    ), trial


# The label's provenance, a malformed list, J5.


def _tampered(members: dict[str, bytes]) -> dict[str, bytes]:
    """``catalog/sets.json`` with the entry's label and reason rewritten and a key added, the
    hosts left equal, ``bundle.json`` relisted."""
    document = json.loads(members["catalog/sets.json"])
    network = document["sets"][0]["tasks"][0]["grading_network"]
    network.update(label="offline_grading", reason="TAMPERED: offline, no network used", extra="x")
    edited = dict(
        members, **{"catalog/sets.json": (json.dumps(document, indent=2) + "\n").encode()}
    )
    return e3.relist(edited)


@pytest.mark.parametrize("candidate", [True, False], ids=["candidate", "model"])
def test_a_label_never_takes_text_from_a_list_r3_did_not_verify(synthetic, candidate) -> None:
    """With no catalog key R3 is unverifiable and --allow-incomplete accepts the run; the
    label is built from known fields only (the constant, the spec plan's hosts and digest) and its
    reason is null: nothing of the unverified catalog/sets.json reaches it. An oracle run's list
    tampered (label, reason, an extra key) verifies so; a model run's spec binds the list's bytes,
    so its tampered list fails R3, its untampered one is unverifiable without the key, and its
    label's reason is null either way. Under the key the tampered list fails R3, reason null."""
    import dataclasses

    keyless = dataclasses.replace(e2.keys().trust("vms"), catalog_keys=())
    members = _online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE, candidate=candidate)
    tampered = _tampered(members)
    report = _report(tampered if candidate else members, trust=keyless, allow_incomplete=True)
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "unverifiable" and report.verified, report.problems()
    assert report.signed_entries is None
    assert report.to_json()["grading_network"] == {"t1": _label(ONLINE, reason=None)}
    for trust in (keyless, e2.keys().trust("vms")):
        refused = _report(tampered, trust=trust, allow_incomplete=True)
        r3 = next(c for s, c in refused.checks if s == "run" and c.id == "R3")
        if candidate and trust is keyless:
            continue  # the case above
        assert r3.result == "fail" and not refused.verified, r3
        assert refused.to_json()["grading_network"] == {"t1": _label(ONLINE, reason=None)}
    # The untampered list under the key: the verified entry's reason.
    assert _report(members).to_json()["grading_network"] == {"t1": _label(ONLINE)}


@pytest.mark.parametrize(
    "document",
    [
        {**og.LIST_HEAD, "sets": 1},
        {**og.LIST_HEAD, "sets": [{"set_id": "swe_bench_verified", "tasks": 7}]},
    ],
    ids=["sets-not-a-list", "tasks-not-a-list"],
)
def test_a_malformed_task_list_leaves_the_report_and_the_details_whole(
    tmp_path, synthetic, document
) -> None:
    """An exported catalog/sets.json whose sets or tasks are no list (relisted; the
    catalog statement can sign no such list: its digest fields need them) gives a not-verified run
    with its full report and its details lines."""
    members = _online_run(synthetic, "tdx", entry=ONLINE, plan=ONLINE)
    task_list = (json.dumps(document) + "\n").encode()
    report = _report(
        e3.relist(dict(members, **{"catalog/sets.json": task_list})), allow_incomplete=True
    )
    assert not report.verified
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "fail", r3
    assert report.to_json()["grading_network"] == {"t1": _label(ONLINE, reason=None)}
    assert any(line.startswith("trial t1: ") for line in verify.details(report, tmp_path))


def test_a_grader_td_that_ran_another_plan_than_the_spec_fails_j5(synthetic) -> None:
    """The binding online grading rests on: the spec and its signed list are offline (R3 passes),
    but the grader TD's validly signed session ran the online plan (the runner's create and bound
    records name it): J5 fails, so R2 fails and the run is not verified."""
    members = _online_run(synthetic, "tdx", entry=None, plan=None, grader_ran=ONLINE)
    assert _grader_session(members)["egress"]["plan"] == og.plan_of(ONLINE)
    report = _report(members, allow_incomplete=True)
    checks = {c.id: c for s, c in report.checks if s == "run"}
    assert checks["R3"].result == "pass", checks["R3"]
    assert checks["R2"].result == "fail" and "J5" in checks["R2"].detail, checks["R2"]
    assert not report.verified


def test_a_signed_entry_whose_grading_network_the_lists_rules_refuse_fails_r3(synthetic) -> None:
    """A signed entry outside the field's rules (here a ``*.suffix`` host) giving exactly
    the spec's plan fails R3, whatever the digests say."""
    bad = [{"host": "*.example.com", "ports": [443]}]
    members = _online_run(synthetic, "tdx", entry=_network(bad), plan=bad)
    report = _report(members, allow_incomplete=True)
    r3 = next(c for s, c in report.checks if s == "run" and c.id == "R3")
    assert r3.result == "fail" and "the list's rules refuse" in r3.detail, r3
    assert not report.verified


# ------------------------------------------------------------------ a container that exited


@pytest.mark.parametrize("tee_type", TEES)
@pytest.mark.parametrize("reason", ["container_exited", "monitor_lost"])
def test_a_chain_closed_by_its_container_exiting_verifies_and_d12_names_the_reason(
    capsys, tmp_path, synthetic, tee_type, reason
) -> None:
    """Shared module revision 4: sandboxd closes a v4 sandbox whose container's main process ended
    by itself ``container_exited`` (``self:<id>``, after a completed begin). Client 0.5.1 reads the
    chain with that revision of the shared module: verified, D12 complete to the signed close and
    naming the reason, exactly as for ``monitor_lost``. A client before 0.5.1 refuses the
    ``container_exited`` chain (``schema``): not verified, exit 1."""
    members = e3.isolated_members(tee_type, synthetic, template=e3.self_closed(tee_type, reason))
    sid = json.loads(members["bundle.json"])["sandbox_id"]
    report = _report(members)
    assert report.verified, report.line()
    d12 = _td(report, sid)["D12"]
    assert d12.result == "pass"
    assert d12.detail.endswith(f"complete to the signed close ({reason})")
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err, lines) == (0, "", [report.line()])


# ------------------------------------------------------------- a pin set listing the variant


def _pin_set_with_the_tdx_variant(monkeypatch) -> None:
    """Every export the fakes write from here carries pin set v10's form: beside each TEE's
    standard release, the TDX OpenShell variant's (``sandbox_variant: openshell``, its own release
    id and image, one pin of the isolated shape under its own measurement name), with its own
    provenance and statement; every release's statement re-signed over that pin set."""
    from chutes_sandboxes.trust import roots

    original = e3.release_members

    def release_members(out, sessions, *, environment, **kwargs):
        original(out, sessions, environment=environment, **kwargs)
        document = json.loads(out["pins/pin-set.json"])
        tdx = next(r for r in document["releases"] if r["tee_type"] == "tdx")
        isolated = next(
            (p for p in tdx["pins"] if p["machine_type"] == "c3-standard-4"), tdx["pins"][0]
        )
        pin = {
            **copy.deepcopy(isolated),
            "machine_type": "c3-standard-4",
            "measurement_name": "cpu-gcp-tdx-openshell-4vcpu",
        }
        for key in ("lower_layers", "oci_runtimes"):
            pin.pop(key, None)
        image = e2.sha256(b"image tdx openshell")
        payload = e2.provenance_bytes(
            "tdx", [e2.provenance_row(pin, rtmr0=e2.tdx_firmware()[2])], image
        )
        variant = {
            "tee_type": "tdx",
            "release_id": "tdx-openshell-release",
            "image_sha256": image,
            "provenance_sha256": e2.sha256(payload),
            "pins": [pin],
            "sandbox_variant": "openshell",
        }
        entries = document["releases"] + [variant]
        pin_set = e2.pin_set_bytes(entries, roots.RELEASE_CHANNELS[environment])
        out["pins/pin-set.json"] = pin_set
        prefix = f"release/{variant['release_id']}/"
        out[prefix + "provenance.json"] = payload
        out[prefix + "provenance.sig"] = e2.cosign(payload, e2.keys().provenance)
        for entry in entries:
            out[f"release/{entry['release_id']}/statement.json"] = e2.canonical(
                e2.release_statement(pin_set=pin_set, release=entry, environment=environment)
            )
        return pin_set

    monkeypatch.setattr(e3, "release_members", release_members)


@pytest.mark.parametrize("tee_type", ["tdx"])
def test_an_online_grading_run_under_a_pin_set_listing_the_variant_verifies_as_before(
    synthetic, monkeypatch, tee_type
) -> None:
    """Client 0.5.1 reads pin set v10's form, the TDX OpenShell variant release listed beside the
    standard ones, so a standard run's export under it verifies exactly as before: D8, D10 and D11
    take each TD's own standard release, and the online-grading checks are unchanged (R3 over the
    bound list with the grader plan its entry gives, the label). An earlier client refused that pin
    set ("one or two releases"): every export built under v10 failed."""
    from chutes_sandboxes.trust import releases

    plain = _report(_online_run(synthetic, tee_type, entry=ONLINE, plan=ONLINE))
    _pin_set_with_the_tdx_variant(monkeypatch)
    members = _online_run(synthetic, tee_type, entry=ONLINE, plan=ONLINE)
    listed = releases.parse_pin_set(members["pins/pin-set.json"])
    assert listed.release_of("tdx", "openshell") is not None
    report = _report(members)
    assert report.verified, report.problems()
    run_checks = {c.id: (c.result, c.detail) for s, c in report.checks if s == "run"}
    before = {c.id: (c.result, c.detail) for s, c in plain.checks if s == "run"}
    # R1 counts the variant release's three members (provenance, signature, statement) too.
    assert run_checks.pop("R1") == ("pass", before.pop("R1")[1].replace("56 members", "59 members"))
    assert run_checks == before
    assert run_checks["R3"][1].endswith(f"the grader plan their entries give ({ONLINE_TEXT})")
    assert report.to_json()["grading_network"] == {"t1": _label(ONLINE)}
    for scope, check in report.checks:
        if scope.startswith("td:") and check.id in ("D8", "D10", "D11"):
            assert check.result in ("pass", "service_asserted"), (scope, check.id, check.detail)


def test_a_run_spec_v5_signs_its_tee_and_boundary_as_v3_does() -> None:
    """Run spec v5 is v3 with parallel_trials up to 20 and the QA fields; the offline
    verifier reads its TEE (R4), its signed boundary and the rules it states as a v3 run's plus
    J15 and J16."""
    shared = {
        "mode": "shared_vm",
        "scope": "trial",
        "slot_class": "medium",
        "agent_grader_opt_in": True,
    }
    v5 = {"schema": ss.RUN_SPEC_SCHEMA_V5, "agent": "terminus-2", "boundary": shared}
    assert ss.RUN_SPEC_SCHEMA_V5 in verify.RUN_SPECS_WITH_TEE
    assert verify.run_boundary(v5) == shared
    assert verify.run_boundary_details(v5).startswith("run boundary: ")
    assert "a run spec before v3" not in verify.run_boundary_details(v5)
    isolated = {**v5, "boundary": {"mode": "isolated"}}
    assert verify.run_boundary(isolated) == {"mode": "isolated"}
