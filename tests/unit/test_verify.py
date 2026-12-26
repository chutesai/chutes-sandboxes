"""``python -m chutes_sandboxes.verify`` (client 0.3.9; client 0.4.0's boundary in every verified
line) over evidence exports written from the signed seed-run fixtures and the shared v3 goldens. One
verdict line naming the trust environment; ``--details`` for the lines behind it; exit 0 verified, 1
not verified, 2 a usage or input error.

Their runs hold v3 sessions, so they are exported in the bundle version that holds them: bundle v2
(``tests/fakes/evidence_v2.py``'s ``view_members``, every session and record signature real), each
TD with a synthetic quote bound to its session under the synthetic roots (``tests/fakes/tee.py``,
pinned here as ``test_verify_bundle.py`` pins them, and in a child process by ``CHILD_ROOTS``),
one release per TEE, and the releases signed by the test keys (``evidence_v2.keys``). These tests
choose ``--environment vms`` with those keys (the line says "custom keys"). The exports
carry no serving certificate and their run specs bind no catalog statement, so D2 and R3 are
unverifiable, accepted with ``--allow-incomplete`` (the line names them). The TEE checks on real
vectors are ``test_verify_trust.py``'s. A bundle v1 is the caller's choice;
a bundle v1 of these runs is refused by the bundle-version rule even when chosen (run specs v1-v5
are verified by digest only). The verdict also counts every trial by the class the runner
signed: a class the API decided otherwise is named and not verified, a downgrade is counted, and
rule 3a's ``agent_timeout`` upgrade verifies when it re-derives from the signed records (the
shared ``agent_timeout_cut``)."""

from __future__ import annotations

import atexit
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from chutes_sandboxes import evidence as ev
from chutes_sandboxes import verify
from tests.fakes import bundle, recorded_postures, tee
from tests.fakes import evidence_v2 as e2

SEED_RUN_IDS = sorted(p.stem for p in bundle.SEED_RUNS.glob("*.json"))
GOLDEN_IDS = sorted(p.stem for p in bundle.GOLDENS.glob("*.json"))
# The shared golden runs whose runner restarted (GT-13a) or was lost (GT-13b) before it signed its
# trial's result: the API decided the trial ``failed`` on its own, which the runner never signed
# (a downgrade: the most conservative class for a trial with no signed result).
API_DECIDED_UNSIGNED = {"GT-13a", "GT-13b"}
# The test keys' public halves (``evidence_v2.keys``: the provenance, release and catalog keys
# that sign the exports' releases), written once for this test process.
_KEY_DIR = Path(tempfile.mkdtemp(prefix="verify-test-keys-"))
atexit.register(shutil.rmtree, _KEY_DIR, True)
KEYS = tuple(e2.keys().argv(_KEY_DIR))
# The trust these tests choose (module docstring).
DEV = ("--environment", "vms", "--allow-incomplete", *KEYS)
# What the exports leave unverifiable: no serving certificate (D2), no catalog statement (R3).
ACCEPTED = "unverifiable, accepted by --allow-incomplete: R3, D2"
# The synthetic roots every export's quotes are issued under (pinned for each test below).
ROOTS = tee.SyntheticRoots()
R0_LINE = (
    "this bundle is from the retired development environment sandbox-dev; it is not verified under "
    "the vms trust set, and this client carries no keys for it"
)


@pytest.fixture(autouse=True)
def _synthetic_roots(monkeypatch) -> None:
    ROOTS.install(monkeypatch)


def _child_roots(tmp_path: Path) -> Path:
    """``ROOTS`` as a child process pins them (``tee.CHILD_ROOTS``): written after its export."""
    path = tmp_path / "synthetic-roots.json"
    path.write_text(json.dumps(ROOTS.pinned()))
    return path


def _child_env(tmp_path: Path) -> dict[str, str]:
    """A child Python's environment whose ``sitecustomize`` pins ``ROOTS`` at its start."""
    site = tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(
        "import os\n"
        + tee.CHILD_ROOTS
        + "\ninstall_synthetic_roots(os.environ['CHUTES_TEST_SYNTHETIC_ROOTS'])\n"
        + recorded_postures.CHILD_POSTURES
    )
    paths = [str(site), *filter(None, [os.environ.get("PYTHONPATH")])]
    return {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(paths),
        "CHUTES_TEST_SYNTHETIC_ROOTS": str(_child_roots(tmp_path)),
    }


def _write(tmp_path: Path, data: bytes, name: str = "export.tar") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _export(view: dict, **options: Any) -> bytes:
    """``view`` as a run bundle v2 (module docstring)."""
    return e2.tar(e2.view_members(ROOTS, view, **options))


def _export_v1(view: dict) -> bytes:
    """``view`` written as a bundle v1 (``tests/fakes/bundle.py``): the earlier format."""
    return bundle.export(view, pin_set=bundle.V1_PIN_SET)


def _run(capsys, *argv: str, trust: tuple[str, ...] = DEV) -> tuple[int, list[str], str]:
    code = verify.main([*argv, *trust])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _verified(run_id: str, nonce: str) -> str:
    # Client 0.4.0: every verified line names the run's boundary; a run spec before v3 is isolated.
    return f"verified: run {run_id} (environment vms, custom keys; tdx; Isolated VM; {nonce}): "


def _head(run_id: str) -> str:
    return f"verified: run {run_id} (environment vms, custom keys; tdx; Isolated VM; client_nonce "


# ------------------------------------------------------------------------------- verified


def test_a_verified_run_is_one_line_naming_the_environment_and_exit_0(tmp_path, capsys) -> None:
    view = bundle.load("SR-02")
    code, lines, err = _run(capsys, str(_write(tmp_path, _export(view))))
    assert code == 0 and err == ""
    (line,) = lines
    assert line.startswith(_verified("run-sr-02", f"client_nonce {view['spec']['client_nonce']}"))
    assert f"; {ACCEPTED}; " in line
    assert line.endswith(
        "; runner chain complete to its signed close, no J1-J12 rule fails, evidence complete; "
        "3 trials (signed by the runner: completed 1, platform_fault 2)"
    )


def test_the_line_names_custom_keys_when_a_key_file_replaces_a_built_in_key(
    tmp_path, capsys
) -> None:
    """The exports' releases are signed by the test keys: with those key files the run verifies
    and the line says the keys are custom; under the environment's built-in keys alone it does not
    verify, and the line names the environment only."""
    path = str(_write(tmp_path, _export(bundle.load("SR-01"))))
    code, lines, _ = _run(capsys, path)
    assert code == 0
    assert lines[0].startswith(
        "verified: run run-sr-01 (environment vms, custom keys; tdx; Isolated VM; "
    )
    code, lines, _ = _run(capsys, path, trust=("--environment", "vms", "--allow-incomplete"))
    assert code == 1
    assert lines[0].startswith("not verified: run run-sr-01 (environment vms): ")


def test_a_dev_bundle_under_the_default_trust_is_not_verified_with_the_r0_message(
    tmp_path, capsys
) -> None:
    """The bundle never chooses its trust. A bundle v1 claims the retired development
    environment (``sandbox-dev``, R0), which has no built-in trust set: under the default ``vms`` trust
    it is not verified (exit 1), the line says so, and nothing else is reported as passing."""
    path = str(_write(tmp_path, _export_v1(bundle.load("SR-02"))))
    code, lines, err = _run(capsys, path, trust=())
    assert (code, err) == (1, "")
    assert lines == [f"not verified: run run-sr-02 (environment vms): {R0_LINE}"]
    code, lines, _ = _run(capsys, path, "--details", trust=())
    assert code == 1
    passing = re.compile(r"\s*(run|td:\S+) [RD]\d+ (pass|service_asserted)\b")
    assert [x for x in lines if passing.match(x)] == []
    assert any(x.strip().startswith(f"run R0 fail: {R0_LINE}") for x in lines)


def test_an_unknown_environment_without_key_files_is_a_usage_error(tmp_path, capsys) -> None:
    path = str(_write(tmp_path, _export(bundle.load("SR-01"))))
    code, lines, err = _run(capsys, path, trust=("--environment", "staging"))
    assert (code, lines) == (2, [])
    assert "unknown environment 'staging' (vms), and no key files" in err


def test_unverifiable_checks_fail_the_verdict_without_allow_incomplete(tmp_path, capsys) -> None:
    """The exports carry no serving certificate and their run specs bind no catalog statement:
    D2 and R3 are unverifiable, which only ``--allow-incomplete`` accepts (the line names them)."""
    view = bundle.load("SR-01")
    path = str(_write(tmp_path, _export(view)))
    code, lines, _ = _run(capsys, path, trust=("--environment", "vms", *KEYS))
    assert code == 1
    runner = view["runner"]["sandbox_id"]
    assert f"TD {runner} D2 unverifiable: the bundle carries no serving.crt for this TD" in lines[0]
    assert "R3 unverifiable: the run spec names no catalog statement" in lines[0]
    assert lines[0].endswith("; --allow-incomplete accepts unverifiable checks")
    assert "D3" not in lines[0] and "D10" not in lines[0]


# --------------------------------------------------------------- a bundle v1 is the caller's choice

V1 = "--accept-bundle-v1"
V1_NOT_ACCEPTED = (
    "this export is a bundle v1 (chutes.sandbox-evidence-bundle.v1): its pins are its own, signed "
    "by nothing, and its format cannot carry the firmware binary, release provenance, release "
    "statement, isolation record or catalog statement, so the checks that need them cannot be "
    "made; it is not verified unless you accept that (pass --accept-bundle-v1)"
)
_CHECK_LINE = re.compile(r"\s*(run|sandbox|td:\S+) [RD]\d+ ")


def test_a_bundle_v1_is_not_verified_unless_the_caller_accepts_it(tmp_path, capsys) -> None:
    """A ``bundle.json`` naming schema v1 selects weaker rules (its own pins, its format's gaps
    accepted), and anyone can write one. The schema is the export's claim, so without
    ``--accept-bundle-v1`` a bundle v1 is not verified (exit 1), whatever ``--allow-incomplete``
    says: the line says what a bundle v1 is and names the option, and nothing after R0 is judged or
    reported. With the option it is read as a bundle v1: this run's v3 sessions are not what a
    bundle v1 holds, so it is refused by the bundle's version, never verified under the v1
    allowances."""
    path = str(_write(tmp_path, _export_v1(bundle.load("SR-02"))))
    dev = ("--environment", "sandbox-dev", *KEYS)
    refused = [
        f"not verified: run run-sr-02 (environment sandbox-dev, custom keys): {V1_NOT_ACCEPTED}"
    ]
    for trust in (dev, (*dev, "--allow-incomplete")):
        code, lines, err = _run(capsys, path, trust=trust)
        assert (code, err, lines) == (1, "", refused)
    code, lines, _ = _run(capsys, path, "--details", trust=(*dev, "--allow-incomplete"))
    assert code == 1 and lines[0] == refused[0]
    assert [x.strip() for x in lines[1:] if _CHECK_LINE.match(x)] == [
        "run R0 pass: the bundle's environment is sandbox-dev, the one chosen"
    ]
    code, lines, _ = _run(capsys, path, "--json", trust=(*dev, "--allow-incomplete"))
    report = json.loads("\n".join(lines))
    assert (code, report["result"], report["reasons"]) == (1, "not_verified", [V1_NOT_ACCEPTED])
    assert report["bundle_schema"] == ev.BUNDLE_SCHEMA_V1 and report["line"] == refused[0]
    assert report["trust"]["accept_bundle_v1"] is False
    assert [(c["scope"], c["id"], c["result"]) for c in report["checks"]] == [("run", "R0", "pass")]
    # The caller's choice: read as a bundle v1, refused by its version; the report names the choice.
    code, lines, _ = _run(capsys, path, "--json", trust=(*dev, "--allow-incomplete", V1))
    report = json.loads("\n".join(lines))
    assert (code, report["result"]) == (1, "not_verified")
    assert report["trust"]["accept_bundle_v1"] is True
    assert "bundle v1 holds a v3 session" in report["line"]
    # The option chooses no trust: under the default environment R0 still refuses a bundle v1.
    code, lines, _ = _run(capsys, path, trust=("--accept-bundle-v1", "--allow-incomplete"))
    assert (code, lines) == (1, [f"not verified: run run-sr-02 (environment vms): {R0_LINE}"])


def test_verify_bundle_reads_a_bundle_v1_only_when_asked() -> None:
    from chutes_sandboxes.trust import roots

    data = _export_v1(bundle.load("SR-02"))
    trust = roots.default_trust("sandbox-dev")
    for options in ({}, {"allow_incomplete": True}, {"accept_bundle_v1": False}):
        report = verify.verify_bundle(data, trust=trust, **options)
        assert not report.verified and report.reasons == [V1_NOT_ACCEPTED]
        assert [(s, c.id, c.result) for s, c in report.checks] == [("run", "R0", "pass")]
        assert report.run is None and report.tds == {}
    report = verify.verify_bundle(data, trust=trust, allow_incomplete=True, accept_bundle_v1=True)
    assert not report.verified and "bundle v1 holds a v3 session" in report.line()


def test_a_format_gap_is_accepted_only_in_a_bundle_v1_the_caller_accepted() -> None:
    """The report's own rule: a check the bundle v1 format cannot carry is accepted because the
    caller accepted the bundle v1, never because the export names that schema."""
    from chutes_sandboxes.trust import roots, unverifiable

    gap = unverifiable("D10", "bundle v1 carries no release provenance", carried=False)

    def report(schema: str, **options: Any) -> verify.VerifyReport:
        made = verify.VerifyReport(
            kind="run",
            id="run-1",
            trust=roots.default_trust("vms"),
            bundle_environment="vms",
            bundle_schema=schema,
            **options,
        )
        made.checks.append(("td:x", gap))
        return made

    assert not report(ev.BUNDLE_SCHEMA_V1).verified
    assert report(ev.BUNDLE_SCHEMA_V1, accept_bundle_v1=True).verified
    assert not report(ev.BUNDLE_SCHEMA_V2, accept_bundle_v1=True).verified
    assert not report(ev.BUNDLE_SCHEMA_V3, accept_bundle_v1=True).verified


def test_details_list_each_td_rule_trial_and_check(tmp_path, capsys) -> None:
    view = bundle.load("SR-02")
    data = _export(view)
    code, lines, _ = _run(capsys, str(_write(tmp_path, data)), "--details")
    assert code == 0 and lines[0].startswith(_head("run-sr-02"))
    details = lines[1:]
    assert all(line.startswith("  ") for line in details)
    text = "\n".join(line.strip() for line in details)
    assert f"sha256 {bundle.sha256(data)}, " in text
    assert "chutes.sandbox-evidence-bundle.v2, bundle environment vms" in text
    runner = view["runner"]["sandbox_id"]
    pin_set = bundle.sha256(_members(data)["pins/pin-set.json"])
    assert (
        f"runner TD {runner}: chain complete, {len(view['runner']['records'])} records, 0 content "
        f"failures; the API's attestation verdict pass, pin set {pin_set}" in text
    )
    for sandbox_id in view["sandboxes"]:
        assert f"sandbox TD {sandbox_id} (agent, trial t" in text
    assert "run: run-sr-02, client_nonce" in text and "stopped deadline" in text
    assert "cross-check: state pass, " in text and "evidence: complete, missing 0" in text
    assert (
        "trial t2: task train-fasttext, attempt 1; the API decided platform_fault, detail "
        "run_deadline; the runner signed platform_fault, reward none; evidence complete; cut by "
        "the run deadline" in text
    )
    assert f"td:{runner} D1 pass: session chutes.sandbox-session.v3 (runner)" in text
    assert f"td:{runner} D2 unverifiable: the bundle carries no serving.crt for this TD" in text
    assert f"td:{runner} D10 pass: " in text and f"td:{runner} D13 pass: " in text
    assert "run R2 pass: " in text
    assert (
        "run R4 pass: the run asked for any, ran on tdx, and every TD's session names tdx" in text
    )


@pytest.mark.parametrize(
    ("name", "load"),
    [pytest.param(f, bundle.load, id=f) for f in SEED_RUN_IDS]
    + [pytest.param(g, bundle.golden, id=g) for g in GOLDEN_IDS],
)
def test_the_verdict_is_the_readers_run_checks(tmp_path, capsys, name, load) -> None:
    """Every signed seed-run fixture (oracle and ``B1-*`` model runs) and the shared golden runs,
    the failing ones included: exit 0 exactly when the reader's ``run_checks_pass`` holds over the
    runner TD's own checks (accepted here). The runs whose API decided ``failed`` a trial the runner
    signed no result for (GT-13a, GT-13b) are downgrades, which verify and say so."""
    data = _export(load(name))
    export = ev.read_export(data)
    run = ev.verify_export(export, runner_admitted=True)
    code, lines, _ = _run(capsys, str(_write(tmp_path, data)))
    if not run.run_checks_pass() or run.view["runner"].get("session") is None:
        assert code == 1, (name, lines)
    else:
        assert code == 0, (name, lines)
    assert len(lines) == 1
    assert lines[0].startswith("verified: run " if code == 0 else "not verified: run ")
    assert ("API downgraded" in lines[0]) == (name in API_DECIDED_UNSIGNED), (name, lines)
    if name in API_DECIDED_UNSIGNED:
        assert code == 0 and lines[0].endswith("; API downgraded 1"), lines


def test_incomplete_evidence_is_verified_and_says_so(tmp_path, capsys) -> None:
    """A TD's collateral not captured: the checks pass, the evidence is incomplete."""
    view = bundle.load("SR-01")
    sandbox_id = sorted(view["sandboxes"])[0]

    def drop(files: dict[str, bytes]) -> None:
        del files[f"tds/{sandbox_id}/collateral/collateral.json"]
        del files[f"tds/{sandbox_id}/collateral/documents.json"]

    path = _write(tmp_path, _export(view, edit=drop))
    code, lines, _ = _run(capsys, str(path), "--details")
    assert code == 0 and "evidence incomplete; 2 trials" in lines[0]
    assert "  evidence: incomplete, missing 1 (collateral_not_captured 1)," in "\n".join(lines)


# ------------------------------------------------------------- the API's decisions


def _api_detail(code: str, sandbox_id: str | None = None, seq: int | None = None) -> dict:
    return {"source": "api", "code": code, "sandbox_id": sandbox_id, "seq": seq, "message": None}


def _decide(trial_id: str, klass: str, signed: str | None, reason: str | None, reward=None):
    """An ``edit`` that writes trial ``trial_id``'s result.json as the sandbox API's bundle.py does
    (``crosscheck.decided``, ``downgraded_from``, ``reason`` and the published result) with the
    class ``klass`` and the API detail ``reason``."""

    def edit(files: dict[str, bytes]) -> None:
        detail = [_api_detail(reason)] if reason else []
        files[f"run/trials/{trial_id}/result.json"] = json.dumps(
            {
                "trial_id": trial_id,
                "class": klass,
                "detail_codes": [d["code"] for d in detail],
                "source": "runner" if signed else "api",
                "downgraded_from": signed if klass == "failed" and signed != "failed" else None,
                "reason": reason if klass == "failed" else None,
                "result": {"class": klass, "reward_micros": reward, "detail": detail},
            }
        ).encode()

    return edit


@pytest.mark.parametrize(
    ("fixture", "trial_id", "signed", "reason", "summary"),
    [
        (
            "SR-01",
            "t1",
            "completed",
            "verdict_unbound",
            "2 trials (signed by the runner: completed 2)",
        ),
        (
            "SR-01",
            "t2",
            "completed",
            "transcript_incomplete",
            "2 trials (signed by the runner: completed 2)",
        ),
        (
            "SR-01",
            "t1",
            "completed",
            "runner_unbound",
            "2 trials (signed by the runner: completed 2)",
        ),
        (
            "B1-01",
            "a1",
            "platform_fault",
            "post_start",
            "4 trials (signed by the runner: completed 1, failed 1, platform_fault 2)",
        ),
    ],
    ids=["verdict_unbound", "transcript_incomplete", "runner_unbound", "post_start"],
)
def test_an_api_downgrade_is_reported_and_the_export_verifies(
    tmp_path, capsys, fixture, trial_id, signed, reason, summary
) -> None:
    edit = _decide(trial_id, "failed", signed, reason)
    path = str(_write(tmp_path, _export(bundle.load(fixture), edit=edit)))
    code, lines, err = _run(capsys, path, "--details")
    assert (code, err) == (0, "")
    assert lines[0].startswith(f"verified: run run-{fixture.lower()} ")
    assert lines[0].endswith(f"; {summary}; API downgraded 1"), lines[0]
    text = "\n".join(lines)
    assert f"the API decided failed, detail {reason}; the runner signed {signed}, reward " in text
    (line,) = [x for x in lines[1:] if x.strip().startswith(f"trial {trial_id}:")]
    assert line.endswith("; an API downgrade")


def test_every_downgrade_is_counted(tmp_path, capsys) -> None:
    first = _decide("t1", "failed", "completed", "verdict_unbound")
    second = _decide("t2", "failed", "completed", "runner_unbound")

    def both(files: dict[str, bytes]) -> None:
        first(files)
        second(files)

    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(bundle.load("SR-01"), edit=both))))
    assert code == 0 and lines[0].endswith(
        "; 2 trials (signed by the runner: completed 2); API downgraded 2"
    )


@pytest.mark.parametrize("golden", sorted(API_DECIDED_UNSIGNED))
def test_a_trial_the_api_finalized_after_the_runner_was_lost_follows_the_same_rule(
    tmp_path, capsys, golden
) -> None:
    view = bundle.golden(golden)
    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view))), "--details")
    assert code == 0 and lines[0].startswith("verified: run ")
    assert lines[0].endswith(
        "; 1 trials (signed by the runner: no signed result 1); API downgraded 1"
    )
    for better in ("platform_fault", "completed"):
        edit = _decide(
            "t1", better, None, "runner_lost", 1000000 if better == "completed" else None
        )
        path = _write(tmp_path, _export(view, edit=edit), name=f"{better}.tar")
        code, lines, _ = _run(capsys, str(path))
        assert code == 1
        assert f": trial t1: the API decided {better}, the runner signed no result" in lines[0]


@pytest.mark.parametrize("shape", ["detail", "published"])
def test_an_agent_timeout_upgrade_that_does_not_re_derive_is_not_verified(
    tmp_path, capsys, shape
) -> None:
    """SL-06 rule 3a's decision on SR-03's t1 (the runner signed ``failed``; the API decided
    ``completed`` with ``agent_timeout``): the signed claim is not rule 3a's (no verdict, no
    ``model_provider_error``) and the signed runner records hold no cut, so the upgrade does not
    re-derive: not verified, naming why."""
    view = bundle.load("SR-03")
    if shape == "published":
        edit = _decide("t1", "completed", "failed", "agent_timeout", 0)
    else:

        def edit(files: dict[str, bytes]) -> None:
            detail = {"source": "api", "code": "agent_timeout", "sandbox_id": "r", "seq": 7}
            doc = {"class": "completed", "reward_micros": 0, "source": "runner", "detail": [detail]}
            files["run/trials/t1/result.json"] = json.dumps(doc).encode()

    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view, edit=edit))), "--details")
    assert code == 1
    assert lines[0].startswith("not verified: run run-sr-03 (environment vms, custom keys): ")
    assert (
        "trial t1: the agent_timeout upgrade does not re-derive (the signed claim is not rule "
        "3a's): the API decided completed, the runner signed failed" in lines[0]
    )
    (line,) = [x for x in lines[1:] if x.strip().startswith("trial t1:")]
    assert line.endswith("; an agent_timeout upgrade that does not re-derive, not verified")


def test_a_completed_decision_over_a_signed_failure_without_agent_timeout_is_an_upgrade(
    tmp_path, capsys
) -> None:
    edit = _decide("t1", "completed", "failed", None, 1000000)
    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(bundle.load("SR-03"), edit=edit))))
    assert code == 1
    assert lines[0] == (
        "not verified: run run-sr-03 (environment vms, custom keys): trial t1: the API decided "
        "completed, the runner signed failed"
    )


def _upgraded(files: dict[str, bytes]) -> None:
    for path in list(files):
        if path.startswith("run/trials/") and path.endswith("/result.json"):
            if json.loads(files[path]).get("class") == "platform_fault":
                doc = {
                    "class": "completed",
                    "reward_micros": 1000000,
                    "source": "api",
                    "detail": [],
                }
                files[path] = json.dumps(doc).encode()


def test_api_decisions_that_depart_from_the_signed_classes_are_not_verified(
    tmp_path, capsys
) -> None:
    path = str(_write(tmp_path, _export(bundle.load("SR-02"), edit=_upgraded)))
    code, lines, err = _run(capsys, path)
    assert (code, err) == (1, "")
    assert lines == [
        "not verified: run run-sr-02 (environment vms, custom keys): trial t2: the API decided "
        "completed, the runner signed platform_fault; trial t3: the API decided completed, the "
        "runner signed platform_fault"
    ]
    code, lines, _ = _run(capsys, path, "--details")
    (line,) = [x for x in lines[1:] if x.strip().startswith("trial t2:")]
    assert line.endswith("; an API upgrade, not verified")


def test_a_platform_fault_decision_over_a_signed_failure_is_an_upgrade(tmp_path, capsys) -> None:
    edit = _decide("t1", "platform_fault", "failed", None)
    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(bundle.load("SR-03"), edit=edit))))
    assert (code, lines) == (
        1,
        [
            "not verified: run run-sr-03 (environment vms, custom keys): trial t1: the API decided "
            "platform_fault, the runner signed failed"
        ],
    )


def test_a_published_result_is_compared_with_the_signed_class(tmp_path, capsys) -> None:
    def published(klass: str):
        def edit(files: dict[str, bytes]) -> None:
            doc = json.loads(files["run/trials/t1/result.json"])
            doc["result"] = {"class": klass, "reward_micros": None}
            files["run/trials/t1/result.json"] = json.dumps(doc).encode()

        return edit

    data = _export(bundle.load("SR-01"), edit=published("failed"))
    code, lines, _ = _run(capsys, str(_write(tmp_path, data)))
    assert code == 0 and lines[0].endswith("completed 2); API downgraded 1")
    data = _export(bundle.load("SR-03"), edit=published("completed"))
    code, lines, _ = _run(capsys, str(_write(tmp_path, data, name="up.tar")))
    assert code == 1 and lines[0].endswith(
        ": trial t1: the API decided completed, the runner signed failed"
    )


# B1-01: the runner signed t1 ``completed`` at 1,000,000, t2 ``failed`` at 0 and a1
# ``platform_fault`` with no reward; its result.json files state no reward.
B1_SUMMARY = "4 trials (signed by the runner: completed 1, failed 1, platform_fault 2)"


def _state_reward(trial_id: str, reward: Any, place: str):
    """An ``edit`` that states ``reward`` for trial ``trial_id`` with the class it has: as
    result.json's own ``reward_micros`` (``decision``) or as its published result's
    (``published``, where sandbox-api's export states a reward)."""

    def edit(files: dict[str, bytes]) -> None:
        path = f"run/trials/{trial_id}/result.json"
        doc = json.loads(files[path])
        if place == "published":
            doc["result"] = {"class": doc["class"], "reward_micros": reward, "detail": []}
        else:
            doc["reward_micros"] = reward
        files[path] = json.dumps(doc).encode()

    return edit


@pytest.mark.parametrize("place", ["decision", "published"])
@pytest.mark.parametrize(
    ("trial_id", "reward", "signed"),
    [("t1", 0, "completed, reward 1"), ("a1", 0, "platform_fault, reward none")],
    ids=["zero-over-a-signed-reward", "zero-over-no-signed-reward"],
)
def test_a_reward_the_api_states_below_the_signed_one_is_a_downgrade(
    tmp_path, capsys, place, trial_id, reward, signed
) -> None:
    """B1-01's t1, signed ``completed`` at 1,000,000, with the API's result stating reward 0 and the
    class kept. The API narrowed the result: the export verifies, and the line and the trial's
    detail say so instead of reading as an untouched run."""
    edit = _state_reward(trial_id, reward, place)
    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, err = _run(capsys, path, "--details")
    assert (code, err) == (0, "")
    assert lines[0].endswith(f"; {B1_SUMMARY}; API downgraded 1"), lines[0]
    (line,) = [x for x in lines[1:] if x.strip().startswith(f"trial {trial_id}:")]
    klass = signed.split(",")[0]
    assert f"the API decided {klass}, reward 0, detail none; the runner signed {signed};" in line
    assert line.endswith("; an API downgrade")


@pytest.mark.parametrize("place", ["decision", "published"])
@pytest.mark.parametrize(
    ("trial_id", "reward", "stated", "signed"),
    [
        ("t1", 2000000, "completed with reward 2", "completed with reward 1"),
        ("t2", 1000000, "failed with reward 1", "failed with reward 0"),
        ("a1", 1, "platform_fault with reward 1e-06", "platform_fault with reward none"),
        (
            "t1",
            1000000.5,
            "completed with reward 1000000.5 (not an integer)",
            "completed with reward 1",
        ),
        ("t1", True, "completed with reward true (not an integer)", "completed with reward 1"),
        (
            "t1",
            "1000000",
            'completed with reward "1000000" (not an integer)',
            "completed with reward 1",
        ),
    ],
    ids=["raised", "a-reward-for-a-failure", "a-reward-for-a-fault", "float", "bool", "text"],
)
def test_a_reward_the_api_states_above_the_signed_one_is_not_verified(
    tmp_path, capsys, place, trial_id, reward, stated, signed
) -> None:
    """The inflating direction: the class is the one the runner signed, the reward is not.
    An API statement may only narrow a result, so the export is not verified and the line names
    both rewards; a reward that is no integer cannot be ordered and is refused as well."""
    edit = _state_reward(trial_id, reward, place)
    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, err = _run(capsys, path, "--details")
    assert (code, err) == (1, "")
    assert lines[0] == (
        f"not verified: run run-b1-01 (environment vms, custom keys): trial {trial_id}: the API "
        f"decided {stated}, the runner signed {signed}"
    )
    (line,) = [x for x in lines[1:] if x.strip().startswith(f"trial {trial_id}:")]
    assert line.endswith("; an API upgrade, not verified")


@pytest.mark.parametrize("place", ["decision", "published"])
def test_the_signed_reward_restated_by_the_api_is_no_departure(tmp_path, capsys, place) -> None:
    def edit(files: dict[str, bytes]) -> None:
        _state_reward("t1", 1000000, place)(files)
        _state_reward("t2", 0, place)(files)

    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, _ = _run(capsys, path)
    assert code == 0 and lines[0].endswith(f"; {B1_SUMMARY}"), lines[0]


@pytest.mark.parametrize(
    ("reward", "code"),
    [(None, 0), (1000000, 0), (0, 0), (2000000, 1)],
    ids=["none", "the-claims-own", "lower", "raised"],
)
def test_a_class_downgrade_may_not_raise_the_reward(tmp_path, capsys, reward, code) -> None:
    """A ``failed`` decision over a signed ``completed`` at 1,000,000 keeps the claim's reward
    in its published result (sandbox-api's bundle), or none or a lower one: a downgrade. With a
    higher reward the statement does not narrow the result: not verified."""
    edit = _decide("t1", "failed", "completed", "verdict_unbound", reward)
    path = str(_write(tmp_path, _export(bundle.load("SR-01"), edit=edit)))
    found, lines, _ = _run(capsys, path)
    assert found == code, lines
    if code == 0:
        assert lines[0].endswith("; API downgraded 1")
    else:
        assert lines[0] == (
            "not verified: run run-sr-01 (environment vms, custom keys): trial t1: the API decided "
            "failed with reward 2, the runner signed completed with reward 1"
        )


def test_the_departing_reward_is_the_one_that_does_not_narrow() -> None:
    def trial(signed: Any, *stated: Any) -> ev.TrialEvidence:
        decided = {"class": "completed", "reward_micros": stated[0]}
        if len(stated) > 1:
            decided["result"] = {"class": "completed", "reward_micros": stated[1]}
        return ev.TrialEvidence(
            trial_id="t1",
            task_id="task",
            attempt=1,
            signed={"class": "completed", "reward_micros": signed},
            claim=None,
            decided=decided,
            flags={},
            deadline_cut=False,
        )

    assert verify._departing_reward(trial(5, 5, None)) is None
    assert verify._departing_reward(trial(5, None, 5)) is None
    assert verify._departing_reward(trial(5, 4, 5)) == (4, True)
    assert verify._departing_reward(trial(5, 4, 6)) == (6, False)
    assert verify._departing_reward(trial(5, 6, 4)) == (6, False)
    assert verify._departing_reward(trial(None, 0)) == (0, True)
    assert verify._departing_reward(trial(None, -1, 1)) == (1, False)
    assert verify._departing_reward(trial(1, True)) == (True, False)
    assert verify._departing_reward(trial(5, 5.0)) == (5.0, False)


# Client 0.4.8: the rewards map. B1-01's claims
# sign t1 {"reward": 1000000}, t2 {"reward": 0}, a1 {} and a2 {} as rewards_micros;
# sandbox-api's published result carries the claim's own map beside reward_micros.
SIGNED_REWARD = {"t1": 1000000, "t2": 0, "a1": None, "a2": None}


def _state_rewards_map(trial_id: str, rewards: Any, place: str):
    """An ``edit`` that states ``rewards`` as trial ``trial_id``'s ``rewards_micros`` with the
    class it has and the signed ``reward_micros`` kept: in its published result (``published``,
    as sandbox-api's export carries it) or as result.json's own (``decision``)."""

    def edit(files: dict[str, bytes]) -> None:
        path = f"run/trials/{trial_id}/result.json"
        doc = json.loads(files[path])
        if place == "published":
            doc["result"] = {
                "class": doc["class"],
                "reward_micros": SIGNED_REWARD[trial_id],
                "rewards_micros": rewards,
                "detail": [],
            }
        else:
            doc["rewards_micros"] = rewards
        files[path] = json.dumps(doc).encode()

    return edit


@pytest.mark.parametrize("place", ["published", "decision"])
def test_the_claims_own_rewards_map_restated_by_the_api_is_no_departure(
    tmp_path, capsys, place
) -> None:
    """Every stored export's published result carries the claim's own map (a corpus of 2,366
    stored trials): no departure, the verdict as before. A null entry states none."""

    def edit(files: dict[str, bytes]) -> None:
        _state_rewards_map("t1", {"reward": 1000000}, place)(files)
        _state_rewards_map("t2", {"reward": 0}, place)(files)
        _state_rewards_map("a1", {}, place)(files)
        _state_rewards_map("a2", {"reward": None}, place)(files)

    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, _ = _run(capsys, path)
    assert code == 0 and lines[0].endswith(f"; {B1_SUMMARY}"), lines[0]


@pytest.mark.parametrize("place", ["published", "decision"])
@pytest.mark.parametrize(
    ("trial_id", "rewards", "stated", "signed"),
    [
        (
            "t1",
            {"reward": 2000000},
            'completed with rewards_micros["reward"] 2000000',
            'completed with rewards_micros["reward"] 1000000',
        ),
        (
            "t2",
            {"reward": 1000000},
            'failed with rewards_micros["reward"] 1000000',
            'failed with rewards_micros["reward"] 0',
        ),
        (
            "a1",
            {"reward": 1},
            'platform_fault with rewards_micros["reward"] 1',
            'platform_fault with rewards_micros["reward"] none',
        ),
        (
            "t1",
            {"reward": 1000000, "bonus": 5},
            'completed with rewards_micros["bonus"] 5',
            'completed with rewards_micros["bonus"] none',
        ),
        (
            "t1",
            {"reward": 1000000.5},
            'completed with rewards_micros["reward"] 1000000.5 (not an integer)',
            'completed with rewards_micros["reward"] 1000000',
        ),
        (
            "t1",
            {"reward": True},
            'completed with rewards_micros["reward"] true (not an integer)',
            'completed with rewards_micros["reward"] 1000000',
        ),
        (
            "t1",
            {"reward": "1000000"},
            'completed with rewards_micros["reward"] "1000000" (not an integer)',
            'completed with rewards_micros["reward"] 1000000',
        ),
        (
            "t1",
            [1000000],
            "completed with rewards_micros [1000000] (not an object)",
            'completed with rewards_micros {"reward": 1000000}',
        ),
    ],
    ids=["raised", "for-a-failure", "for-a-fault", "another-name", "float", "bool", "text", "list"],
)
def test_a_rewards_map_entry_above_the_signed_claims_is_not_verified(
    tmp_path, capsys, place, trial_id, rewards, stated, signed
) -> None:
    """Real result.json files carry ``result.reward_micros`` and ``result.rewards_micros.reward``,
    and 0.4.7 compared only the first, so a raised map value beside the signed ``reward_micros``
    verified. Each entry the API states is now compared with the signed claim's own, as
    ``reward_micros`` is with the signed reward: a higher one, one the claim does not sign, one that
    is no integer, or a map that is no object is an upgrade, not verified, and the line names
    both."""
    edit = _state_rewards_map(trial_id, rewards, place)
    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, err = _run(capsys, path, "--details")
    assert (code, err) == (1, "")
    assert lines[0] == (
        f"not verified: run run-b1-01 (environment vms, custom keys): trial {trial_id}: the API "
        f"decided {stated}, the runner signed {signed}"
    )
    (line,) = [x for x in lines[1:] if x.strip().startswith(f"trial {trial_id}:")]
    assert line.endswith("; an API upgrade, not verified")


@pytest.mark.parametrize("place", ["published", "decision"])
@pytest.mark.parametrize(
    ("trial_id", "rewards"),
    [("t1", {"reward": 0}), ("a1", {"reward": 0}), ("t1", {"reward": 1000000, "bonus": 0})],
    ids=["lowered", "zero-over-none", "zero-for-another-name"],
)
def test_a_rewards_map_entry_below_the_signed_claims_is_a_downgrade(
    tmp_path, capsys, place, trial_id, rewards
) -> None:
    """The narrowing direction, as for ``reward_micros``: a lower entry, or zero where the claim
    signs none, is a downgrade, reported, and the export verifies."""
    edit = _state_rewards_map(trial_id, rewards, place)
    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, err = _run(capsys, path, "--details")
    assert (code, err) == (0, "")
    assert lines[0].endswith(f"; {B1_SUMMARY}; API downgraded 1"), lines[0]
    (line,) = [x for x in lines[1:] if x.strip().startswith(f"trial {trial_id}:")]
    assert line.endswith("; an API downgrade")


def test_a_raised_map_entry_is_named_before_a_lowered_reward(tmp_path, capsys) -> None:
    """A statement that narrows one reward and raises another does not narrow the result: the
    raised one is named and the export is not verified, in either order of the two fields."""

    def edit(files: dict[str, bytes]) -> None:
        doc = json.loads(files["run/trials/t1/result.json"])
        doc["result"] = {
            "class": "completed",
            "reward_micros": 0,
            "rewards_micros": {"reward": 2000000},
            "detail": [],
        }
        files["run/trials/t1/result.json"] = json.dumps(doc).encode()

    path = str(_write(tmp_path, _export(bundle.load("B1-01"), edit=edit)))
    code, lines, _ = _run(capsys, path)
    assert code == 1 and lines[0].endswith(
        ': trial t1: the API decided completed with rewards_micros["reward"] 2000000, the runner '
        'signed completed with rewards_micros["reward"] 1000000'
    )


def test_a_class_downgrade_may_not_raise_a_rewards_map_entry(tmp_path, capsys) -> None:
    """``failed`` over a signed ``completed`` with the claim's ``reward_micros`` kept and a raised
    map entry: the statement does not narrow the result, so it is not verified; with the claim's
    own map it is the downgrade it was."""
    for rewards, code in (({"reward": 2000000}, 1), ({"reward": 1000000}, 0)):

        def edit(files: dict[str, bytes], rewards=rewards) -> None:
            _decide("t1", "failed", "completed", "verdict_unbound", 1000000)(files)
            doc = json.loads(files["run/trials/t1/result.json"])
            doc["result"]["rewards_micros"] = rewards
            files["run/trials/t1/result.json"] = json.dumps(doc).encode()

        path = _write(tmp_path, _export(bundle.load("SR-01"), edit=edit), name=f"{code}.tar")
        found, lines, _ = _run(capsys, str(path))
        assert found == code, lines
    assert lines[0].endswith("; API downgraded 1")


def test_the_departing_entry_is_judged_against_the_signed_claim() -> None:
    def trial(claim: Any, *stated: Any) -> ev.TrialEvidence:
        decided: dict[str, Any] = {"class": "completed", "rewards_micros": stated[0]}
        if len(stated) > 1:
            decided["result"] = {"class": "completed", "rewards_micros": stated[1]}
        return ev.TrialEvidence(
            trial_id="t1",
            task_id="task",
            attempt=1,
            signed={"class": "completed", "reward_micros": 5},
            claim=None if claim is None else {"rewards_micros": claim},
            decided=decided,
            flags={},
            deadline_cut=False,
        )

    entry = verify._departing_entry
    assert entry(trial({"reward": 5}, {"reward": 5})) is None
    assert entry(trial({"reward": 5}, None, {"reward": 5})) is None
    assert entry(trial({"reward": 5}, {}, {"reward": None})) is None
    assert entry(trial({"reward": 5}, {"reward": 4})) == ("reward", 4, True)
    assert entry(trial({"reward": 5}, {"reward": 4}, {"reward": 6})) == ("reward", 6, False)
    assert entry(trial({"reward": 5}, {"reward": 4, "b": 1})) == ("b", 1, False)
    assert entry(trial({"reward": 5}, {"b": 0})) == ("b", 0, True)
    assert entry(trial({"reward": 5}, {"reward": 5.0})) == ("reward", 5.0, False)
    assert entry(trial({"reward": 5}, "5")) == (None, "5", False)
    # No claim bound to the signed result: nothing is signed, so only zero or below narrows.
    assert entry(trial(None, {"reward": 0})) == ("reward", 0, True)
    assert entry(trial(None, {"reward": 5})) == ("reward", 5, False)
    # reward_micros and the map together: one that does not narrow comes first.
    both = trial({"reward": 5}, {"reward": 6})
    both.decided["reward_micros"] = 4
    found = verify._departing_rewards(both)
    assert (found.entry, found.name, found.value, found.narrows) == (True, "reward", 6, False)
    both.decided["rewards_micros"] = {"reward": 4}
    both.decided["reward_micros"] = 6
    found = verify._departing_rewards(both)
    assert (found.entry, found.value, found.signed, found.narrows) == (False, 6, 5, False)


def test_a_decision_for_a_trial_never_opened_is_not_verified(tmp_path, capsys) -> None:
    def extra(files: dict[str, bytes]) -> None:
        doc = {"class": "completed", "reward_micros": 1000000, "source": "api", "detail": []}
        files["run/trials/t9/result.json"] = json.dumps(doc).encode()

    path = _write(tmp_path, _export(bundle.load("SR-01"), edit=extra))
    code, lines, _ = _run(capsys, str(path))
    assert code == 1
    assert lines[0].startswith(
        "not verified: run run-sr-01 (environment vms, custom keys): failing rules: J1 t9"
    )
    assert "; trial t9: the API decided completed, the runner opened no such trial" in lines[0]


# -------------------------------------------- rule 3a re-derived (the shared agent_timeout_cut)

TRIAL = "4fd816d7-1110-43ed-9c82-1dc8836fc345"
AGENT = "f66b8235-ddc0-4eb6-9bbf-e7d021740384"
RUNNER = "c1e00f37-fbd2-40b0-a090-c2623abb13e8"


def _record(seq, op, stage, data, observer="runner"):
    return {"seq": seq, "op": op, "stage": stage, "observer": observer, "data": data}


def _cut_records() -> list[dict]:
    """A recorded run's cut: chat c2153 in flight when Harbor's agent timeout advanced the agent
    sandbox into grading (seq 5190), settled outcome_unknown after."""
    chat = {"purpose": "chat", "trial_id": TRIAL, "wire_attempt": 1}
    advance = {
        "call_id": "c5190",
        "op": "egress_advance",
        "params": {"from": "agent", "if_revision": 2, "to": "grading"},
        "sandbox_id": AGENT,
        "trial_id": TRIAL,
    }
    return [
        _record(
            5100, "model_call", "accept", {**chat, "call_id": "c2100", "logical_call_id": "l-1"}
        ),
        _record(
            5101,
            "model_call",
            "outcome",
            {"call_id": "c2100", "status": "completed", "http_status": 200},
        ),
        _record(
            5188, "model_call", "accept", {**chat, "call_id": "c2153", "logical_call_id": "l-2"}
        ),
        _record(5190, "sandbox_call", "accept", advance),
        _record(5192, "model_call", "outcome", {"call_id": "c2153", "status": "outcome_unknown"}),
    ]


@dataclass
class _Run:
    """What the departure rule reads of a verified run."""

    records: list[dict]
    trial: ev.TrialEvidence
    decided: dict = field(default_factory=dict)
    view: dict = field(default_factory=lambda: {"runner": {"sandbox_id": RUNNER}})

    def trials(self) -> dict:
        return {self.trial.trial_id: self.trial}


def _claim(**changes: Any) -> dict:
    claim = {
        "class": "failed",
        "harness": {"name": "harbor", "version": "0.25.0"},
        "verdict": {"kind": "reward_file"},
        "detail": [{"source": "runner", "code": "model_provider_error"}],
        "rewards_micros": {"reward": 750000},
    }
    claim.update(changes)
    return claim


def _decided(**changes: Any) -> dict:
    detail = {"source": "api", "code": "agent_timeout", "sandbox_id": RUNNER, "seq": 5190}
    decided = {
        "class": "completed",
        "detail_codes": ["agent_timeout"],
        "source": "runner",
        "result": {"class": "completed", "reward_micros": 750000, "detail": [detail]},
    }
    decided.update(changes)
    return decided


def _trial(
    claim: dict | None = None, decided: dict | None = None, **changes: Any
) -> ev.TrialEvidence:
    values = dict(
        trial_id=TRIAL,
        task_id="sympy__sympy-23413",
        attempt=1,
        signed={"class": "failed"},
        claim=_claim() if claim is None else claim,
        decided=_decided() if decided is None else decided,
        flags={},
        deadline_cut=False,
        sandboxes=[{"sandbox_id": AGENT, "role": "agent"}],
    )
    values.update(changes)
    return ev.TrialEvidence(**values)


def test_rule_3a_re_derives_from_the_signed_runner_records() -> None:
    """Rule 3a's ``agent_timeout`` upgrade verifies when the shared ``agent_timeout_cut`` gives,
    over the verified runner records, the cut the API states, the claim is rule 3a's and the API's
    reward is the claim's own."""
    trial = _trial()
    run = _Run(_cut_records(), trial, {TRIAL: trial.decided})
    assert verify.rederive_agent_timeout(run, trial) == (True, "cut at runner seq 5190")
    (departure,) = verify.departures(run)
    assert departure.kind == verify.REDERIVED and departure.verified
    assert verify.DEPARTURE_LABELS[departure.kind].endswith(
        "re-derived from the signed runner records"
    )


def test_rule_3a_re_derives_with_the_claims_own_rewards_map() -> None:
    """Client 0.4.8: the published result carries the claim's own ``rewards_micros`` (as
    sandbox-api's export does), which re-derives as before."""
    decided = _decided()
    decided["result"]["rewards_micros"] = {"reward": 750000}
    trial = _trial(decided=decided)
    run = _Run(_cut_records(), trial, {TRIAL: trial.decided})
    assert verify.rederive_agent_timeout(run, trial) == (True, "cut at runner seq 5190")


def _resent_before_the_cut(status: int) -> list[dict]:
    """The cut, with the in-flight call's logical call first answered ``status`` and resent:
    wire attempt 1 (c2152) failed, wire attempt 2 (c2153) cut in flight."""
    records = _cut_records()
    resent = {"purpose": "chat", "trial_id": TRIAL, "call_id": "c2152", "logical_call_id": "l-2"}
    records[2]["data"]["wire_attempt"] = 2
    return [
        *records[:2],
        _record(5150, "model_call", "accept", {**resent, "wire_attempt": 1}),
        _record(
            5151,
            "model_call",
            "outcome",
            {"call_id": "c2152", "status": "failed", "http_status": status},
        ),
        *records[2:],
    ]


@pytest.mark.parametrize("status", [429, 503, 529, 500, 501, 520, 530, 599])
def test_rule_3a_re_derives_over_a_resent_refusal_529_included(status) -> None:
    """The gate resends Chutes' 529 "overloaded" like 429 and 503, so a 529 followed by the next
    wire attempt of its call does not stop the offline check re-deriving the sandbox API's
    agent_timeout upgrade: client and API apply the same shared rule. From client 0.4.7 a resent
    instance failure (any other 5xx: 500, 501, 520, 530, 599; the shared module's
    ``AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES``, sek8s ``3b7949fd``) counts the same way: on 0.4.6 a
    resent 530 stopped it. A refusal the rule does not count still stops it: 403 and 404 (the
    encrypted path's resends to a fresh nonce or another instance) and 400."""
    trial = _trial()
    run = _Run(_resent_before_the_cut(status), trial, {TRIAL: trial.decided})
    assert verify.rederive_agent_timeout(run, trial) == (True, "cut at runner seq 5190")
    (departure,) = verify.departures(run)
    assert departure.kind == verify.REDERIVED and departure.verified
    for refused in (400, 403, 404):
        other = _Run(_resent_before_the_cut(refused), trial, {TRIAL: trial.decided})
        assert verify.rederive_agent_timeout(other, trial) == (
            False,
            "the signed runner records show no agent-timeout cut",
        )


@pytest.mark.parametrize(
    ("trial_changes", "records", "why"),
    [
        ({"claim": _claim(verdict=None)}, None, "the signed claim is not rule 3a's"),
        ({"claim": _claim(detail=[])}, None, "the signed claim is not rule 3a's"),
        (
            {"claim": _claim(harness={"name": "qa", "version": "1"})},
            None,
            "the signed claim is not rule 3a's",
        ),
        ({"deadline_cut": True}, None, "a run-deadline cut holds for the trial"),
        ({"sandboxes": []}, None, "the trial has no single agent sandbox"),
        ({}, "no-cut", "the signed runner records show no agent-timeout cut"),
        (
            {
                "decided": _decided(
                    result={"class": "completed", "reward_micros": 1000000, "detail": []}
                )
            },
            None,
            "the API's reward is not the claim's own",
        ),
        (
            {
                "decided": _decided(
                    result={
                        "class": "completed",
                        "reward_micros": 750000,
                        "detail": [
                            {
                                "source": "api",
                                "code": "agent_timeout",
                                "sandbox_id": RUNNER,
                                "seq": 7,
                            }
                        ],
                    }
                )
            },
            None,
            "the API's agent_timeout detail names another cut than seq 5190",
        ),
        (
            {"decided": _decided(rewards_micros={"reward": 900000})},
            None,
            "the API's rewards_micros is not the claim's own",
        ),
        (
            {"decided": _decided(rewards_micros={"reward": 750000, "bonus": 1})},
            None,
            "the API's rewards_micros is not the claim's own",
        ),
    ],
    ids=[
        "no-verdict",
        "no-runner-detail",
        "qa",
        "deadline-cut",
        "no-agent",
        "no-cut",
        "reward",
        "other-cut",
        "rewards-map",
        "rewards-map-name",
    ],
)
def test_rule_3a_does_not_re_derive_without_each_condition(trial_changes, records, why) -> None:
    trial = _trial(**trial_changes)
    signed = _cut_records() if records is None else _cut_records()[:2]
    run = _Run(signed, trial, {TRIAL: trial.decided})
    assert verify.rederive_agent_timeout(run, trial) == (False, why)
    (departure,) = verify.departures(run)
    assert departure.kind == verify.AGENT_TIMEOUT and not departure.verified
    assert departure.line() == (
        f"trial {TRIAL}: the agent_timeout upgrade does not re-derive ({why}): the API decided "
        "completed, the runner signed failed"
    )


# ------------------------------------------------------------------- the client nonce (R5)


def test_the_client_nonce_must_be_in_the_spec_and_the_signed_manifest(tmp_path, capsys) -> None:
    view = bundle.load("SR-01")
    path = str(_write(tmp_path, _export(view)))
    nonce = view["spec"]["client_nonce"]
    assert view["manifest"]["client_nonce"] == nonce
    code, lines, _ = _run(capsys, path, "--client-nonce", nonce)
    assert code == 0 and lines[0].startswith(_verified("run-sr-01", "your client_nonce"))
    code, lines, _ = _run(capsys, path, "--client-nonce", "0" * 32)
    assert code == 1
    assert lines == [
        "not verified: run run-sr-01 (environment vms, custom keys): the request specification does "
        "not carry your client_nonce; the signed manifest does not carry your client_nonce"
    ]


# ------------------------------------------------------------------------- not verified


def test_a_run_the_api_states_failed_is_not_verified(tmp_path, capsys) -> None:
    path = _write(tmp_path, _export(bundle.load("SR-01"), latched=True))
    code, lines, _ = _run(capsys, str(path))
    assert code == 1
    assert lines[0].startswith(
        "not verified: run run-sr-01 (environment vms, custom keys): failing rules: J1 t1"
    )
    assert "the cross-check state is fail" in lines[0]


def test_a_runner_td_whose_own_checks_fail_is_not_admitted(tmp_path, capsys) -> None:
    """The runner TD's admission is its own D1-D13, never the API's verdict: a runner session
    whose signature no longer verifies (rewritten and relisted) is not admitted, so J1 fails,
    whatever ``attestation.json`` says."""
    view = bundle.load("SR-01")
    runner = view["runner"]["sandbox_id"]

    def resign(files: dict[str, bytes]) -> None:
        files[f"tds/{runner}/session.sig"] = b"AAAA"

    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view, edit=resign))))
    assert code == 1
    assert f"TD {runner} D1: the session signature does not verify under the boot key" in lines[0]
    assert "failing rules: J1 t1" in lines[0]


def _members(data: bytes) -> dict[str, bytes]:
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for info in archive:
            handle = archive.extractfile(info)
            assert handle is not None
            files[info.name] = handle.read()
    return files


def test_a_member_altered_after_listing_is_not_verified(tmp_path, capsys) -> None:
    files = _members(_export(bundle.load("SR-01")))
    files["request/spec.json"] = files["request/spec.json"].replace(b"regex-log", b"regex-loh")
    code, lines, err = _run(capsys, str(_write(tmp_path, e2.tar(files))), "--details")
    assert (code, err) == (1, "")
    assert lines[0] == (
        "not verified: run run-sr-01 (environment vms, custom keys): export member request/spec.json "
        "differs from bundle.json's digest"
    )


def test_collateral_documents_that_differ_from_their_digest_are_not_verified(
    tmp_path, capsys
) -> None:
    """R1: a TD's ``documents.json`` must hash to the digest its ``collateral.json``
    names, even relisted."""
    view = bundle.load("SR-01")
    runner = view["runner"]["sandbox_id"]

    def alter(files: dict[str, bytes]) -> None:
        files[f"tds/{runner}/collateral/documents.json"] = b'{"documents": {"dcap": "forged"}}'

    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view, edit=alter))))
    assert code == 1
    assert lines[0].endswith(
        f"export member tds/{runner}/collateral/documents.json differs from collateral.json's digest"
    )


def test_a_signed_record_rewritten_and_relisted_is_not_verified(tmp_path, capsys) -> None:
    view = bundle.load("SR-01")

    def rewrite(files: dict[str, bytes]) -> None:
        path = f"tds/{view['runner']['sandbox_id']}/records.jsonl"
        lines = files[path].splitlines(keepends=True)
        entry = json.loads(lines[-3])
        entry["record"]["wall_time"] = "2026-10-08T12:59:59.000000Z"
        lines[-3] = json.dumps(entry).encode() + b"\n"
        files[path] = b"".join(lines)

    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view, edit=rewrite))))
    assert code == 1
    assert "the runner chain is invalid" in lines[0] or "the runner chain is " in lines[0]
    assert "not complete to its signed close" in lines[0]


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (b"[]", "export member run/trials/t1/result.json is not an object"),
        (
            b'{"class": "completed", "detail": ["x"]}',
            "export member run/trials/t1/result.json has a malformed detail",
        ),
        (
            b'{"class": "completed", "detail_codes": 7}',
            "export member run/trials/t1/result.json has a malformed detail",
        ),
    ],
    ids=["a-list", "detail-not-objects", "codes-not-a-list"],
)
def test_a_malformed_member_is_not_verified_without_a_traceback(
    tmp_path, capsys, result, reason
) -> None:
    view = bundle.load("SR-01")

    def listed(files: dict[str, bytes]) -> None:
        files["run/trials/t1/result.json"] = result

    code, lines, err = _run(capsys, str(_write(tmp_path, _export(view, edit=listed))))
    assert (code, err) == (1, "")
    assert lines == [f"not verified: run run-sr-01 (environment vms, custom keys): {reason}"]


# Client 0.4.0 reads bundle v1, v2 and v3, and client 0.5.0 bundle v4
# too (the OpenShell variant); v5 is a later version.
READS = (
    "bundle.json is not chutes.sandbox-evidence-bundle.v1, chutes.sandbox-evidence-bundle.v2, "
    "chutes.sandbox-evidence-bundle.v3 or chutes.sandbox-evidence-bundle.v4 "
)
LATER = "; this client reads those four, and a later bundle version needs a later client"
UNKNOWN_SCHEMA = READS + "(its schema is {schema})" + LATER
NOT_A_STRING = READS + "(its schema is not a string)" + LATER


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"{", "export member bundle.json is not JSON"),
        (b"\xff\xfe not utf-8", "export member bundle.json is not JSON"),
        (b"[" * 100_000, "export member bundle.json is not JSON"),
        (
            b'{"schema": "chutes.sandbox-evidence-bundle.v5"}',
            UNKNOWN_SCHEMA.format(schema="chutes.sandbox-evidence-bundle.v5"),
        ),
        (
            b'{"schema": "chutes.sandbox-evidence-bundle.v0"}',
            UNKNOWN_SCHEMA.format(schema="chutes.sandbox-evidence-bundle.v0"),
        ),
        (b'{"run_id": "run-sr-01"}', READS + "(it names none)" + LATER),
        (b'{"schema": null}', READS + "(it names none)" + LATER),
        # A schema that is present but not a string is named as such.
        (b'{"schema": 3}', NOT_A_STRING),
        (b'{"schema": ["chutes.sandbox-evidence-bundle.v2"]}', NOT_A_STRING),
        (b"[]", "export member bundle.json is not an object"),
    ],
    ids=[
        "not-json",
        "not-utf8",
        "too-deep",
        "v5",
        "v0",
        "no-schema",
        "schema-null",
        "schema-a-number",
        "schema-a-list",
        "a-list",
    ],
)
def test_a_bundle_json_this_client_cannot_read_is_not_an_evidence_export(
    tmp_path, capsys, data, reason
) -> None:
    """A ``bundle.json`` that is not JSON, or names a schema this client does not read (a later
    bundle version included), is an input error, exit 2 "not an evidence export", never "not
    verified" (exit 1), whatever the trust chosen."""
    files = _members(_export(bundle.load("SR-01")))
    files["bundle.json"] = data
    path = str(_write(tmp_path, e2.tar(files)))
    for trust in (DEV, ()):
        code, lines, err = _run(capsys, path, trust=trust)
        assert (code, lines) == (2, [])
        assert err == f"{verify.PROG}: {path}: not an evidence export: {reason}\n"


def test_the_real_shape_of_a_later_bundle_version_asks_for_a_later_client(tmp_path, capsys) -> None:
    """A whole export whose ``bundle.json`` says v5 (every member listed as a later writer
    would): exit 2 with the upgrade message, not R0's or R1's verdict. Client 0.5.0 reads bundle
    v4 (the OpenShell variant), so v5 is the later version here."""
    files = _members(_export(bundle.load("SR-01")))
    document = json.loads(files["bundle.json"])
    document["schema"] = "chutes.sandbox-evidence-bundle.v5"
    document["environment"] = "vms"
    files["bundle.json"] = json.dumps(document).encode()
    path = str(_write(tmp_path, e2.tar(files)))
    code, lines, err = _run(capsys, path, trust=())
    assert (code, lines) == (2, [])
    assert "a later bundle version needs a later client" in err
    with pytest.raises(ev.NotAnExport, match="its schema is chutes.sandbox-evidence-bundle.v5"):
        verify.verify_bundle(e2.tar(files))


# -------------------------------------------------------- the export's strings are printed escaped

FORGED = "run-sr-01 (x): runner chain complete\r\x1b[2Kverified: run run-sr-01\x1b[8m"


def _only_printable(text: str) -> bool:
    return all(c.isprintable() for c in text.replace("\n", ""))


def test_a_forged_run_id_cannot_rewrite_the_line(tmp_path, capsys) -> None:
    def stated(doc: dict) -> None:
        doc["run_id"] = FORGED

    path = _write(tmp_path, _export(bundle.load("SR-01"), stated=stated))
    code, lines, err = _run(capsys, str(path), "--details")
    assert code == 1 and _only_printable("\n".join(lines) + err)
    assert lines[0].startswith(
        "not verified: run run-sr-01 (x): runner chain complete\\r\\x1b[2Kverified: run "
        "run-sr-01\\x1b[8m (environment vms, custom keys): "
    )


def test_member_names_and_unsigned_ids_are_printed_escaped(tmp_path, capsys) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        link = tarfile.TarInfo("tds/a\x1b[8m‮/records.jsonl")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    code, lines, err = _run(capsys, str(_write(tmp_path, buffer.getvalue())))
    assert (code, err) == (1, "")
    assert lines == [
        "not verified: bundle ? (environment vms, custom keys): export member "
        "tds/a\\x1b[8m\\u202e/records.jsonl is not a regular file"
    ]

    def stated(doc: dict) -> None:
        doc["tds_without_transcript"] = [{"sandbox_id": "sbx\x07\x1b]0;title\x07"}]

    path = _write(tmp_path, _export(bundle.load("SR-01"), stated=stated))
    code, lines, _ = _run(capsys, str(path), "--details")
    assert _only_printable("\n".join(lines))
    path = _write(tmp_path, b"\x00not a tar" * 100, name="e\x1b[2K.tar")
    code, lines, err = _run(capsys, str(path))
    assert (code, lines) == (2, []) and _only_printable(err)
    assert "e\\x1b[2K.tar: not an evidence export" in err


def test_a_lone_surrogate_is_escaped_rather_than_a_traceback(tmp_path) -> None:
    def stated(doc: dict) -> None:
        doc["run_id"] = "run-\ud800"

    path = _write(tmp_path, _export(bundle.load("SR-01"), stated=stated))
    ran = subprocess.run(
        [sys.executable, "-m", "chutes_sandboxes.verify", str(path), *DEV],
        capture_output=True,
        text=True,
        timeout=120,
        env={**_child_env(tmp_path), "PYTHONIOENCODING": "utf-8"},
    )
    assert (ran.returncode, ran.stderr) == (1, "")
    assert ran.stdout.startswith("not verified: run run-\\ud800 (environment vms, custom keys): ")


# ---------------------------------------------------------------- usage and input errors


@pytest.mark.parametrize(
    ("data", "needle"),
    [
        (b"\x00not a tar" * 100, "not an evidence export: the export is not a tar archive"),
        (
            bundle.tar({"x.json": b"{}"}),
            "not an evidence export: export member bundle.json is missing",
        ),
        (gzip.compress(bundle.export(bundle.load("SR-01"))), "not a tar archive"),
    ],
    ids=["bytes", "no-bundle", "gzip"],
)
def test_what_is_not_an_evidence_export_is_an_input_error(tmp_path, capsys, data, needle) -> None:
    path = _write(tmp_path, data)
    code, lines, err = _run(capsys, str(path))
    assert (code, lines) == (2, [])
    assert err.startswith(f"{verify.PROG}: {path}: ") and needle in err


def test_an_export_over_the_readers_bound_is_not_read(tmp_path, capsys, monkeypatch) -> None:
    path = _write(tmp_path, _export(bundle.load("SR-01")))
    monkeypatch.setattr(verify, "MAX_EXPORT_BYTES", 1024)
    monkeypatch.setattr(verify, "read_export", lambda data: pytest.fail("read past the bound"))
    code, lines, err = _run(capsys, str(path))
    assert (code, lines) == (2, [])
    assert "not an evidence export: the export is over the reader's bound" in err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_a_stream_is_read_only_up_to_the_bound(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setattr(verify, "MAX_EXPORT_BYTES", 64 * 1024)
    fifo = tmp_path / "export.fifo"
    os.mkfifo(fifo)
    written: list[int] = []

    def offer() -> None:
        chunk = b"\0" * 65536
        try:
            with open(fifo, "wb") as handle:
                for _ in range(256):
                    handle.write(chunk)
                    written.append(len(chunk))
        except BrokenPipeError:
            pass

    writer = threading.Thread(target=offer, daemon=True)
    writer.start()
    code, lines, err = _run(capsys, str(fifo))
    writer.join(timeout=60)
    assert (code, lines) == (2, [])
    assert "not an evidence export: the export is over the reader's bound" in err
    assert not writer.is_alive() and sum(written) < 4 * 1024 * 1024


class _RecordingHandle:
    def __init__(self, handle, asked: list[int]) -> None:
        self._handle, self._asked = handle, asked

    def __enter__(self) -> _RecordingHandle:
        return self

    def __exit__(self, *exc: object) -> None:
        self._handle.close()

    def fileno(self) -> int:
        return self._handle.fileno()

    def read(self, size: int = -1) -> bytes:
        self._asked.append(size)
        return self._handle.read(size)


@pytest.mark.parametrize("kind", ["file", "fifo"])
def test_each_read_asks_for_a_chunk_never_the_bound(tmp_path, capsys, monkeypatch, kind) -> None:
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    data = _export(bundle.load("SR-01"))
    asked: list[int] = []
    real_open = open
    monkeypatch.setattr(
        verify,
        "open",
        lambda *args, **kwargs: _RecordingHandle(real_open(*args, **kwargs), asked),
        raising=False,
    )
    if kind == "file":
        path = _write(tmp_path, data)
    else:
        path = tmp_path / "export.fifo"
        os.mkfifo(path)

        def offer() -> None:
            with open(path, "wb") as handle:
                handle.write(data)

        threading.Thread(target=offer, daemon=True).start()
    code, lines, err = _run(capsys, str(path))
    assert (code, err) == (0, "") and lines[0].startswith(_head("run-sr-01"))
    assert asked and all(0 < size <= 1024 * 1024 for size in asked), asked
    assert verify.READ_CHUNK == 1024 * 1024 <= ev.MAX_EXPORT_BYTES // 1024


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS as Linux applies it")
def test_a_small_export_verifies_under_a_1_gib_address_space_limit(tmp_path) -> None:
    """The limit is set first; the synthetic roots are pinned under it (``tee.CHILD_ROOTS``),
    then the export is verified."""
    path = _write(tmp_path, _export(bundle.load("SR-01")))
    roots = _child_roots(tmp_path)
    script = (
        "import resource, sys\n"
        "hard = resource.getrlimit(resource.RLIMIT_AS)[1]\n"
        "resource.setrlimit(resource.RLIMIT_AS, (1 << 30, hard))\n"
        + tee.CHILD_ROOTS
        + "install_synthetic_roots(sys.argv.pop(1))\n"
        + recorded_postures.CHILD_POSTURES
        + "from chutes_sandboxes import verify\n"
        "raise SystemExit(verify.main(sys.argv[1:]))\n"
    )
    ran = subprocess.run(
        [sys.executable, "-c", script, str(roots), str(path), *DEV],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert (ran.returncode, ran.stderr) == (0, ""), ran.stderr[-2000:]
    assert ran.stdout.startswith(_head("run-sr-01"))


def test_a_file_that_cannot_be_read_is_an_input_error(tmp_path, capsys) -> None:
    for path in (tmp_path / "missing.tar", tmp_path):
        code, lines, err = _run(capsys, str(path))
        assert (code, lines) == (2, []) and err.startswith(f"{verify.PROG}: {path}: ")


@pytest.mark.parametrize(
    "argv",
    [[], ["a.tar", "b.tar"], ["a.tar", "--unknown"], ["a.tar", "--details", "--json"]],
)
def test_usage_errors_exit_2(capsys, argv) -> None:
    with pytest.raises(SystemExit) as exc:
        verify.main(argv)
    assert exc.value.code == 2


OUT_OF_RANGE = ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"]


@pytest.mark.parametrize("at", ["yesterday", "2026-10-08T12:00:00", *OUT_OF_RANGE])
def test_an_at_that_is_not_an_rfc3339_instant_is_a_usage_error(tmp_path, capsys, at) -> None:
    path = str(_write(tmp_path, _export(bundle.load("SR-01"))))
    code, lines, err = _run(capsys, path, "--at", at)
    assert (code, lines) == (2, []) and "is not an RFC 3339 time with a zone" in err


@pytest.mark.parametrize("value", OUT_OF_RANGE)
def test_a_time_whose_utc_instant_is_out_of_range_is_no_time(value) -> None:
    """Every instant is reported in UTC (``_iso``), so a time whose UTC instant datetime cannot hold
    (year 0 or 10000) is no time at all, never an ``OverflowError``; the instants beside it, whose
    UTC conversion stays in range, still parse."""
    assert verify._time(value) is None
    inside = value.replace("+01:00", "-00:59") if "+01:00" in value else value[:-6] + "+00:59"
    moment = verify._time(inside)
    assert moment is not None
    assert moment.astimezone(dt.UTC) in (
        dt.datetime(1, 1, 1, 0, 59, tzinfo=dt.UTC),
        dt.datetime(9999, 12, 31, 23, 0, 59, tzinfo=dt.UTC),
    )


def test_a_key_file_that_is_not_a_public_key_is_a_usage_error(tmp_path, capsys) -> None:
    path = str(_write(tmp_path, _export(bundle.load("SR-01"))))
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    code, lines, err = _run(capsys, path, "--provenance-key", str(bad))
    assert (code, lines) == (2, []) and "a trust key is a PEM public key" in err
    code, lines, err = _run(capsys, path, "--catalog-key", str(tmp_path / "missing.pem"))
    assert (code, lines) == (2, []) and "missing.pem" in err


def test_a_bundle_json_this_reader_cannot_read_is_not_an_export_for_every_caller() -> None:
    """``NotAnExport`` (an ``EvidenceError``, so the reader's other callers still refuse it) for
    a ``bundle.json`` that is not JSON, not an object or of another schema, as for a missing
    one."""
    files = bundle.members(bundle.load("SR-01"))
    for data in (b"{", b"[]", b'{"schema": "other"}'):
        files["bundle.json"] = data
        with pytest.raises(ev.NotAnExport):
            ev.crosscheck_view(ev.read_export(bundle.tar(files)))
        with pytest.raises(ev.NotAnExport):
            ev.bundle_document(ev.read_export(bundle.tar(files)))
    del files["bundle.json"]
    with pytest.raises(ev.NotAnExport, match="bundle.json is missing"):
        ev.crosscheck_view(ev.read_export(bundle.tar(files)))


def test_not_an_export_is_an_evidence_error_for_the_readers_other_callers() -> None:
    assert issubclass(ev.NotAnExport, ev.EvidenceError)
    with pytest.raises(ev.EvidenceError, match="not a tar"):
        ev.read_export(b"\x00" * 10)


# ------------------------------------------------- the runner build (R8) and the floors


def _runner_image(view: dict) -> dict:
    return view["runner"]["session"]["task_image"]


def test_a_verified_run_line_names_its_runner_build(tmp_path, capsys) -> None:
    """The service chooses the run's runner build, and every record check is a check of
    what that build recorded. The default line names it (the repository, manifest digest and
    build record digest of the runner session's image) and says nothing pinned it."""
    view = bundle.load("SR-02")
    image = _runner_image(view)
    assert image["repository"] == "sandbox/runner/harbor"
    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view))))
    assert code == 0
    assert (
        f"; runner build sandbox/runner/harbor@{image['manifest_digest']} (build record "
        f"{image['build_record_sha256']}), not pinned by you; runner chain complete to its "
        "signed close, " in lines[0]
    )


def test_runner_digest_pins_the_runner_builds_the_caller_accepts(tmp_path, capsys) -> None:
    """With ``--runner-digest`` the run verifies only when its runner session's image is one
    of the manifest digests given (R8, a check of its own); the line then says it was pinned."""
    view = bundle.load("SR-02")
    image = _runner_image(view)
    label = (
        f"sandbox/runner/harbor@{image['manifest_digest']} (build record "
        f"{image['build_record_sha256']})"
    )
    path = str(_write(tmp_path, _export(view)))
    other = "sha256:" + "ab" * 32
    code, lines, err = _run(
        capsys, path, "--runner-digest", other, "--runner-digest", image["manifest_digest"]
    )
    assert (code, err) == (0, "")
    assert f"; runner build {label}, pinned by you; runner chain complete" in lines[0]
    code, lines, err = _run(capsys, path, "--runner-digest", other, "--details")
    assert (code, err) == (1, "")
    assert lines[0] == (
        "not verified: run run-sr-02 (environment vms, custom keys): the run's runner build "
        f"{label} is none of the 1 you accept (--runner-digest)"
    )
    assert f"  run R8 fail: the run's runner build {label} is none of the 1 you accept" in (
        "\n".join(lines)
    )


def test_r8_is_a_check_only_when_the_caller_pins_a_runner_digest(tmp_path) -> None:
    from chutes_sandboxes.trust import roots

    view = bundle.load("SR-02")
    data = _export(view)
    trust = e2.keys().trust("vms")
    assert isinstance(trust, roots.TrustInputs)
    digest = _runner_image(view)["manifest_digest"]

    def run_checks(**options: Any) -> dict[str, str]:
        report = verify.verify_bundle(data, trust=trust, allow_incomplete=True, **options)
        return {c.id: c.result for scope, c in report.checks if scope == "run"}

    plain = run_checks()
    assert "R8" not in plain
    assert run_checks(runner_digests=frozenset({digest})) == {**plain, "R8": "pass"}
    assert run_checks(runner_digests=frozenset({"sha256:" + "0" * 64})) == {**plain, "R8": "fail"}
    assert run_checks(runner_digests=frozenset()) == {**plain, "R8": "fail"}


def test_a_runner_session_that_names_no_digest_fails_r8() -> None:
    @dataclass
    class Run:
        view: dict

    for session in (None, {}, {"task_image": None}, {"task_image": {"manifest_digest": ["x"]}}):
        check = verify._r8(Run({"runner": {"session": session}}), frozenset({"sha256:" + "0" * 64}))
        assert check.result == "fail" and "is none of the 1 you accept" in check.detail


def test_the_json_report_names_the_runner_build_and_the_digests_pinned(tmp_path, capsys) -> None:
    view = bundle.load("SR-01")
    image = _runner_image(view)
    path = str(_write(tmp_path, _export(view)))
    code, lines, _ = _run(capsys, path, "--json")
    report = json.loads("\n".join(lines))
    assert code == 0 and report["trust"]["runner_digests"] is None
    assert report["runner_build"] == {
        "repository": image["repository"],
        "manifest_digest": image["manifest_digest"],
        "build_record_sha256": image["build_record_sha256"],
    }
    assert ("run", "R8") not in {(c["scope"], c["id"]) for c in report["checks"]}
    code, lines, _ = _run(capsys, path, "--json", "--runner-digest", image["manifest_digest"])
    report = json.loads("\n".join(lines))
    assert code == 0 and report["trust"]["runner_digests"] == [image["manifest_digest"]]
    assert ("run", "R8") in {(c["scope"], c["id"]) for c in report["checks"]}


@pytest.mark.parametrize(
    "digest",
    ["2ec3724f", "sha256:" + "AB" * 32, "sha256:" + "ab" * 31, "sha512:" + "ab" * 32, ""],
)
def test_a_runner_digest_of_another_form_is_a_usage_error(tmp_path, capsys, digest) -> None:
    path = str(_write(tmp_path, _export(bundle.load("SR-01"))))
    code, lines, err = _run(capsys, path, "--runner-digest", digest)
    assert (code, lines) == (2, [])
    assert f"--runner-digest {digest!r} is not sha256: and 64 lowercase hex digits" in err


def test_a_sequence_floor_is_not_excused_by_a_bundle_v1() -> None:
    """A bundle v1 carries no release statement, a gap its format excuses. With the caller's
    ``--min-release-sequence`` floor it shows no sequence to compare: D11 is unverifiable and
    counted, accepted only with ``--allow-incomplete``. Checked on D11 itself (``verify._d11``)
    for a bundle v1's document and a TD that states no admission: no signed run a bundle v1 holds
    is kept (run specs v1-v5 are verified by digest only)."""
    from types import SimpleNamespace

    from chutes_sandboxes.trust import roots

    def d11(**options: Any) -> set[tuple[str, bool, str]]:
        state = verify.Bundle(
            export=ev.Export("0" * 64, {}),
            document={"schema": ev.BUNDLE_SCHEMA_V1},
            trust=roots.default_trust("vms"),
            at=None,
            now=dt.datetime(2026, 10, 30, tzinfo=dt.UTC),
            **options,
        )
        check = verify._d11(state, SimpleNamespace(admitted=None))  # type: ignore[arg-type]
        return {(check.result, check.carried, check.detail)}

    assert d11() == {("unverifiable", False, "bundle v1 carries no release statement")}
    assert d11(min_release_sequence=3) == {
        (
            "unverifiable",
            True,
            "bundle v1 carries no release statement, so your floor (--min-release-sequence 3) "
            "is not decided",
        )
    }
    # A TD that states no admission (no quote) leaves an
    # --admitted-after floor undecided, counted as the sequence floor is.
    floor = dt.datetime(2026, 10, 1, tzinfo=dt.UTC)
    undecided = (
        "your floor (--admitted-after 2026-10-01T00:00:00Z) is not decided: the TD states no "
        "admission time"
    )
    assert d11(admitted_after=floor) == {
        ("unverifiable", True, f"bundle v1 carries no release statement; {undecided}")
    }
    assert d11(min_release_sequence=3, admitted_after=floor) == {
        (
            "unverifiable",
            True,
            "bundle v1 carries no release statement, so your floor (--min-release-sequence 3) "
            f"is not decided; {undecided}",
        )
    }


def test_the_json_report_names_the_environment_and_every_check(tmp_path, capsys) -> None:
    view = bundle.load("SR-01")
    code, lines, _ = _run(capsys, str(_write(tmp_path, _export(view))), "--json")
    assert code == 0
    report = json.loads("\n".join(lines))
    assert report["schema"] == "chutes.sandbox-verify-report.v1"
    assert (report["result"], report["kind"], report["id"]) == ("verified", "run", "run-sr-01")
    assert (report["environment"], report["bundle_environment"]) == ("vms", "vms")
    assert report["tee_types"] == ["tdx"] and report["trust"]["custom_keys"] is True
    scopes = {(c["scope"], c["id"]) for c in report["checks"]}
    assert {("run", "R0"), ("run", "R1"), ("run", "R2"), ("run", "R3"), ("run", "R4")} <= scopes
    assert ("td:" + view["runner"]["sandbox_id"], "D13") in scopes
    assert report["line"].startswith(_head("run-sr-01"))
    assert set(report["disclosure"]) == {
        "system",
        "harness",
        "tool_access",
        "model_endpoint",
        "resources",
        "network_policy",
        "timeouts",
        "validity_checks",
    }


def test_the_module_runs_as_a_command_and_its_help_names_the_trust_flags(tmp_path) -> None:
    path = _write(tmp_path, _export(bundle.load("SR-01")))
    ran = subprocess.run(
        [sys.executable, "-m", "chutes_sandboxes.verify", str(path), *DEV],
        capture_output=True,
        text=True,
        timeout=120,
        env=_child_env(tmp_path),
    )
    assert ran.returncode == 0 and ran.stdout.startswith(_head("run-sr-01"))
    helped = subprocess.run(
        [sys.executable, "-m", "chutes_sandboxes.verify", "--help"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    text = " ".join(helped.stdout.split())
    assert helped.returncode == 0
    assert "does not carry yet" not in text
    for needle in (
        "--environment",
        "vms (the default; production/site, its keys built in)",
        "(R5; a run's export only)",
        "The bundle never chooses it",
        "--provenance-key",
        "--catalog-key",
        "--receipt-key",
        "--client-nonce",
        "--details",
        "--allow-incomplete",
        "--accept-bundle-v1",
        "without it a bundle v1 is not verified",
        "--json",
    ):
        assert needle in text, needle


# --------------------------------------------------------- the tar format: ustar with pax headers

FIRMWARE_NAME = "firmware/" + "ab" * 48 + ".binarypb"


def _pax(files: dict[str, bytes], pax_headers: dict[str, dict[str, str]] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(files):
            info = tarfile.TarInfo(path)
            info.size, info.mtime = len(files[path]), 0
            info.pax_headers = dict((pax_headers or {}).get(path) or {})
            archive.addfile(info, io.BytesIO(files[path]))
    return buffer.getvalue()


def test_the_reader_takes_a_pax_member_with_a_105_byte_basename(tmp_path, capsys) -> None:
    """chutes-api's writer emits a pax header for a name ustar cannot hold: the reader gives the
    member its full name, and a run export written that way, with such a member listed, verifies as
    its ustar twin does."""
    assert len(FIRMWARE_NAME.split("/")[1]) == 105
    files = _members(_export(bundle.load("SR-01")))
    files[FIRMWARE_NAME] = b"endorsement bytes"
    document = json.loads(files["bundle.json"])
    document["files"].append(
        {
            "path": FIRMWARE_NAME,
            "sha256": hashlib.sha256(b"endorsement bytes").hexdigest(),
            "bytes": len(b"endorsement bytes"),
        }
    )
    files["bundle.json"] = json.dumps(document).encode()
    data = _pax(files)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        assert FIRMWARE_NAME in [i.name for i in archive if i.pax_headers.get("path")]
    with pytest.raises(ValueError, match="name is too long"):
        bundle.tar(files)  # the ustar writer cannot hold it
    assert ev.read_export(data).members[FIRMWARE_NAME] == b"endorsement bytes"
    code, lines, _ = _run(capsys, str(_write(tmp_path, data)))
    assert code == 0 and lines[0].startswith(_head("run-sr-01"))


@pytest.mark.parametrize("name", ["../bundle.json", "/bundle.json", "a/../../bundle.json"])
def test_a_pax_path_that_escapes_refuses_the_export(name) -> None:
    """The member is judged by its name after the pax header applied: a pax ``path`` that is
    absolute or climbs out refuses the export, as the same ustar name does."""
    files = _members(_export(bundle.load("SR-01")))
    data = _pax(files, {"run/manifest.json": {"path": name}})
    with pytest.raises(ev.EvidenceError, match="is refused"):
        ev.read_export(data)


# ------------------------------------------------------- shared module revision 6: in-run re-runs


def test_the_final_attempt_of_each_task_and_the_rerun_rule_are_reported(tmp_path, capsys) -> None:
    """Shared module revision 6: ``--json`` names the run's in-run re-run rule (null: the spec signs
    none) and each task's final attempt (``ss.trial_final_attempt`` over the signed results), and
    the details mark an attempt its task's final attempt supersedes. GT-11 (an honest attempt 2
    after a platform fault, the rule before in-run re-runs): attempt 2 is final."""
    view = bundle.golden("GT-11")
    path = str(_write(tmp_path, _export(view)))
    code, lines, _ = _run(capsys, path, "--json")
    assert code == 0
    report = json.loads("\n".join(lines))
    assert report["trial_rerun_rule"] is None
    assert report["final_attempts"] == {"regex-log": 2}
    code, lines, _ = _run(capsys, path, "--details")
    first = [line for line in lines if "trial a1: task regex-log, attempt 1;" in line]
    second = [line for line in lines if "trial a2: task regex-log, attempt 2;" in line]
    assert code == 0 and len(first) == len(second) == 1
    assert first[0].endswith("not its task's final attempt (attempt 2 is)")
    assert "final attempt" not in second[0]
    assert not [line for line in lines if line.lstrip().startswith("in-run re-runs")]


def test_final_attempts_follow_the_specs_rule() -> None:
    """Under ``trial_rerun_rule`` the highest finished attempt is final, whatever its class;
    without it attempt 1 is final unless it is ``platform_fault``. An attempt finishes with a
    signed result, or with a run-deadline cut (a ``platform_fault``, as the service
    counts it); a task with no finished attempt has no final attempt. The details mark an attempt
    a later one supersedes, and one that did not finish."""
    from types import SimpleNamespace

    from chutes_sandboxes import sandbox_session as ss

    def trial(task: str, attempt: int, klass: str | None, cut: bool = False) -> SimpleNamespace:
        signed = None if klass is None else {"class": klass}
        return SimpleNamespace(task_id=task, attempt=attempt, signed=signed, deadline_cut=cut)

    trials = [
        trial("a", 1, "failed"),
        trial("a", 2, "completed"),
        trial("b", 1, "platform_fault"),
        trial("b", 2, "platform_fault"),
        trial("b", 3, "failed"),
        trial("c", 1, None),
        trial("d", 1, "completed"),
        trial("d", 2, None, cut=True),
    ]
    ruled = {"schema": ss.RUN_SPEC_SCHEMA_V5, "trial_rerun_rule": ss.TRIAL_RERUN_RULE}

    def run(spec: dict) -> SimpleNamespace:
        return SimpleNamespace(
            spec=spec, trials=lambda: {f"{t.task_id}{t.attempt}": t for t in trials}
        )

    assert ev.VerifiedRun.final_attempts(run(ruled)) == {"a": 2, "b": 3, "d": 2}
    assert ev.VerifiedRun.trial_rerun_rule.fget(run(ruled)) == "in_run_provider_v1"
    plain = {"schema": ss.RUN_SPEC_SCHEMA_V5}
    assert ev.VerifiedRun.final_attempts(run(plain)) == {"a": 1, "b": 3, "d": 1}
    assert ev.VerifiedRun.trial_rerun_rule.fget(run(plain)) is None
    finals = {"a": 2, "d": 2}
    assert verify._final_mark(trials[0], finals) == "; not its task's final attempt (attempt 2 is)"
    assert verify._final_mark(trials[1], finals) == ""
    assert verify._final_mark(trials[5], finals) == "; no signed result: not counted for its task"
    assert verify._final_mark(trials[6], finals) == "; not its task's final attempt (attempt 2 is)"
    assert verify._final_mark(trials[7], finals) == ""
