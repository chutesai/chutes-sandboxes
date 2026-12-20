"""The seeding tool's console mode with pinned Harbor and the fake, its oracle-run mode against
the fake's ``POST /v1/runs``, and unit canary scans."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import importlib.util
import json
import logging
import shutil
from pathlib import Path

import pytest
from chutes_sandboxes_runner import seed as seed_mod
from chutes_sandboxes_runner.evidence import EVIDENCE_SCHEMA, RECORD_SCHEMA

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256
from chutes_sandboxes.catalog import (
    LABELS,
    CatalogError,
    evidence_tree,
    load_catalog,
    validate_catalog,
)
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.plans import hosted_plan, plan_sha256
from tests.conftest import REPO_ROOT
from tests.fakes import bundle
from tests.fakes.fake_api import PASSWORD, RUNNER_TOKEN, write_platform_endpoints
from tests.fakes.harbor_tasks import make_task

pytestmark = pytest.mark.anyio
RECOMMENDED = [{"host": "pypi.org", "ports": [443]}]
HELLO_SHA = "c" * 64
HELLO_DIGEST = "sha256:" + "5" * 64
TB2_PIN = "69671fbaac6d67a7ef0dfec016cc38a64ef7a77c"
RUNNER_SHA = "7" * 64
# The release every signed seed-run fixture's sessions name (TDX, tests/fixtures/seed_runs/).
FIXTURE_RELEASE = "5a4d0b1e-2f6c-4e8a-9b3d-7c1e0f2a4b6d"


def _identity(set_id: str, task_id: str, variant: str, sha: str, digest: str) -> dict:
    return {
        "kind": "build",
        "repository": f"sandbox/tasks/{set_id}/{task_id}/{variant}",
        "manifest_digest": digest,
        "build_record_sha256": sha,
    }


class Seeding:
    """A TB2 candidate with ``hello-world`` materialized under a tasks root, its build
    registered in the fake, and the tool's argv."""

    def __init__(self, stack, tmp_path: Path) -> None:
        self.stack, self.tmp = stack, tmp_path
        self.tasks_root = tmp_path / "tasks"
        self.task_dir = make_task(self.tasks_root / "terminal-bench-2", name="hello-world")
        self.tree = evidence_tree("harbor", "terminal-bench-2", task_dir=self.task_dir)
        identity = _identity(
            "terminal-bench-2", "hello-world", "agent_ready", HELLO_SHA, HELLO_DIGEST
        )
        self.identity = identity
        stack.registrations.append(
            {
                "sha": HELLO_SHA,
                "set_id": "terminal-bench-2",
                "task_id": "hello-world",
                "variant": "agent_ready",
                "repository": identity["repository"],
                "manifest_digest": HELLO_DIGEST,
            }
        )
        self.candidate = {
            "schema": "chutes.sandbox-candidate-catalog.v1",
            "sets": [
                {
                    "set_id": "terminal-bench-2",
                    "harness": "harbor",
                    "grading_mode": "shared",
                    "source": {
                        "kind": "git",
                        "repository": "https://example.test/tb2.git",
                        "commit": TB2_PIN,
                        "path": "",
                    },
                    "recommended_allow": list(RECOMMENDED),
                    "tasks": [
                        {
                            "task_id": "hello-world",
                            "path": "hello-world",
                            "tree_sha256": self.tree,
                            "tests_tree_sha256": "d" * 64,
                            "docker_image": "python:3.12-slim",
                            "images": {"agent_ready": identity, "grader_ready": None},
                        }
                    ],
                }
            ],
        }
        self.out = tmp_path / "out"
        self.sleeps: list[float] = []
        self.set_id = "terminal-bench-2"  # --set
        self.pin: str | None = None  # --candidate-sha256 when not the file's (_pin_signed)
        self.cohort = ("tdx", "r2")  # an accepting sweep's --cohort-tee, --cohort-release-id

    def write_candidate(self) -> tuple[Path, str]:
        path = self.tmp / "candidate.json"
        path.write_text(json.dumps(self.candidate, sort_keys=True))
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def argv(self, *extra: str, mode: str = "console", sweep: str = "accepting") -> list[str]:
        path, sha = self.write_candidate()
        sha = self.pin or sha
        argv = [
            "--mode",
            mode,
            "--sweep",
            sweep,
            "--candidate",
            str(path),
            "--candidate-sha256",
            sha,
            "--set",
            self.set_id,
            "--tasks",
            "hello-world",
            "--platform-endpoints",
            str(write_platform_endpoints(self.tmp / "platform.json")),
            "--api-url",
            "https://sandbox.test",
            "--password-file",
            str(self.tmp / "pw"),
            "--out-dir",
            str(self.out),
            "--tasks-root",
            str(self.tasks_root),
            "--trials-dir",
            str(self.tmp / "trials"),
        ]
        if sweep == "accepting":
            argv += ["--cohort-tee", self.cohort[0], "--cohort-release-id", self.cohort[1]]
        return argv + list(extra)

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)

    async def run(self, *extra: str, sizer=seed_mod.budget_sizing, **kw) -> int:
        args = seed_mod.parser().parse_args(self.argv(*extra, **kw))
        HOLDER.set_token(PASSWORD)
        try:
            return await seed_mod.run_seed(args, sizer=sizer, sleep=self.sleep, poll_seconds=0)
        finally:
            HOLDER.clear()

    def lines(self, kind: str, sweep: str = "accepting") -> list[dict]:
        path = self.out / f"{sweep}.{kind}.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def seeding(chutes_env, tmp_path, monkeypatch) -> Seeding:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    return Seeding(chutes_env, tmp_path)


def _listed_with(evidence: dict, identity: dict) -> dict:
    """The packaged task list with hello-world listed on ``evidence`` (the client's schema and
    the sandbox API's start checks, whose parity the sandbox API tests)."""
    doc = load_catalog()
    tb2 = next(s for s in doc["sets"] if s["set_id"] == "terminal-bench-2")
    tb2["tasks"].append(
        {
            "task_id": "hello-world",
            "image": {
                "repository": identity["repository"],
                "manifest_digest": identity["manifest_digest"],
                "build_record_sha256": identity["build_record_sha256"],
                "upstream_reference": None,
            },
            "grader_image": None,
            "evidence": evidence,
        }
    )
    return doc


async def test_console_seed_writes_a_keyed_line_on_the_hosted_plan(seeding) -> None:
    assert await seeding.run() == 0
    (sbx,) = seeding.stack.sandboxes.values()
    assert sbx.owner["kind"] == "console" and "run" not in sbx.create_body
    assert sbx.create_body["build_ref"] == HELLO_SHA  # the candidate's exact identity
    hosted = hosted_plan("harbor", "agent", "shared", RECOMMENDED)
    assert canonical_bytes(sbx.plan) == canonical_bytes(hosted)
    assert seeding.stack.requests[0]["route"] == "/v1/pins"  # the cohort guard comes first
    (line,) = seeding.lines("evidence")
    assert (line["schema"], line["sweep"], line["mode"]) == (
        EVIDENCE_SCHEMA,
        "accepting",
        "console",
    )
    evidence = line["evidence"]
    assert evidence["kind"] == "oracle" and evidence["ref"] == f"sandbox:{sbx.id}"
    assert evidence["reward_micros"] == 1_000_000
    assert evidence["key"] == {
        "task_id": "hello-world",
        "tree_sha256": seeding.tree,
        "agent_image": seeding.identity,
        "grader_image": None,
        "runtime": {
            "release_id": "r2",
            "measurement_name": "cpu-r2",
            "pin_set_sha256": hashlib.sha256(seeding.stack.pin_set).hexdigest(),
            "tee_type": "tdx",
        },
        "plans": {"agent": plan_sha256(hosted), "grader": None},
        "runner": None,
        "bundle_sha256": None,
    }
    validate_catalog(_listed_with(evidence, seeding.identity))
    (record,) = seeding.lines("records")
    assert (record["schema"], record["sweep"], record["outcome"]) == (
        RECORD_SCHEMA,
        "accepting",
        "finished",
    )
    assert record["class"] == "completed" and record["facts"]["tree_sha256"] == seeding.tree


def _wire(op: str, seq: int, stage: str, **data) -> dict:
    """An SL-09 transcript record in its wire shape (the event data under ``data``)."""
    return {"op": op, "seq": seq, "stage": stage, "data": data}


def _egress_records(sbx) -> None:
    """Verified egress records: an accepted contact in the agent and grading phases, denied
    names in both, and a setup summary whose denied names are unknown."""

    def accept(seq, conn_id, phase, name):
        return _wire(
            "egress_accept",
            seq,
            "accept",
            conn_id=conn_id,
            phase=phase,
            name=name,
            port=443,
            rule_index=0,
            authority=name,
            dialled_address="151.101.0.223",
        )

    def summary(seq, phase, denied):
        total = None if denied is None else sum(entry["count"] for entry in denied)
        return _wire(
            "egress_summary",
            seq,
            "outcome",
            phase=phase,
            accepted=0 if denied is None else 1,
            denied_total=total,
            denied=denied,
            udp_drops=None if denied is None else 0,
            icmp_drops=None if denied is None else 0,
        )

    sbx.records += [
        summary(900, "setup", None),
        accept(901, 1, "agent", "pypi.org"),
        summary(
            902,
            "agent",
            [{"reason": "not_allowed", "dest": "example.org", "port": 443, "count": 2}],
        ),
        accept(903, 2, "grading", "files.pythonhosted.org"),
        accept(904, 3, "grading", "files.pythonhosted.org"),
        summary(
            905,
            "grading",
            [{"reason": "not_allowed", "dest": "example.net", "port": 80, "count": 1}],
        ),
    ]


async def test_a_console_record_carries_the_observations_from_the_verified_views(seeding) -> None:
    """The trial record carries, per sandbox, the SL-10 summary, the allowed and denied contacts per
    phase from the verified transcript records, the verified session's storage mode and start-ack
    time; a fact that cannot be read is ``unavailable``, never a default."""
    from tests.fakes.fake_api import SL10_CHECKS

    seeding.stack.storage_mode = "scratch"  # not the fake's tmpfs default
    seeding.stack.issued_at = "2026-10-13T01:02:03Z"  # not the sandbox's creation time
    seeding.stack.on_sandbox = _egress_records
    assert await seeding.run() == 0
    (sbx,) = seeding.stack.sandboxes.values()
    assert sbx.created_at != "2026-10-13T01:02:03Z"
    (record,) = seeding.lines("records")
    assert set(record["observations"]) == {"agent"}  # shared grading: no grader sandbox
    agent = record["observations"]["agent"]
    assert agent["sandbox_id"] == sbx.id
    assert agent["storage"] == {"mode": "scratch", "tmpfs_bytes": 0}
    assert agent["start_ack"] == {"at": "2026-10-13T01:02:03Z", "source": "session.issued_at"}
    assert agent["sl10"] == {
        "result": "pass",
        "verified_at": "2026-10-13T01:02:03Z",
        "measurement_name": "cpu-r2",
        "pin_version": "fake-pins-1",
        "tcb_status": "UpToDate",
        "advisories": [],
        "checks": [{"id": check, "result": "pass"} for check in SL10_CHECKS],
        "pin_set_sha256": hashlib.sha256(seeding.stack.pin_set).hexdigest(),
    }
    contacts = agent["contacts"]
    assert contacts["transcript_state"] == sbx.transcript_state
    assert contacts["allowed"] == {
        "agent": [{"host": "pypi.org", "port": 443}],
        "grading": [{"host": "files.pythonhosted.org", "port": 443}],
    }
    assert contacts["denied"] == {
        "setup": {"unavailable": "the egress_summary's denied names are unknown"},
        "agent": [{"host": "example.org", "port": 443, "reason": "not_allowed", "count": 2}],
        "grading": [{"host": "example.net", "port": 80, "reason": "not_allowed", "count": 1}],
    }
    # The generator's split: the grading phase's denied names, and the oracle agent's.
    assert record["grading_denied"] == [{"host": "example.net", "port": 80}]
    assert record["agent_denied"] == [{"host": "example.org", "port": 443}]


async def test_observations_that_cannot_be_read_are_unavailable(seeding, monkeypatch) -> None:
    """No sandbox, an unverified session and an unreadable view or transcript each give an explicit
    ``unavailable`` with the reason."""
    from chutes_sandboxes.client import ApiError

    async def no_sandbox(ctx, task):
        return seed_mod.ConsoleRun("platform_fault", None, None, None, ["image_pull_failed"])

    monkeypatch.setattr(seed_mod, "_harbor_console", no_sandbox)
    assert await seeding.run() == 0
    assert [r["observations"] for r in seeding.lines("records")] == [
        {"agent": {"unavailable": "no agent sandbox"}}
    ] * 2
    ctx = _oracle_ctx(seeding)
    ctx.client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=seeding.stack.transport(),
    )
    try:
        created = await ctx.client.create_sandbox(
            {"build_ref": HELLO_SHA}, idempotency_key="k-observe"
        )
        sid = created["id"]
        seeding.stack.sandboxes[sid].attestation_state = "pending"
        observed, records = await seed_mod.observe_sandbox(ctx, "agent", sid)
        assert (
            observed["storage"] == observed["start_ack"] == {"unavailable": "no verified session"}
        )
        assert observed["sl10"]["result"] == "fail"
        assert records is not None and observed["contacts"]["allowed"] == {}

        async def refused(*args, **kwargs):
            raise ApiError(503, "unavailable", "the view is unavailable", retryable=True)

        monkeypatch.setattr(ctx.client, "attestation", refused)
        monkeypatch.setattr(ctx.client, "transcript", refused)
        observed, records = await seed_mod.observe_sandbox(ctx, "grader", sid)
        assert records is None
        for fact in ("sl10", "storage", "start_ack"):
            assert observed[fact]["unavailable"].startswith("attestation view: ")
        assert observed["contacts"]["unavailable"].startswith("transcript: ")
    finally:
        await ctx.client.aclose()


async def test_a_retained_session_with_a_failed_verdict_is_never_evidence(
    seeding, monkeypatch
) -> None:
    """The sandbox API serves the session it retained from a failed verification beside
    verdict ``fail``. Its storage mode and start-ack time stay unavailable, and the
    console key refuses it."""
    ctx = _oracle_ctx(seeding)
    ctx.client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=seeding.stack.transport(),
    )
    try:
        created = await ctx.client.create_sandbox(
            {"build_ref": HELLO_SHA}, idempotency_key="k-retained"
        )
        sid = created["id"]
        seeding.stack.sandboxes[sid].attestation_state = "verified"
        served = ctx.client.attestation

        async def retained(sandbox_id):
            view = await served(sandbox_id)
            assert isinstance(view["session"]["document"], dict)
            view["verdict"]["result"] = "fail"
            return view

        monkeypatch.setattr(ctx.client, "attestation", retained)
        observed, _records = await seed_mod.observe_sandbox(ctx, "agent", sid)
        assert observed["sl10"]["result"] == "fail"
        assert (
            observed["storage"] == observed["start_ack"] == {"unavailable": "no verified session"}
        )
        task = {"task_id": "t", "images": {"agent_ready": None, "grader_ready": None}}
        with pytest.raises(seed_mod.EvidenceError, match="no verified session"):
            await seed_mod.console_key(ctx, task, "0" * 64, sid, None)
    finally:
        await ctx.client.aclose()


SHARED_BOUNDARY = {
    "member": None,
    "mode": "shared_vm",
    "slot": None,
    "trust_domain": None,
}


@pytest.mark.parametrize("signed", ["isolated-v4", "shared-v4", "v4-without-boundary"])
async def test_a_console_key_comes_only_from_isolated_vms(seeding, monkeypatch, signed) -> None:
    """A console create names no boundary, so its sandbox is an isolated VM's. A verified
    session that names a shared VM, or a v4 session that names no
    boundary, gives no key (the client's rule, ``view_boundary_problem``); a v4 isolated one
    does, as every session before v4 (the fake's) does."""
    ctx = _oracle_ctx(seeding)
    ctx.client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=seeding.stack.transport(),
    )
    try:
        created = await ctx.client.create_sandbox(
            {"build_ref": HELLO_SHA}, idempotency_key=f"k-{signed}"
        )
        sid = created["id"]
        seeding.stack.sandboxes[sid].attestation_state = "verified"
        served = ctx.client.attestation

        async def boundary(sandbox_id):
            view = await served(sandbox_id)
            document = view["session"]["document"]
            if signed == "v4-without-boundary":
                document["schema"] = "chutes.sandbox-session.v4"
            else:
                document["schema"] = "chutes.sandbox-session.v4"
                document["boundary"] = (
                    dict(SHARED_BOUNDARY, mode="isolated")
                    if signed == "isolated-v4"
                    else dict(SHARED_BOUNDARY)
                )
            return view

        monkeypatch.setattr(ctx.client, "attestation", boundary)
        task = {"task_id": "t", "images": {"agent_ready": None, "grader_ready": None}}
        if signed == "isolated-v4":
            key, grader_runtime = await seed_mod.console_key(ctx, task, "0" * 64, sid, None)
            assert key["task_id"] == "t" and grader_runtime is None
        else:
            with pytest.raises(seed_mod.EvidenceError, match="not an isolated VM's session"):
                await seed_mod.console_key(ctx, task, "0" * 64, sid, None)
    finally:
        await ctx.client.aclose()


async def test_a_discovery_sweep_needs_no_cohort_and_writes_its_own_files(seeding) -> None:
    assert await seeding.run(sweep="discovery") == 0
    assert not any(r["route"] == "/v1/pins" for r in seeding.stack.requests)
    assert seeding.lines("evidence", "discovery")[0]["sweep"] == "discovery"
    assert seeding.lines("evidence", "accepting") == []


def _pin_set_v2(*releases: tuple[str, str]) -> bytes:
    return json.dumps(
        {
            "schema": "chutes.sandbox-pin-set.v2",
            "releases": [
                {"tee_type": tee, "release_id": release, "pins": []} for tee, release in releases
            ],
        }
    ).encode()


@pytest.mark.parametrize(
    "pin_set",
    [
        _pin_set_v2(("tdx", "r1")),
        _pin_set_v2(("sev-snp", "r2")),  # the release is another TEE's
        _pin_set_v2(("tdx", "r2"), ("tdx", "r2")),
        json.dumps(
            {"schema": "chutes.sandbox-pin-set.v1", "release_id": "r2", "pins": []}
        ).encode(),
    ],
    ids=["other-release", "other-tee", "two-tdx", "v1"],
)
async def test_an_accepting_sweep_on_another_cohort_is_refused_before_any_other_request(
    seeding, capsys, pin_set
):
    """The cohort is the release pin set v2 names for ``--cohort-tee``; another release, the release
    under another TEE, two releases of the TEE or a v1 pin set refuse."""
    seeding.stack.pin_set = pin_set
    assert await seeding.run() == seed_mod.EXIT_REFUSED
    assert [r["route"] for r in seeding.stack.requests] == ["/v1/pins"]
    assert "cohort_mismatch" in capsys.readouterr().err


def test_the_sweeps_cohort_is_the_tees_standard_release_beside_a_variant_release() -> None:
    """A TEE's OpenShell variant release listed beside its standard one is never the accepting
    cohort; the standard release is. An unknown ``sandbox_variant`` names no cohort."""
    document = json.loads(_pin_set_v2(("tdx", "r2"), ("sev-snp", "s1")))
    document["releases"].append(
        {"tee_type": "tdx", "release_id": "os1", "pins": [], "sandbox_variant": "openshell"}
    )
    assert seed_mod.pin_set_release(document, "tdx") == "r2"
    assert seed_mod.pin_set_release(document, "sev-snp") == "s1"
    document["releases"][0]["sandbox_variant"] = "standard"
    assert seed_mod.pin_set_release(document, "tdx") == "r2"
    document["releases"][-1]["sandbox_variant"] = "gvisor"
    assert seed_mod.pin_set_release(document, "tdx") is None


async def test_an_accepting_sweep_names_its_tee_and_takes_the_tees_release(seeding) -> None:
    """With both TEEs in the pin set the cohort is the named TEE's release: ``r2`` is the TDX
    release, so ``--cohort-tee sev-snp`` refuses and ``--cohort-tee tdx`` runs."""
    seeding.stack.pin_set = _pin_set_v2(("tdx", "r2"), ("sev-snp", "s1"))
    argv = seeding.argv()
    argv[argv.index("--cohort-tee") + 1] = "sev-snp"
    args = seed_mod.parser().parse_args(argv)
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=seeding.stack.transport(),
    )
    try:
        with pytest.raises(seed_mod.SeedRefused) as info:
            await seed_mod.check_sweep(client, "accepting", "r2", args.cohort_tee)
        assert info.value.code == "cohort_mismatch"
        await seed_mod.check_sweep(client, "accepting", "s1", "sev-snp")
        await seed_mod.check_sweep(client, "accepting", "r2", "tdx")
        with pytest.raises(seed_mod.SeedRefused) as info:
            await seed_mod.check_sweep(client, "accepting", "r2", None)
        assert info.value.code == "cohort_required"
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "tee, release, cohort, written",
    [
        ("sev-snp", "s1", ("tdx", "r2"), False),  # the API bound the create on SEV-SNP
        ("tdx", "r1", ("tdx", "r2"), False),  # a TDX TD of another release
        ("sev-snp", "s1", ("sev-snp", "s1"), True),
        ("tdx", "r2", ("tdx", "r2"), True),
    ],
    ids=["other-tee", "other-release", "snp-cohort", "tdx-cohort"],
)
async def test_an_accepting_line_only_from_a_td_in_the_named_cohort(
    seeding, capsys, tee, release, cohort, written
) -> None:
    """``--cohort-tee`` is checked against each verified session as well as the pin set: a console
    sandbox the sandbox API bound on the other TEE (``tee: any``; client 0.3.8 cannot choose) would
    otherwise give an accepting line, which the generator lists under that TEE's release. A line is
    written only when the verified session's TEE and release are the cohort's; otherwise the trial's
    record carries them as ``facts.outside_cohort`` and the tool reports the count."""
    seeding.stack.pin_set = _pin_set_v2(("tdx", "r2"), ("sev-snp", "s1"))
    seeding.stack.tee_type, seeding.stack.release_id = tee, release
    seeding.cohort = cohort
    assert await seeding.run() == 0
    (record,) = seeding.lines("records")
    assert (record["outcome"], record["class"], record["reward_micros"]) == (
        "finished",
        "completed",
        1_000_000,
    )
    err = capsys.readouterr().err
    if written:
        (line,) = seeding.lines("evidence")
        assert line["evidence"]["key"]["runtime"]["tee_type"] == tee
        assert line["evidence"]["key"]["runtime"]["release_id"] == release
        assert "outside_cohort" not in record["facts"]
        assert "outside the cohort" not in err
    else:
        assert seeding.lines("evidence") == []
        assert record["facts"]["outside_cohort"] == {
            "role": "agent",
            "tee_type": tee,
            "release_id": release,
        }
        assert "outside the cohort: 1 accepting line(s) not written" in err


async def test_a_discovery_sweep_keeps_a_line_from_either_tee(seeding) -> None:
    """Discovery lines name no cohort (the generator never lists them)."""
    seeding.stack.tee_type, seeding.stack.release_id = "sev-snp", "s1"
    assert await seeding.run(sweep="discovery") == 0
    (line,) = seeding.lines("evidence", "discovery")
    assert line["evidence"]["key"]["runtime"]["tee_type"] == "sev-snp"


def test_mode_and_sweep_are_required(tmp_path, capsys) -> None:
    for drop in ("--mode", "--sweep"):
        args = [
            "--mode",
            "console",
            "--sweep",
            "discovery",
            "--candidate",
            "c",
            "--candidate-sha256",
            "0" * 64,
            "--set",
            "s",
            "--tasks",
            "t",
            "--platform-endpoints",
            "p",
            "--api-url",
            "u",
            "--password-file",
            "pw",
            "--out-dir",
            str(tmp_path),
        ]
        index = args.index(drop)
        del args[index : index + 2]
        with pytest.raises(SystemExit) as info:
            seed_mod.parser().parse_args(args)
        assert info.value.code == 2
    assert "--sweep" in capsys.readouterr().err
    full = [
        "--mode",
        "console",
        "--sweep",
        "accepting",
        "--candidate",
        "c",
        "--candidate-sha256",
        "0" * 64,
        "--set",
        "s",
        "--tasks",
        "t",
        "--platform-endpoints",
        "p",
        "--api-url",
        "u",
        "--password-file",
        str(tmp_path / "pw"),
        "--out-dir",
        str(tmp_path),
    ]
    assert seed_mod.main(full) == seed_mod.EXIT_REFUSED  # accepting without a cohort
    assert HOLDER.token() is None
    for cohort in (["--cohort-release-id", "r2"], ["--cohort-tee", "tdx"]):
        assert seed_mod.main(full + cohort) == seed_mod.EXIT_REFUSED  # half a cohort
        assert HOLDER.token() is None
    with pytest.raises(SystemExit):
        seed_mod.parser().parse_args(full + ["--cohort-tee", "any"])


@pytest.mark.parametrize("document", ["missing", "empty"])
def test_seed_refuses_to_start_without_a_valid_platform_document(seeding, document) -> None:
    """The tool requires the stack's platform-endpoints document and refuses without a valid one (an
    empty document included) before any request and before the password is read."""
    path = seeding.tmp / "bad-platform.json"
    if document == "empty":
        path.write_text(
            json.dumps({"schema": "chutes.sandbox-platform-endpoints.v1", "names": [], "cidrs": []})
        )
    argv = seeding.argv()
    argv[argv.index("--platform-endpoints") + 1] = str(path)
    with pytest.raises(SystemExit, match="refusing to run"):
        seed_mod.main(argv)
    assert seeding.stack.requests == []
    assert HOLDER.token() is None


def test_seed_cli_requires_the_platform_document(seeding, capsys) -> None:
    """``--platform-endpoints`` is a required argument."""
    argv = seeding.argv()
    index = argv.index("--platform-endpoints")
    del argv[index : index + 2]
    with pytest.raises(SystemExit) as info:
        seed_mod.main(argv)
    assert info.value.code == 2 and "--platform-endpoints" in capsys.readouterr().err
    assert HOLDER.token() is None


async def test_a_stale_tasks_root_is_refused_before_any_create(seeding) -> None:
    """One byte changed under tests/ changes the tree; nothing is created."""
    test_sh = seeding.task_dir / "tests" / "test.sh"
    test_sh.write_bytes(test_sh.read_bytes() + b" ")
    assert await seeding.run() == 0
    assert seeding.stack.calls("POST", "/v1/sandboxes") == []
    (record,) = seeding.lines("records")
    assert record["outcome"] == "refused" and record["detail"].startswith("tree_mismatch")
    assert seeding.lines("evidence") == []


# ------------------------------------------- the set's entry comes from the pinned candidate


def _seed_set(seeding: Seeding, set_id: str) -> dict:
    """The fixture's candidate set as ``set_id``: hello-world materialized under
    ``<tasks root>/<set_id>``, its build identity in that set's repository, the fake's
    registration following and ``--set`` naming it. Returns the candidate's set entry."""
    cset = seeding.candidate["sets"][0]
    if set_id != cset["set_id"]:
        shutil.copytree(seeding.task_dir, seeding.tasks_root / set_id / "hello-world")
        identity = _identity(set_id, "hello-world", "agent_ready", HELLO_SHA, HELLO_DIGEST)
        seeding.stack.registrations[0].update(set_id=set_id, repository=identity["repository"])
        seeding.identity = identity
        cset["set_id"] = set_id
        cset["tasks"][0]["images"]["agent_ready"] = identity
    seeding.set_id = set_id
    return cset


def _capture_set_docs(monkeypatch) -> list[dict]:
    """Each Harbor console trial's ``set_doc`` as the tool hands it to ``run_harbor_trial``."""
    seen: list[dict] = []
    real = seed_mod.run_harbor_trial

    async def capture(spec, **kw):
        seen.append(copy.deepcopy(spec.set_doc))
        return await real(spec, **kw)

    monkeypatch.setattr(seed_mod, "run_harbor_trial", capture)
    return seen


@pytest.mark.parametrize("set_id", ["terminal-bench-2-1", "terminal-bench-2"])
async def test_console_mode_takes_the_set_entry_from_the_pinned_candidate(
    seeding, monkeypatch, set_id
) -> None:
    """Console mode takes the set's entry (harness and grading metadata, and tasks) from the
    pinned candidate only, never from the repository's own ``catalog/sets.json`` (a dev list
    without terminal-bench-2-1, which would end such a sweep in a ``CatalogError`` before any
    create): a candidate-only set seeds, and a set the repository's list also has takes nothing
    from that list (its harness version there is 0.24.0 and its tasks are task-list entries)."""
    from chutes_sandboxes_runner.td_main import set_doc_of

    listed = {item["set_id"] for item in load_catalog()["sets"]}
    assert (set_id in listed) == (set_id == "terminal-bench-2")  # the repository's dev list
    cset = _seed_set(seeding, set_id)
    seen = _capture_set_docs(monkeypatch)
    assert await seeding.run() == 0
    (set_doc,) = seen
    # The metadata a Harbor trial reads, derived as the runner TD derives it from a run spec.
    assert {key: set_doc[key] for key in ("set_id", "harness", "harness_version", "grading")} == (
        set_doc_of({"set": cset})
    )
    assert set_doc["set_id"] == set_id and set_doc["harness_version"] == "0.25.0"
    assert set_doc["grading"] == {"mode": "shared", "label": LABELS["shared"]}
    assert set_doc["tasks"] == cset["tasks"] and set_doc["source"] == cset["source"]
    assert set_doc["recommended_allow"] == RECOMMENDED
    (sbx,) = seeding.stack.sandboxes.values()
    assert sbx.create_body["build_ref"] == HELLO_SHA
    (line,) = seeding.lines("evidence")
    assert line["evidence"]["key"]["task_id"] == "hello-world"
    assert line["evidence"]["key"]["agent_image"] == seeding.identity
    (record,) = seeding.lines("records")
    assert (record["set_id"], record["outcome"], record["class"]) == (
        set_id,
        "finished",
        "completed",
    )


@pytest.mark.parametrize("mode", ["console", "oracle-run"])
async def test_a_set_missing_from_the_candidate_is_a_recorded_refusal(
    seeding, capsys, mode
) -> None:
    """A set the pinned candidate does not have is refused before any request: the refusal on
    stderr, exit 1, and a refusal line per requested task in the sweep's records file, never a
    traceback."""
    seeding.set_id = "terminal-bench-2-1"  # the fixture's candidate has terminal-bench-2 only
    rc = await seeding.run("--tasks", "hello-world,regex-log", mode=mode)
    assert rc == seed_mod.EXIT_REFUSED
    assert seeding.stack.requests == []
    records = seeding.lines("records")
    assert [(r["mode"], r["set_id"], r["task_id"], r["outcome"], r["ref"]) for r in records] == [
        (mode, "terminal-bench-2-1", "hello-world", "refused", None),
        (mode, "terminal-bench-2-1", "regex-log", "refused", None),
    ]
    assert all(r["detail"].startswith("task_not_listed: set 'terminal-bench-2-1'") for r in records)
    assert seeding.lines("evidence") == []
    err = capsys.readouterr().err
    assert "refused: task_not_listed: set 'terminal-bench-2-1' is absent from the candidate" in err
    assert "Traceback" not in err


async def test_a_candidate_off_its_pin_is_a_recorded_refusal(seeding, capsys) -> None:
    """The candidate's own ``CatalogError`` (here its bytes are not the pinned sha256) is the same
    refusal before any request, with its line per requested task."""
    seeding.pin = "0" * 64
    assert await seeding.run() == seed_mod.EXIT_REFUSED
    assert seeding.stack.requests == []
    (record,) = seeding.lines("records")
    assert (record["task_id"], record["outcome"], record["ref"]) == ("hello-world", "refused", None)
    assert record["detail"].startswith("catalog sha256 mismatch")
    assert "refused: catalog sha256 mismatch" in capsys.readouterr().err


def _second_task(seeding: Seeding) -> None:
    """hello-two beside hello-world: its own materialized tree, build identity and registration."""
    task_dir = make_task(seeding.tasks_root / seeding.set_id, name="hello-two")
    sha, digest = "e" * 64, "sha256:" + "6" * 64
    identity = _identity(seeding.set_id, "hello-two", "agent_ready", sha, digest)
    seeding.stack.registrations.append(
        {
            "sha": sha,
            "set_id": seeding.set_id,
            "task_id": "hello-two",
            "variant": "agent_ready",
            "repository": identity["repository"],
            "manifest_digest": digest,
        }
    )
    cset = seeding.candidate["sets"][0]
    cset["tasks"].append(
        dict(
            cset["tasks"][0],
            task_id="hello-two",
            path="hello-two",
            tree_sha256=evidence_tree("harbor", seeding.set_id, task_dir=task_dir),
            images={"agent_ready": identity, "grader_ready": None},
        )
    )


async def test_a_catalog_error_in_a_console_trial_is_that_tasks_recorded_refusal(
    seeding, monkeypatch, capsys
) -> None:
    """A ``CatalogError`` while a console trial is prepared (the set's entry, before any create)
    is that task's refusal line and the other tasks go on; a traceback would end the
    invocation and stop every queued task."""
    _second_task(seeding)
    real, calls = seed_mod._set_doc, []

    def first_refused(ctx):
        calls.append(ctx.set_id)
        if len(calls) == 1:
            raise CatalogError("task_not_listed: set 'terminal-bench-2' is absent from the list")
        return real(ctx)

    monkeypatch.setattr(seed_mod, "_set_doc", first_refused)
    assert await seeding.run("--tasks", "hello-world,hello-two") == 0
    assert len(calls) == 2
    records = seeding.lines("records")
    assert sorted(r["outcome"] for r in records) == ["finished", "refused"]
    (refused,) = [r for r in records if r["outcome"] == "refused"]
    assert refused["ref"] is None and refused["detail"].startswith("task_not_listed: set")
    (finished,) = [r for r in records if r["outcome"] == "finished"]
    assert finished["class"] == "completed" and finished["task_id"] != refused["task_id"]
    assert len(seeding.stack.calls("POST", "/v1/sandboxes")) == 1
    (line,) = seeding.lines("evidence")
    assert line["evidence"]["key"]["task_id"] == finished["task_id"]
    assert "Traceback" not in capsys.readouterr().err


async def test_a_task_missing_from_the_candidate_is_its_recorded_refusal(seeding) -> None:
    """A console task the candidate's set does not list is that task's refusal line; the other
    tasks go on instead of the invocation ending while their trials are in flight."""
    assert await seeding.run("--tasks", "hello-world,not-a-task") == 0
    records = {r["task_id"]: r for r in seeding.lines("records")}
    assert records["not-a-task"]["outcome"] == "refused"
    assert records["not-a-task"]["detail"].startswith("task_not_in_candidate")
    assert records["hello-world"]["outcome"] == "finished"
    assert len(seeding.lines("evidence")) == 1


async def test_seeding_pauses_for_capacity_and_resumes(seeding) -> None:
    free = {
        "sandbox_role_live": 0,
        "sandbox_role_free": 6,
        "runner_role_live": 0,
        "run_active": False,
    }
    seeding.stack.capacity_script = [dict(free, sandbox_role_free=1), dict(free, run_active=True)]
    assert await seeding.run() == 0
    assert len(seeding.stack.calls("GET", "/v1/auth/whoami")) == 3
    assert seeding.sleeps[:2] == [0, 0]  # two pauses, then the trial
    assert len(seeding.lines("evidence")) == 1


@pytest.mark.parametrize("mode, limit", [("shared", 4), ("patch_transfer", 2)])
async def test_never_more_than_four_sandbox_role_members(seeding, monkeypatch, mode, limit) -> None:
    peak = {"now": 0, "max": 0}

    async def stub(ctx, task):
        peak["now"] += 1
        peak["max"] = max(peak["max"], peak["now"])
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        peak["now"] -= 1
        return seed_mod.ConsoleRun("failed", 0, None, None, [])

    monkeypatch.setattr(seed_mod, "_harbor_console", stub)
    monkeypatch.setattr(seed_mod, "console_tree", lambda ctx, task: "0" * 64)
    cset = seeding.candidate["sets"][0]
    cset["grading_mode"] = mode
    install = {"has_install_step": True} if mode == "patch_transfer" else {}
    cset["tasks"] = [
        dict(
            cset["tasks"][0],
            task_id=f"t{i}",
            path=f"t{i}",
            images={"agent_ready": None, "grader_ready": None},
            **install,
        )
        for i in range(8)
    ]
    argv = seeding.argv(sweep="discovery")
    argv[argv.index("--tasks") + 1] = ",".join(f"t{i}" for i in range(8))
    HOLDER.set_token(PASSWORD)
    try:
        assert (
            await seed_mod.run_seed(
                seed_mod.parser().parse_args(argv), sleep=seeding.sleep, poll_seconds=0
            )
            == 0
        )
    finally:
        HOLDER.clear()
    assert peak["max"] == limit


@pytest.mark.parametrize(
    "classes, outcomes",
    [
        (["platform_fault", "platform_fault"], ["rerun", "start_failed"]),
        (["platform_fault", "failed"], ["rerun", "finished"]),
        (["failed"], ["finished"]),  # a post-start failure is never rerun
    ],
)
async def test_a_pre_start_fault_is_rerun_once(seeding, monkeypatch, classes, outcomes) -> None:
    calls = []

    async def stub(ctx, task):
        calls.append(task["task_id"])
        decided = classes[len(calls) - 1]
        codes = ["image_pull_failed"] if decided == "platform_fault" else []
        return seed_mod.ConsoleRun(
            decided, None if decided == "platform_fault" else 0, None, None, codes
        )

    monkeypatch.setattr(seed_mod, "_harbor_console", stub)
    assert await seeding.run() == 0
    assert len(calls) == len(classes)
    records = seeding.lines("records")
    assert [r["outcome"] for r in records] == outcomes
    if outcomes[-1] == "start_failed":
        assert records[-1]["start_error_code"] == "image_pull_failed"


async def _capacity_free(ctx) -> dict:
    return {}


async def _no_observations(ctx, run) -> tuple:
    return {}, {"agent": []}


@pytest.mark.parametrize("decided, reward", [("failed", None), ("failed", 0), ("completed", None)])
async def test_evidence_only_for_completed_integer_rewards(
    seeding, monkeypatch, decided, reward
) -> None:
    """Kept from the earlier tool: an evidence line only for a completed trial with an integer
    reward; any other started trial is a finished record without a line."""

    async def stub(ctx, task):
        return seed_mod.ConsoleRun(decided, reward, "sbx-unknown", None, [])

    monkeypatch.setattr(seed_mod, "_harbor_console", stub)
    assert await seeding.run() == 0
    assert seeding.lines("evidence") == []
    assert [r["outcome"] for r in seeding.lines("records")] == ["finished"]


async def _install_failed(sbx, cwd, env, timeout):
    from tests.fakes.executor import ExecOutcome

    return ExecOutcome(1, None, False, b"", b"offline install failed", 5)


async def _install_timed_out(sbx, cwd, env, timeout):
    from tests.fakes.executor import ExecOutcome

    return ExecOutcome(None, 9, True, b"", b"", int(timeout * 1000))


def _patch_transfer_candidate(seeding: Seeding, tmp_path: Path) -> tuple[str, Path, object]:
    """A swebench-verified patch-transfer task whose pinned test.sh installs, both images built
    by ``X2`` and registered in the fake, as the seeding candidate: ``(task_id, task_dir, x2)``."""
    from tests.harbor_pinned.test_harbor_run import _install_task, _seed_testbed
    from tests.unit.test_generate import SWE, X2, _set, generate

    task_id = "django__django-3"
    task_dir = seeding.tasks_root / SWE / task_id
    shutil.copytree(_install_task(tmp_path / "swe"), task_dir, symlinks=True)
    x2 = X2(tmp_path / "x2")
    images = {v: x2.build(SWE, task_id, v) for v in ("agent_ready", "grader_ready")}
    _set(x2.candidate, SWE)["tasks"].append(
        {
            "task_id": task_id,
            "path": f"datasets/swebench-verified/{task_id}",
            "tree_sha256": evidence_tree("harbor", SWE, task_dir=task_dir),
            "tests_tree_sha256": "e" * 64,
            "docker_image": None,
            "images": images,
            "has_install_step": generate._has_install_step(task_dir, SWE),  # the candidate's own
        }
    )
    assert _set(x2.candidate, SWE)["tasks"][-1]["has_install_step"] is True
    for variant, identity in images.items():
        seeding.stack.registrations.append(
            {
                "sha": identity["build_record_sha256"],
                "set_id": SWE,
                "task_id": task_id,
                "variant": variant,
                "repository": identity["repository"],
                "manifest_digest": identity["manifest_digest"],
            }
        )
    seeding.candidate = x2.candidate
    seeding.stack.on_create = _seed_testbed
    return task_id, task_dir, x2


async def _seed_patch_transfer(seeding: Seeding, task_id: str) -> int:
    """The tool's accepting console sweep over the patch-transfer candidate's one task."""
    from tests.unit.test_generate import SWE

    argv = seeding.argv()
    argv[argv.index("--set") + 1] = SWE
    argv[argv.index("--tasks") + 1] = task_id
    HOLDER.set_token(PASSWORD)
    try:
        return await seed_mod.run_seed(
            seed_mod.parser().parse_args(argv), sleep=seeding.sleep, poll_seconds=0
        )
    finally:
        HOLDER.clear()


@pytest.mark.parametrize(
    "install, reason",
    [
        ("exit-0", "listed"),
        ("no-install-record", "install_offline_failed"),
        ("failed", "install_offline_failed"),
        ("timed-out", "install_offline_failed"),
    ],
)
async def test_an_install_required_task_lists_only_on_its_install_exec_exit_0(
    seeding, monkeypatch, tmp_path, install, reason
) -> None:
    """Seeder to generator: a patch-transfer task whose pinned test.sh installs (the
    candidate's ``has_install_step``) completes at reward 1,000,000 in a console trial through
    the fake; ``X2`` lists it only when the grader install exec exited 0. A
    trial without the install record, or with a failed or timed-out one, is not support; the
    same line relabelled oracle-run names no export the generator verified, so it is never
    support whatever the seeding record's install record says."""
    from tests.harbor_pinned.test_harbor_run import _install_argv
    from tests.unit.test_generate import SWE, _where, generate

    task_id, task_dir, x2 = _patch_transfer_candidate(seeding, tmp_path)
    respond = {"failed": _install_failed, "timed-out": _install_timed_out}.get(install)
    install_argv = _install_argv(task_dir)

    async def hook(sbx, argv, cwd, env, timeout):
        if respond is not None and list(argv) == install_argv:
            return await respond(sbx, cwd, env, timeout)
        return None

    seeding.stack.exec_hook = hook
    if install == "no-install-record":
        real = seed_mod.run_harbor_trial

        async def without_record(*args, **kwargs):
            outcome = await real(*args, **kwargs)
            outcome.install_record = None
            return outcome

        monkeypatch.setattr(seed_mod, "run_harbor_trial", without_record)
    assert await _seed_patch_transfer(seeding, task_id) == 0
    (line,) = seeding.lines("evidence")
    assert line["evidence"]["reward_micros"] == 1_000_000
    (record,) = seeding.lines("records")
    assert record["outcome"] == "finished" and record["has_install_step"] is True
    agent, grader = record["observations"]["agent"], record["observations"]["grader"]
    assert agent["sandbox_id"] != grader["sandbox_id"]  # both roles are observed
    assert grader["sl10"]["result"] == "pass" and grader["storage"]["mode"] == "tmpfs"
    cohort = generate.Cohort.from_bytes(seeding.stack.pin_set)
    doc = x2.run(evidence=[line], seeding=[record], cohort=cohort)
    assert _where(doc, SWE, task_id)[0] == reason
    # An oracle-run line counts only from its verified export (and its install record only
    # from that export's grader chain); this one has none.
    trial = dict(line, mode="oracle-run")
    doc = x2.run(evidence=[trial], seeding=[record], cohort=cohort)
    assert _where(doc, SWE, task_id)[0] != "listed"


@pytest.mark.parametrize(
    "agent, grader, outside",
    [
        (("tdx", "r2"), ("sev-snp", "s1"), "grader"),  # the API bound the grader create on SEV-SNP
        (("tdx", "r2"), ("tdx", "r1"), "grader"),  # a pins-reload between the two creates
        (("sev-snp", "s1"), ("tdx", "r2"), "agent"),
        (("sev-snp", "s1"), ("sev-snp", "s1"), "agent"),
        (("tdx", "r2"), ("tdx", "r2"), None),
    ],
    ids=["grader-other-tee", "grader-other-release", "agent-other-tee", "both-snp", "cohort"],
)
async def test_a_patch_transfer_line_only_when_the_agent_and_grader_tds_are_in_the_cohort(
    seeding, tmp_path, capsys, agent, grader, outside
) -> None:
    """In a console patch-transfer trial the key's runtime is the agent session's, so the grader
    session's TEE and release are compared with the cohort too: grading the sandbox API bound on
    SEV-SNP (or on another release, after a pins-reload between the two creates) gives no accepting
    TDX line. A TD outside the cohort writes no line, and the trial's record names the role, TEE and
    release as ``facts.outside_cohort``."""
    task_id, _task_dir, _x2 = _patch_transfer_candidate(seeding, tmp_path)
    seeding.stack.pin_set = _pin_set_v2(("tdx", "r2"), ("sev-snp", "s1"))
    tds = {"agent_ready": agent, "grader_ready": grader}
    seeding.stack.session_runtime = lambda sbx: tds[sbx.image["repository"].rsplit("/", 1)[1]]
    assert seeding.cohort == ("tdx", "r2")
    assert await _seed_patch_transfer(seeding, task_id) == 0
    (record,) = seeding.lines("records")
    assert (record["outcome"], record["class"], record["reward_micros"]) == (
        "finished",
        "completed",
        1_000_000,
    )
    observed = record["observations"]
    assert observed["agent"]["sandbox_id"] != observed["grader"]["sandbox_id"]
    assert "key_error" not in record["facts"]
    err = capsys.readouterr().err
    if outside is None:
        (line,) = seeding.lines("evidence")
        runtime = line["evidence"]["key"]["runtime"]
        assert (runtime["tee_type"], runtime["release_id"]) == ("tdx", "r2")
        assert "outside_cohort" not in record["facts"]
        assert "outside the cohort" not in err
    else:
        tee, release = {"agent": agent, "grader": grader}[outside]
        assert seeding.lines("evidence") == []
        assert record["facts"]["outside_cohort"] == {
            "role": outside,
            "tee_type": tee,
            "release_id": release,
        }
        assert "outside the cohort: 1 accepting line(s) not written" in err


def _forms(secret: str) -> list[str]:
    raw = secret.encode()
    forms = [secret, raw.hex()]
    for shift in range(3):
        forms += [base64.b64encode(b"x" * shift + raw).decode()[4 if shift else 0 :][:24]]
    return forms


async def test_the_password_appears_in_no_body_spec_argv_log_or_jsonl(seeding, caplog) -> None:
    """Plain, base64 and hex forms."""
    caplog.set_level(logging.DEBUG)
    assert await seeding.run() == 0
    run_ctx = _oracle_ctx(seeding)
    with pytest.raises(seed_mod.SeedRefused):
        seed_mod.build_run_request(run_ctx, ["hello-world"], model={"provider": "x"})
    texts = [caplog.text, json.dumps(seeding.argv())]
    texts += [r["body"].decode(errors="replace") + r["url"] for r in seeding.stack.requests]
    texts += [p.read_text() for p in seeding.out.glob("*.jsonl")]
    texts.append(json.dumps(seed_mod.build_run_request(run_ctx, ["hello-world"])))
    for text in texts:
        for form in _forms(PASSWORD):
            assert form not in text


async def test_the_password_on_a_run_owned_sandbox_and_a_runner_credential_are_refused(
    chutes_env,
) -> None:
    from tests.fakes.fake_api import FakeSandbox  # noqa: F401 - the fake's own type

    runner = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": RUNNER_TOKEN},
        transport=chutes_env.transport(),
    )
    console = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=chutes_env.transport(),
    )
    try:
        from chutes_sandboxes.client import ApiError

        with pytest.raises(ApiError) as info:
            await runner.request(
                "POST",
                "/v1/runs",
                json={"set_id": "terminal-bench-2", "tasks": ["x"]},
                idempotency_key="k1",
            )
        assert info.value.error_code == "forbidden"
        with pytest.raises(ApiError) as info:
            await runner.create_sandbox({"image": "python:3.12-slim"}, idempotency_key="k2")
        assert info.value.error_code == "forbidden"
        owned = await runner.create_sandbox(
            {"image": "python:3.12-slim", "run": {"run_id": "r", "trial_id": "t", "role": "agent"}},
            idempotency_key="k3",
        )
        with pytest.raises(ApiError) as info:
            await console.get_sandbox(owned["id"])
        assert info.value.error_code == "run_owned_sandbox"
    finally:
        await runner.aclose()
        await console.aclose()


async def test_the_request_counter_pauses_at_its_bound(chutes_env) -> None:
    """At the bound the tool pauses until the next UTC day (patched clock)."""
    import datetime as dt

    now = dt.datetime(2026, 10, 13, 23, 0, tzinfo=dt.UTC).timestamp()
    pauses: list[float] = []

    async def sleep(seconds: float) -> None:
        pauses.append(seconds)

    budget = seed_mod.RequestBudget(3, clock=lambda: now, sleep=sleep)
    restore = seed_mod.install_request_budget(budget, None)
    client = SandboxClient("https://sandbox.test", environ={"CHUTES_SANDBOX_TOKEN": PASSWORD})
    try:
        for _ in range(4):
            await client.whoami()
    finally:
        await client.aclose()
        restore()
    assert pauses == [3600.0] and budget.count == 1
    assert len(chutes_env.calls("GET", "/v1/auth/whoami")) == 4
    unbounded = seed_mod.RequestBudget(None, clock=lambda: now, sleep=sleep)
    for _ in range(5):
        await unbounded.take()
    assert unbounded.count == 5 and pauses == [3600.0]


# ------------------------------------------------------------------------ oracle-run mode


def _oracle_ctx(seeding: Seeding, cset: dict | None = None, records: dict | None = None):
    path, sha = seeding.write_candidate()
    return seed_mod.SeedContext(
        mode="oracle-run",
        sweep="accepting",
        set_id=(cset or seeding.candidate["sets"][0])["set_id"],
        cset=cset or seeding.candidate["sets"][0],
        candidate_sha256=sha,
        client=None,  # type: ignore[arg-type]
        out=seed_mod.Output(seeding.out, "accepting"),
        api_url="https://sandbox.test",
        records=records or {},
        runner_record={"tasks": []},
        runner_record_sha256=RUNNER_SHA,
    )


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"model": {"provider": "openrouter", "name": "m/x"}}, "invalid_request"),
        ({"model_key": "sk-test"}, "invalid_request"),
        ({"agent": "terminus-2"}, "invalid_request"),
        ({"allow": [{"host": "example.org", "ports": [443]}]}, "egress_policy_invalid"),
    ],
)
async def test_forbidden_substitutions_are_refused_locally_and_by_the_api(
    seeding, changes, code
) -> None:
    ctx = _oracle_ctx(seeding)
    with pytest.raises(seed_mod.SeedRefused) as info:
        seed_mod.build_run_request(ctx, ["hello-world"], **changes)
    assert info.value.code == code
    body = seed_mod.build_run_request(ctx, ["hello-world"])
    if "allow" in changes:
        body["egress"] = {"allow": changes["allow"]}
    elif "agent" in changes:
        body["agent"] = changes["agent"]
    else:
        body.update(changes)
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=seeding.stack.transport(),
    )
    try:
        from chutes_sandboxes.client import ApiError

        with pytest.raises(ApiError) as refused:
            await client.request(
                "POST", "/v1/runs", json=body, idempotency_key="k-" + code + str(len(changes))
            )
    finally:
        await client.aclose()
    assert (refused.value.status, refused.value.error_code) == (400, code)
    assert seeding.stack.run_requests == []  # nothing dispatched


# ---------------------------------------------------------------------- canary scans (unit)

CANARY_TOKEN = RUNNER_TOKEN
CANARY_KEY = "sk-or-v1-canary-r24-key-0000000000000000"


async def test_hosted_run_canary_scan(chutes_env, tmp_path, monkeypatch, caplog) -> None:
    """A run with a canary token and key: no hit in logs, Harbor config.json, trajectories,
    results, create bodies, the runner TD's records or the child's environment."""
    import httpx
    from chutes_sandboxes_runner import child as child_mod
    from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial

    from tests.fakes.runner_td import gate_run

    caplog.set_level(logging.DEBUG)
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(CANARY_TOKEN)
    HOLDER.register_secret(CANARY_KEY)
    run = await gate_run(
        key=CANARY_KEY,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
        trial=None,
    )
    gate = run.gate
    gate.context_window = 200_000
    task = make_task(tmp_path / "tasks", name="hello-world")
    spec = HarborTrialSpec(
        run_id="run-1",
        trial_id="trial-1",
        task_id="hello-world",
        set_doc={
            "set_id": "terminal-bench-2",
            "harness": "harbor",
            "harness_version": "0.24.0",
            "grading": {"mode": "shared", "label": "graded in the agent's sandbox"},
        },
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", HELLO_SHA), "grader": None},
        agent_name="oracle",
        agent_kwargs=child_mod.terminus_kwargs(gate, 16_384),
    )
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=chutes_env.transport())
    try:
        out = await run_harbor_trial(
            spec, client=client, gate=gate, allowed_agents=frozenset({"oracle"})
        )
    finally:
        HOLDER.clear()
    texts = [caplog.text, json.dumps(out.result), json.dumps(chutes_env.sandbox_bodies())]
    texts += [json.dumps(run.sink.records), repr(run.store.bodies)]
    for path in Path(tmp_path / "trials").rglob("*"):
        if path.is_file():
            texts.append(path.read_bytes().decode(errors="replace"))
    texts += [r["body"].decode(errors="replace") + r["url"] for r in chutes_env.requests]
    for text in texts:
        assert CANARY_TOKEN not in text and CANARY_KEY not in text
    child_mod.check_environment({"PATH": "/usr/bin"})  # the child's environment holds neither


async def test_direct_mode_canary_token_in_no_request_body(chutes_env, tmp_path) -> None:
    """Direct mode with a canary CHUTES_SANDBOX_TOKEN: no hit in any request body."""
    from harbor.models.trial.config import AgentConfig, EnvironmentConfig, TaskConfig, TrialConfig
    from harbor.trial.trial import Trial

    task = make_task(tmp_path / "tasks", verifier='[verifier.env]\nPYTHONUNBUFFERED = "1"\n')
    trial = await Trial.create(
        TrialConfig(
            task=TaskConfig(path=task),
            trials_dir=tmp_path / "trials",
            agent=AgentConfig(name="oracle"),
            environment=EnvironmentConfig(import_path="chutes_sandboxes.harbor:ChutesEnvironment"),
        )
    )
    result = await trial.run()
    assert result.verifier_result is not None
    for request in chutes_env.requests:
        assert PASSWORD.encode() not in request["body"] and PASSWORD not in request["url"]


# ------------------------------------- oracle-run mode: a terminal run's evidence is refused

R_TB2 = [{"host": "pypi.org", "ports": [443]}]


def _tb2_identity(task_id: str) -> dict:
    return _identity(
        "terminal-bench-2",
        task_id,
        "agent_ready",
        hashlib.sha256(task_id.encode()).hexdigest(),
        "sha256:" + hashlib.sha256(b"d" + task_id.encode()).hexdigest(),
    )


class Runs:
    """An oracle-run context on the signed seed-run fixtures (``tests/fixtures/seed_runs/``):
    the candidate set built from the fixtures' specs (their identities and R), the runner
    record their runner sessions name, and exports written from the views
    (``tests/fakes/bundle.py``)."""

    def __init__(self, tmp_path: Path, *fixtures: str) -> None:
        self.tmp = tmp_path
        self.views = {fid: bundle.load(fid) for fid in fixtures}
        spec = self.views[fixtures[0]]["spec"]
        tasks: dict[str, dict] = {}
        for view in self.views.values():
            for task in view["spec"]["tasks"]:
                tasks.setdefault(
                    task["task_id"],
                    {
                        "task_id": task["task_id"],
                        "tree_sha256": task["tree_sha256"],
                        "images": {
                            "agent_ready": task["images"]["agent"],
                            "grader_ready": task["images"]["grader"],
                        },
                    },
                )
        patch = spec["set"]["grading_mode"] == "patch_transfer"
        if patch:
            for task in tasks.values():
                task["has_install_step"] = True
        self.cset = {
            "set_id": spec["set"]["set_id"],
            "harness": spec["set"]["harness"],
            "grading_mode": spec["set"]["grading_mode"],
            "recommended_allow": spec["egress"]["allow"],
            "tasks": list(tasks.values()),
        }
        record = bundle.runner_record(fixtures[0])
        self.runner_sha = canonical_sha256(record)
        self.ctx = seed_mod.SeedContext(
            mode="oracle-run",
            sweep="accepting",
            set_id=self.cset["set_id"],
            cset=self.cset,
            candidate_sha256="b" * 64,
            client=None,  # type: ignore[arg-type]
            out=seed_mod.Output(tmp_path / "out", "accepting"),
            api_url="https://sandbox.test",
            cohort=seed_mod.SeedCohort("tdx", FIXTURE_RELEASE),
            runner_record=record,
            runner_record_sha256=self.runner_sha,
        )

    def request(
        self, fid: str, *, nonce: str | None = None, tasks: list[str] | None = None
    ) -> dict:
        """The request the tool submitted for the fixture's run: its tasks (or ``tasks``), R,
        the per-role image references of the candidate entries (``build_run_request``'s), and
        the candidate digest and nonce its signed spec carries (or ``nonce``)."""
        spec = self.views[fid]["spec"]
        tasks = list(tasks or [t["task_id"] for t in spec["tasks"]])
        entries = {}
        for task_id in tasks:
            images = self.ctx.task(task_id)["images"]
            grader = images["grader_ready"] if self.ctx.patch_transfer else None
            entries[task_id] = {
                "agent": seed_mod.image_ref(images["agent_ready"]),
                "grader": seed_mod.image_ref(grader),
            }
        return {
            "set_id": self.ctx.set_id,
            "tasks": tasks,
            "agent": "oracle",
            "egress": {"allow": self.ctx.allow},
            "candidate": {
                "catalog_sha256": spec["set"]["candidate_catalog_sha256"],
                "recommended_allow": self.ctx.allow,
                "entries": entries,
            },
            "client_nonce": nonce or spec["client_nonce"],
        }

    def process(
        self,
        fid: str,
        *,
        view: dict | None = None,
        data: bytes | None = None,
        run: dict | None = None,
        submitted: list[str] | None = None,
        nonce: str | None = None,
        request: dict | None = None,
        **options,
    ) -> list[str]:
        """The run as the tool submitted it (``request``, by default the fixture's with its
        nonce or ``nonce`` and its tasks or ``submitted``), then its export processed against
        that request."""
        view = view or self.views[fid]
        run_view = {
            "id": view["run_id"],
            "state": "completed",
            "stopped": view["manifest"]["stopped"],
            "failure_reason": None,
            "runner": {"build_record_sha256": self.runner_sha},
        }
        run_view.update(run or {})
        if data is None:
            data = bundle.export(view, **options)
        request = request or self.request(fid, nonce=nonce, tasks=submitted)
        return seed_mod.process_run(self.ctx, run_view, data, request)

    def lines(self, kind: str) -> list[dict]:
        path = self.tmp / "out" / f"accepting.{kind}.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def outcomes(self) -> list[tuple[str, str]]:
        return [(r["task_id"], r["outcome"]) for r in self.lines("records")]

    def refs(self) -> list[str]:
        return [line["evidence"]["ref"] for line in self.lines("evidence")]


@pytest.fixture
def runs(tmp_path) -> Runs:
    return Runs(tmp_path, "SR-01", "SR-02", "SR-03", "SR-05", "SR-08", "SR-09")


def _session(view: dict, trial_id: str, role: str = "agent") -> dict:
    sid = next(
        s["sandbox_id"]
        for task in view["manifest"]["tasks"]
        for a in task["attempts"]
        if a["trial_id"] == trial_id
        for s in a["sandboxes"]
        if s["role"] == role
    )
    return view["sandboxes"][sid]["session"]


def test_an_authentic_export_of_another_request_gives_no_line(runs) -> None:
    """The export verifies, but its signed spec and manifest carry another request's nonce
    than the one this run was submitted with: a ``SeedStop``, no line."""
    assert runs.views["SR-01"]["spec"]["client_nonce"] is not None
    with pytest.raises(seed_mod.SeedStop, match="client_nonce"):
        runs.process("SR-01", nonce="a1" * 16)
    assert runs.refs() == []
    assert {outcome for _task, outcome in runs.outcomes()} == {"stop27"}


def test_a_signed_manifest_without_the_submitted_nonce_is_not_the_run(runs) -> None:
    run = seed_mod.verify_export(seed_mod.read_export(bundle.export(runs.views["SR-01"])))
    request = runs.request("SR-01")
    assert request["tasks"] == ["regex-log", "train-fasttext"]
    view = {"id": run.run_id}
    assert seed_mod.run_mismatch(runs.ctx, view, run, request) is None
    assert "another R" in str(
        seed_mod.run_mismatch(runs.ctx, view, run, dict(request, egress={"allow": []}))
    )
    run.view["manifest"] = dict(run.view["manifest"], client_nonce="a1" * 16)
    assert "manifest" in str(seed_mod.run_mismatch(runs.ctx, view, run, request))


@pytest.mark.parametrize(
    "boundary, refused",
    [
        ({"mode": "isolated"}, False),
        (
            {
                "mode": "shared_vm",
                "scope": "run",
                "slot_class": "small",
                "agent_grader_opt_in": False,
            },
            True,
        ),
        (
            {
                "mode": "shared_vm",
                "scope": "trial",
                "slot_class": "medium",
                "agent_grader_opt_in": True,
            },
            True,
        ),
        (None, True),
    ],
    ids=["isolated", "shared-run", "shared-trial", "none"],
)
def test_a_seeding_runs_spec_v3_must_name_isolated_vms(runs, boundary, refused) -> None:
    """The tool submits its oracle runs naming no boundary, so isolated; a run spec v9 (v3's shape)
    export that names a shared VM (an oracle run could pack) or no boundary is not the run
    submitted. A run spec v8 (v2's shape) names none: its TDs are isolated VMs."""
    run = seed_mod.verify_export(seed_mod.read_export(bundle.export(runs.views["SR-01"])))
    request = runs.request("SR-01")
    view = {"id": run.run_id}
    assert run.spec["schema"] == "chutes.sandbox-run-spec.v8" and "boundary" not in run.spec
    assert seed_mod.run_mismatch(runs.ctx, view, run, request) is None
    spec = dict(run.view["spec"], schema="chutes.sandbox-run-spec.v9")
    if boundary is not None:
        spec["boundary"] = boundary
    run.view["spec"] = spec
    mismatch = seed_mod.run_mismatch(runs.ctx, view, run, request)
    if refused:
        assert "another boundary than the isolated VMs" in str(mismatch)
    else:
        assert mismatch is None


def test_an_authentic_export_of_another_candidate_digest_gives_no_line(runs) -> None:
    """The export verifies and carries the submitted nonce, but its signed spec names another
    candidate catalog digest than the request's: a ``SeedStop``, no line."""
    request = runs.request("SR-01")
    assert request["candidate"]["catalog_sha256"] is not None
    request["candidate"]["catalog_sha256"] = "e" * 64
    with pytest.raises(seed_mod.SeedStop, match="another candidate catalog"):
        runs.process("SR-01", request=request)
    assert runs.refs() == []
    assert {outcome for _task, outcome in runs.outcomes()} == {"stop27"}


def test_an_authentic_export_with_another_image_gives_no_line(runs) -> None:
    """The same for a task image: the signed spec resolves ``regex-log``'s agent image to
    another than the reference the request submitted."""
    request = runs.request("SR-01")
    request["candidate"]["entries"]["regex-log"]["agent"] = {"build_ref": "e" * 64}
    with pytest.raises(seed_mod.SeedStop, match="regex-log's agent image"):
        runs.process("SR-01", request=request)
    assert runs.refs() == []
    assert {outcome for _task, outcome in runs.outcomes()} == {"stop27"}


def _named(runs: Runs, task_id: str, role: str, **changes) -> None:
    """The candidate identity the tool's reference came from, changed (a copy: the views'
    signed identities stay as they are); ``import_id=None`` drops the import id."""
    images = runs.ctx.task(task_id)["images"]
    identity = dict(images[f"{role}_ready"], **changes)
    images[f"{role}_ready"] = {k: v for k, v in identity.items() if v is not None}


def _ref(request: dict, task_id: str, role: str, ref: dict | None) -> None:
    request["candidate"]["entries"][task_id][role] = ref


@pytest.mark.parametrize(
    ("fid", "change", "reason"),
    [
        ("SR-07", lambda runs, q, t, a: None, None),
        # An import is matched by repository@digest, and by the import id the candidate names.
        ("SR-07", lambda runs, q, t, a: _named(runs, t, "agent", import_id=None), None),
        ("SR-07", lambda runs, q, t, a: _named(runs, t, "agent", import_id="other"), "agent"),
        (
            "SR-07",
            lambda runs, q, t, a: _ref(
                q, t, "agent", {"image": f"{a['repository']}@sha256:{'e' * 64}"}
            ),
            "agent",
        ),
        ("SR-07", lambda runs, q, t, a: _ref(q, t, "agent", {"build_ref": "e" * 64}), "agent"),
        ("SR-07", lambda runs, q, t, a: q["candidate"]["entries"].pop(t), "agent"),
        # A build by its record sha, never by its image reference.
        ("SR-04", lambda runs, q, t, a: None, None),
        (
            "SR-04",
            lambda runs, q, t, a: _ref(
                q, t, "agent", {"image": f"{a['repository']}@{a['manifest_digest']}"}
            ),
            "agent",
        ),
        # Patch transfer's grader is submitted and compared; no grader is no grader.
        ("SR-04", lambda runs, q, t, a: _ref(q, t, "grader", None), "grader"),
        (
            "SR-04",
            lambda runs, q, t, a: _ref(q, t, "grader", {"build_ref": a["build_record_sha256"]}),
            "grader",
        ),
        ("SR-01", lambda runs, q, t, a: _ref(q, t, "grader", {"build_ref": "e" * 64}), "grader"),
    ],
    ids=[
        "import",
        "import-candidate-names-no-id",
        "import-candidate-names-another-id",
        "import-another-digest",
        "import-as-build-ref",
        "import-task-not-submitted",
        "build",
        "build-as-image-ref",
        "patch-grader-not-submitted",
        "patch-grader-another-build",
        "shared-grader-submitted",
    ],
)
def test_each_submitted_image_reference_is_the_specs_resolved_identity(
    tmp_path, fid: str, change, reason: str | None
) -> None:
    """Every submitted task/role reference equals the signed spec's resolved identity (``build_ref``
    its ``build_record_sha256``; an import its ``repository@manifest_digest`` and the import id when
    named; a null grader null)."""
    runs = Runs(tmp_path, fid)
    run = seed_mod.verify_export(seed_mod.read_export(bundle.export(runs.views[fid])))
    request = runs.request(fid)
    task = run.spec["tasks"][0]
    change(runs, request, task["task_id"], task["images"]["agent"])
    mismatch = seed_mod.run_mismatch(runs.ctx, {"id": run.run_id}, run, request)
    if reason is None:
        assert mismatch is None
    else:
        assert f"{task['task_id']}'s {reason} image" in str(mismatch)


def test_a_completed_trial_gives_a_line_keyed_from_the_verified_export(runs) -> None:
    view = runs.views["SR-01"]
    assert runs.process("SR-01") == []
    assert runs.refs() == ["trial:t1", "trial:t2"]
    line = runs.lines("evidence")[0]
    assert (line["sweep"], line["mode"]) == ("accepting", "oracle-run")
    key = line["evidence"]["key"]
    session = _session(view, "t1")
    assert key["runner"] == {"build_record_sha256": runs.runner_sha}
    assert key["bundle_sha256"] == bundle.sha256(bundle.export(view))
    entry = next(t for t in runs.ctx.runner_record["tasks"] if t["task_id"] == "regex-log")
    assert key["tree_sha256"] == entry["tree_sha256"]  # the runner record's
    assert key["agent_image"] == view["spec"]["tasks"][0]["images"]["agent"]
    assert key["grader_image"] is None
    assert key["plans"] == {"agent": session["egress"]["plan_sha256"], "grader": None}
    assert key["runtime"] == {
        "release_id": session["release_id"],
        "measurement_name": session["measurement_name"],
        "pin_set_sha256": hashlib.sha256(bundle.PIN_SET).hexdigest(),
        "tee_type": session["tee_type"],  # the verified session's
    }
    assert session["tee_type"] == "tdx"
    assert line["evidence"]["reward_micros"] == 1_000_000
    record = runs.lines("records")[0]
    assert (record["outcome"], record["class"], record["ref"]) == (
        "finished",
        "completed",
        "trial:t1",
    )
    assert record["facts"]["crosscheck"]["J8"] == record["facts"]["crosscheck"]["J11"] == "pass"
    assert record["facts"]["execution_evidence_complete"] is True
    assert record["has_install_step"] is False and record["install_record"] is None


@pytest.mark.parametrize(
    "cohort",
    [
        ("sev-snp", FIXTURE_RELEASE),
        ("tdx", "another-release"),
        None,  # an accepting sweep without a cohort writes no line
    ],
    ids=["other-tee", "other-release", "none"],
)
def test_an_oracle_run_line_outside_the_named_cohort_is_not_written(runs, cohort) -> None:
    """The cohort rule in oracle-run mode: the run's TDs are TDX on the fixture release, so a sweep
    naming another TEE or release (or none) writes no line. Each decided trial keeps its finished
    record, with the TD's TEE and release as ``facts.outside_cohort``."""
    runs.ctx.cohort = seed_mod.SeedCohort(*cohort) if cohort is not None else None
    assert runs.process("SR-01") == []
    assert runs.refs() == []
    records = runs.lines("records")
    assert [(r["ref"], r["outcome"], r["class"]) for r in records] == [
        ("trial:t1", "finished", "completed"),
        ("trial:t2", "finished", "completed"),
    ]
    for record in records:
        assert record["facts"]["outside_cohort"] == {
            "role": "agent",
            "tee_type": "tdx",
            "release_id": FIXTURE_RELEASE,
        }
    assert runs.ctx.outside_cohort == 2


def test_an_oracle_run_record_carries_the_observations_from_the_export(runs) -> None:
    view = runs.views["SR-01"]
    runs.process("SR-01")
    observed = runs.lines("records")[0]["observations"]["agent"]
    session = _session(view, "t1")
    assert observed["sandbox_id"] == session["sandbox_id"]
    assert observed["sl10"]["result"] == "pass"
    assert observed["sl10"]["pin_set_sha256"] == hashlib.sha256(bundle.PIN_SET).hexdigest()
    assert observed["storage"] == {
        "mode": session["runtime"]["storage_mode"],
        "tmpfs_bytes": session["runtime"]["tmpfs_bytes"],
    }
    assert observed["start_ack"] == {"at": session["issued_at"], "source": "session.issued_at"}
    assert observed["contacts"]["transcript_state"] == "complete"
    assert set(observed["contacts"]) == {"transcript_state", "allowed", "denied"}


def test_observations_are_unavailable_where_the_export_cannot_show_them(runs) -> None:
    """A failed verdict: the summary says so and the session's facts are unavailable (never a
    default); the key cannot be built, which is a ``SeedStop`` for that trial."""
    view = runs.views["SR-01"]
    sid = _session(view, "t1")["sandbox_id"]
    with pytest.raises(seed_mod.SeedStop, match="complete key"):
        runs.process("SR-01", verdicts={sid: "fail"})
    first = runs.lines("records")[0]
    assert first["outcome"] == "stop27"
    observed = first["observations"]["agent"]
    assert observed["sl10"]["result"] == "fail"
    assert observed["storage"] == observed["start_ack"] == {"unavailable": "no verified session"}
    assert runs.refs() == ["trial:t2"]


def test_an_imported_identity_comes_from_the_exports_import_row(tmp_path) -> None:
    imported = Runs(tmp_path, "SR-07")
    assert imported.process("SR-07") == []
    (line,) = imported.lines("evidence")
    (import_id, row) = next(iter(imported.views["SR-07"]["imports"].items()))
    assert line["evidence"]["key"]["agent_image"] == {
        "kind": "import",
        "repository": row["repository"],
        "manifest_digest": row["manifest_digest"],
        "source_reference": row["source_reference"],
        "import_id": import_id,
    }


def test_an_established_deadline_cut_is_queued_once_and_a_second_stops(runs) -> None:
    """The signed run_deadline record establishes t2's cut (its own signed cut claim) and t3's
    (finalized by the sandbox API from the record, its claim's POST lost); t1 keeps its line;
    fix-git never started and is queued once. The same run again: a second cut of the same
    tasks, and a second deadline-stopped run, is a ``SeedStop``."""
    queued = runs.process("SR-02")
    assert queued == ["train-fasttext", "chess-best-move", "fix-git"]
    assert runs.refs() == ["trial:t1"]
    outcomes = runs.outcomes()
    assert ("train-fasttext", "deadline_cut") in outcomes
    assert ("chess-best-move", "deadline_cut") in outcomes
    assert ("fix-git", "requeued") in outcomes
    cut = next(r for r in runs.lines("records") if r["task_id"] == "train-fasttext")
    assert cut["facts"]["deadline"]["source"] == "api_signal"
    assert not any(o == "finished" and t != "regex-log" for t, o in outcomes)
    with pytest.raises(seed_mod.SeedStop, match="second established deadline cut"):
        runs.process("SR-02")
    assert ("fix-git", "start_failed") in runs.outcomes()  # never started again
    assert runs.ctx.deadline_runs == 2


def test_a_signed_non_cut_result_stays_a_scored_failure(runs) -> None:
    """Trial t1 signed failed before the cut; it is decided failed (an oracle failure, no
    line), never a cut; t2 is cut and queued once."""
    assert runs.process("SR-03") == ["train-fasttext"]
    first = runs.lines("records")[0]
    assert (first["task_id"], first["outcome"], first["class"]) == (
        "regex-log",
        "finished",
        "failed",
    )
    assert first["facts"]["deadline_cut"] is False
    assert runs.refs() == []


@pytest.mark.parametrize("how", ["failure_reason", "view_stopped", "api_result", "trial_detail"])
def test_a_deadline_without_the_signed_record_stops_with_no_oracle_failure(runs, how) -> None:
    """A deadline reported without the signed record (the run view's failure reason or
    stopped, the sandbox API finalizing a trial as cut, or the API's decided detail) is a
    ``SeedStop``: no line, no finished record (so no oracle_failed), every trial stop27."""
    view = copy.deepcopy(runs.views["SR-01"])
    run: dict = {}
    if how == "failure_reason":
        run = {"failure_reason": "run_deadline"}
    elif how == "view_stopped":
        run = {"stopped": "deadline"}
    elif how == "api_result":
        view["results"]["t1"] = {
            "class": "platform_fault",
            "detail_codes": ["run_deadline"],
            "source": "api",
        }
    else:
        view["results"]["t1"] = dict(view["results"]["t1"], detail_codes=["run_deadline"])
    with pytest.raises(seed_mod.SeedStop):
        runs.process("SR-01", view=view, run=run)
    assert runs.lines("evidence") == []
    assert {outcome for _task, outcome in runs.outcomes()} == {"stop27"}


def test_requeue_once_for_incomplete_and_unproven_trials(runs) -> None:
    """The attempt 2 of regex-log is J10 unproven (its attempt 1 holds
    an allocation_unverified create); train-fasttext's TD has no collateral, so its own evidence
    is incomplete. Each is queued once, then start_failed; chess-best-move keeps its line."""
    view = copy.deepcopy(runs.views["SR-05"])
    sid = _session(view, "t2")["sandbox_id"]
    view["sandboxes"][sid]["collateral"] = None
    assert runs.process("SR-05", view=view) == ["regex-log", "train-fasttext"]
    assert runs.refs() == ["trial:t3"]
    reasons = {
        r["task_id"]: r["requeue_reason"]
        for r in runs.lines("records")
        if r["outcome"] == "requeued"
    }
    assert reasons == {"regex-log": "unproven", "train-fasttext": "incomplete"}
    assert runs.process("SR-05", view=view) == []
    outcomes = runs.outcomes()
    assert outcomes.count(("regex-log", "start_failed")) == 1
    assert outcomes.count(("train-fasttext", "start_failed")) == 1
    assert len(runs.lines("evidence")) == 2


def test_any_other_stop_cause_stops_keeping_complete_lines(runs) -> None:
    """The signed manifest's ``trial_fault``: a ``SeedStop``; the complete trial keeps its line, the
    never-started task is not queued."""
    with pytest.raises(seed_mod.SeedStop, match="trial_fault"):
        runs.process("SR-08")
    assert runs.refs() == ["trial:t1"]
    assert not any(o in ("requeued", "start_failed") for _t, o in runs.outcomes())


def _truncate_runner(view: dict) -> dict:
    view = copy.deepcopy(view)
    view["runner"]["records"] = view["runner"]["records"][:-2]
    return view


def _resign_runner(view: dict) -> dict:
    view = copy.deepcopy(view)
    entry = view["runner"]["records"][5]
    entry["signature"] = entry["signature"][:-4] + (
        "AAAA" if entry["signature"][-4:] != "AAAA" else "BBBB"
    )
    return view


@pytest.mark.parametrize("failure", ["j11", "chain_incomplete", "bad_signature", "j8"])
def test_a_run_level_failure_stops_with_no_line(runs, failure) -> None:
    fid = "SR-09" if failure == "j11" else "SR-01"
    view = runs.views[fid]
    if failure == "chain_incomplete":
        view = _truncate_runner(view)
    elif failure == "bad_signature":
        view = _resign_runner(view)
    elif failure == "j8":
        view = copy.deepcopy(view)
        view["spec"]["tasks"][0]["order"] = 7  # the spec no longer hashes to the session's
    with pytest.raises(seed_mod.SeedStop):
        runs.process(fid, view=view)
    assert runs.lines("evidence") == []
    assert {outcome for _task, outcome in runs.outcomes()} == {"stop27"}


def test_a_latched_run_exported_by_the_api_stops_with_no_line(runs) -> None:
    """The sandbox API latched an evidence failure on the runner TD after both results; its
    export's report and flags say fail while the export's bytes alone evaluate to pass. The run
    fails offline: a ``SeedStop``, no line."""
    with pytest.raises(seed_mod.SeedStop, match="runner_unbound"):
        runs.process("SR-01", latched=True)
    assert runs.lines("evidence") == []
    assert runs.outcomes() and {o for _t, o in runs.outcomes()} == {"stop27"}
    assert {r["facts"]["crosscheck"]["state"] for r in runs.lines("records")} == {"fail"}


def test_a_run_view_naming_another_runner_record_stops(runs) -> None:
    with pytest.raises(seed_mod.SeedStop, match="not the one sized with"):
        runs.process("SR-01", run={"runner": {"build_record_sha256": "6" * 64}})
    assert runs.lines("evidence") == [] and runs.lines("records") == []


@pytest.mark.parametrize("what", ["run_id", "tasks", "garbage"])
def test_an_export_that_is_not_the_submitted_run_stops(runs, what) -> None:
    kwargs: dict = {}
    if what == "run_id":
        kwargs["run"] = {"id": "run-other"}
    elif what == "tasks":
        kwargs["submitted"] = ["regex-log"]
    else:
        kwargs["data"] = b"not an export"
    with pytest.raises(seed_mod.SeedStop):
        runs.process("SR-01", **kwargs)
    assert runs.lines("evidence") == []
    assert runs.outcomes() and {o for _t, o in runs.outcomes()} == {"stop27"}


def test_the_install_record_comes_from_the_grader_chain_and_the_requirement_from_the_candidate(
    tmp_path,
) -> None:
    """The grader install exec on an oracle run: both trials are decided completed; t1's grader
    install exec exited 0, t2's exited 1. Both records carry the install record and the candidate's
    has_install_step; the listing rule (the generator) decides support from them."""
    patch = Runs(tmp_path, "SR-04")
    assert patch.process("SR-04") == []
    first, second = patch.lines("records")
    assert first["has_install_step"] is True and second["has_install_step"] is True
    assert first["install_record"]["exit_code"] == 0 and not first["install_record"]["timed_out"]
    assert second["install_record"]["exit_code"] == 1
    assert first["observations"]["grader"]["sl10"]["result"] == "pass"
    key = patch.lines("evidence")[0]["evidence"]["key"]
    grader = _session(patch.views["SR-04"], "t1", "grader")
    assert key["grader_image"] == patch.views["SR-04"]["spec"]["tasks"][0]["images"]["grader"]
    assert key["plans"]["grader"] == grader["egress"]["plan_sha256"]
    patch.cset["tasks"][0]["has_install_step"] = False
    assert patch.process("SR-04") == []
    assert patch.lines("records")[2]["has_install_step"] is False


# An oracle run's grader plan comes from the served signed list (a listed task's grading_network,
# or an excluded grading_needs_network entry's), never from the request: the tool sends no hosts,
# plans its runs from the served list, and checks the plan the export's signed list gives.
NETWORK = {
    "label": "online_grading",
    "hosts": [{"host": "httpbin.org", "ports": [80, 443]}],
    "reason": "the tests call httpbin.org while they grade",
}


def _served(patch: Runs, listed: dict, excluded: dict | None = None) -> dict:
    """The served list's set for ``patch``'s set: listed ``{task_id: grading_network or None}``
    and excluded ``{task_id: (reason, grading_network or None)}`` entries."""
    tasks = []
    for task_id, network in listed.items():
        entry = {"task_id": task_id, "image": None, "grader_image": None}
        if network is not None:
            entry["grading_network"] = copy.deepcopy(network)
        tasks.append(entry)
    left_out = []
    for task_id, (reason, network) in (excluded or {}).items():
        entry = {"task_id": task_id, "upstream_reference": None, "reason": reason, "detail": "x"}
        if network is not None:
            entry["grading_network"] = copy.deepcopy(network)
        left_out.append(entry)
    return {
        "set_id": patch.ctx.set_id,
        "harness": patch.cset["harness"],
        "grading": {"mode": patch.cset["grading_mode"]},
        "tasks": tasks,
        "excluded_tasks": left_out,
    }


def test_an_oracle_request_never_names_grader_hosts(tmp_path) -> None:
    """Every entry is exactly ``{agent, grader}``, whatever hosts the served list gives (the
    sandbox API refuses an entry that carries ``grading_network``); a run of tasks the served
    list gives different grader plans is refused locally, as the sandbox API refuses it
    (``grading_network_mixed``)."""
    patch = Runs(tmp_path, "SR-04")
    first, second = (t["task_id"] for t in patch.cset["tasks"])
    gnn = "grading_needs_network"
    for served in (
        None,
        _served(patch, {first: NETWORK, second: NETWORK}),
        _served(patch, {}, {first: (gnn, NETWORK), second: (gnn, NETWORK)}),
        _served(patch, {first: None}, {second: ("oracle_failed", None)}),
    ):
        patch.ctx.served_set = served
        body = seed_mod.build_run_request(patch.ctx, [first, second])
        assert [set(e) for e in body["candidate"]["entries"].values()] == [{"agent", "grader"}] * 2
    for served in (
        _served(patch, {first: NETWORK, second: None}),
        _served(patch, {first: NETWORK}, {second: ("oracle_failed", None)}),
        _served(patch, {}, {first: (gnn, NETWORK), second: (gnn, None)}),
    ):
        patch.ctx.served_set = served
        with pytest.raises(seed_mod.SeedRefused) as info:
            seed_mod.build_run_request(patch.ctx, [first, second])
        assert info.value.code == "invalid_request" and "grading_network_mixed" in str(info.value)
        body = seed_mod.build_run_request(patch.ctx, [first])
        assert set(body["candidate"]["entries"][first]) == {"agent", "grader"}


def test_the_tool_plans_runs_by_the_grader_plan_the_served_list_gives(tmp_path) -> None:
    """``grader_plan_groups``: one group per served-list plan, in candidate order; a task the
    list gives no hosts (unlisted, or excluded for another reason) groups with offline tasks;
    without the served list (not read) every task is offline."""
    from chutes_sandboxes import plans

    patch = Runs(tmp_path, "SR-04")
    first, second = (t["task_id"] for t in patch.cset["tasks"])
    patch.ctx.served_set = _served(patch, {}, {second: ("grading_needs_network", NETWORK)})
    assert seed_mod.grader_plan_groups(patch.ctx, [first, second]) == [[first], [second]]
    assert patch.ctx.served_grader_plan(second) == plans.grader_plan(
        {plans.GRADING_NETWORK: NETWORK}
    )
    assert patch.ctx.served_grader_plan(first) == plans.grader_plan({})
    patch.ctx.served_set = _served(patch, {}, {second: ("oracle_failed", None)})
    assert seed_mod.grader_plan_groups(patch.ctx, [first, second]) == [[first, second]]
    patch.ctx.served_set = None
    assert seed_mod.grader_plan_groups(patch.ctx, [first, second]) == [[first, second]]


async def test_the_served_set_is_read_from_the_served_list() -> None:
    """``served_set_of``: the set's entry of ``GET /v1/sets``'s bytes; None when it is not there
    or the bytes are no task list."""

    class Client:
        def __init__(self, data: bytes) -> None:
            self.data = data

        async def sets_raw(self) -> bytes:
            return self.data

    item = {"set_id": "s", "tasks": [], "excluded_tasks": []}
    listed = json.dumps({"sets": [{"set_id": "other"}, item]}).encode()
    assert await seed_mod.served_set_of(Client(listed), "s") == item
    assert await seed_mod.served_set_of(Client(listed), "missing") is None
    for data in (b"not json", b"[]", b'{"sets": 1}', b'{"sets": [1]}'):
        assert await seed_mod.served_set_of(Client(data), "s") is None


async def test_an_oracle_run_of_a_patch_transfer_set_plans_from_the_served_list(
    seeding, tmp_path, monkeypatch
) -> None:
    """``run_seed`` in oracle-run mode for a patch-transfer set reads ``GET /v1/sets`` once and
    plans with the set's entries: here the candidate's task is excluded grading_needs_network
    with signed hosts, so its run plan is those hosts'; the tool still sends no hosts."""
    from chutes_sandboxes import plans
    from tests.unit.test_generate import SWE

    task_id, _task_dir, _x2 = _patch_transfer_candidate(seeding, tmp_path)
    served = {
        "set_id": SWE,
        "tasks": [],
        "excluded_tasks": [
            {
                "task_id": task_id,
                "upstream_reference": None,
                "reason": "grading_needs_network",
                "detail": "x",
                "grading_network": NETWORK,
            }
        ],
    }
    seeding.stack.sets_body = json.dumps({"sets": [{"set_id": "other"}, served]}).encode()
    seen = []

    async def capture(ctx, tasks, sizer) -> None:
        body = seed_mod.build_run_request(ctx, list(tasks))
        seen.append((ctx.served_set, ctx.served_grader_plan(task_id), body))

    monkeypatch.setattr(seed_mod, "seed_oracle_runs", capture)
    runner_path, runner_sha = _runner_file(tmp_path, "SR-01")
    argv = seeding.argv(
        "--runner-record", str(runner_path), "--runner-record-sha256", runner_sha, mode="oracle-run"
    )
    argv[argv.index("--set") + 1] = SWE
    argv[argv.index("--tasks") + 1] = task_id
    HOLDER.set_token(PASSWORD)
    try:
        code = await seed_mod.run_seed(
            seed_mod.parser().parse_args(argv), sleep=seeding.sleep, poll_seconds=0
        )
    finally:
        HOLDER.clear()
    assert code == 0
    ((got, plan, body),) = seen
    assert got == served
    assert plan == plans.grader_plan({plans.GRADING_NETWORK: NETWORK})
    assert set(body["candidate"]["entries"][task_id]) == {"agent", "grader"}
    assert sum(1 for r in seeding.stack.requests if r["path"] == "/v1/sets") == 1


def test_an_export_whose_grader_plan_is_not_its_signed_lists_is_not_the_run(tmp_path):
    """The export's signed spec must carry the grader plan its exported signed list gives the
    run's tasks (the evidence key's plans.grader names it): SR-04 ran offline, so an export
    whose list gives its task hosts (listed, or excluded grading_needs_network) is not that run
    (a ``SeedStop``, no line); a list that gives none, or an excluded entry of another reason, is.
    The request never decides it."""
    patch = Runs(tmp_path, "SR-04")
    view = patch.views["SR-04"]
    first = view["spec"]["tasks"][0]["task_id"]
    request = patch.request("SR-04")

    def export(served: dict | None) -> bytes:
        def edit(out: dict[str, bytes]) -> None:
            if served is not None:
                out["catalog/sets.json"] = json.dumps({"sets": [served]}).encode()

        return bundle.export(view, edit=edit)

    def check(served: dict | None) -> str | None:
        run = seed_mod.verify_export(seed_mod.read_export(export(served)))
        return seed_mod.run_mismatch(patch.ctx, {"id": run.run_id}, run, request)

    gnn = "grading_needs_network"
    assert check(None) is None
    assert check(_served(patch, {first: None})) is None
    assert check(_served(patch, {}, {first: ("oracle_failed", None)})) is None
    for served in (_served(patch, {first: NETWORK}), _served(patch, {}, {first: (gnn, NETWORK)})):
        assert "another grader plan than its signed task list gives" in str(check(served))
    patch.ctx.served_set = _served(patch, {first: NETWORK})  # planning only: not the evidence
    assert check(None) is None
    with pytest.raises(seed_mod.SeedStop, match="another grader plan"):
        patch.process("SR-04", data=export(_served(patch, {first: NETWORK})), request=request)
    assert patch.refs() == []


# ------------------------------------------- oracle-run mode against the fake's POST /v1/runs


def _fixture_candidate(view: dict) -> dict:
    spec = view["spec"]
    return {
        "set_id": spec["set"]["set_id"],
        "harness": spec["set"]["harness"],
        "grading_mode": spec["set"]["grading_mode"],
        "source": {
            "kind": "git",
            "repository": "https://example.test/tb2.git",
            "commit": TB2_PIN,
            "path": "",
        },
        "recommended_allow": spec["egress"]["allow"],
        "tasks": [
            {
                "task_id": task["task_id"],
                "path": task["task_id"],
                "tree_sha256": task["tree_sha256"],
                "tests_tree_sha256": "2" * 64,
                "docker_image": f"alexgshaw/{task['task_id']}:20251031",
                "images": {
                    "agent_ready": task["images"]["agent"],
                    "grader_ready": task["images"]["grader"],
                },
            }
            for task in spec["tasks"]
        ],
    }


def _register_identity(stack, identity: dict, set_id: str, task_id: str, variant: str) -> None:
    stack.registrations.append(
        {
            "sha": identity["build_record_sha256"],
            "set_id": set_id,
            "task_id": task_id,
            "variant": variant,
            "repository": identity["repository"],
            "manifest_digest": identity["manifest_digest"],
        }
    )


def _pin_signed(seeding: Seeding, monkeypatch, view: dict) -> None:
    """The tool is pinned to the candidate digest the signed fixture's spec carries, injected as
    the nonce is (a pre-signed spec cannot name the test's candidate file): the tool's
    ``--candidate-sha256`` is that digest, and it reads the test's candidate under it."""
    signed = view["spec"]["set"]["candidate_catalog_sha256"]
    read = seed_mod.load_catalog_file

    def load(path, sha256, **kw):
        assert sha256 == signed
        return read(path, hashlib.sha256(Path(path).read_bytes()).hexdigest(), **kw)

    monkeypatch.setattr(seed_mod, "load_catalog_file", load)
    seeding.pin = signed


def _fixture_cohort(seeding: Seeding, view: dict) -> bytes:
    """The fake API serves the pin set v2 of the signed fixture's sessions (their one TDX release
    and its measurement names), and the accepting sweep names that cohort, as an operator seeding on
    that release would; returns the pin set bytes."""
    sessions = [sbx["session"] for sbx in view["sandboxes"].values()]
    ((tee, release),) = {(s["tee_type"], s["release_id"]) for s in sessions}
    names = sorted({s["measurement_name"] for s in sessions})
    pins = (
        json.dumps(
            {
                "schema": "chutes.sandbox-pin-set.v2",
                "releases": [
                    {
                        "tee_type": tee,
                        "release_id": release,
                        "pins": [{"measurement_name": name} for name in names],
                    }
                ],
            }
        )
        + "\n"
    ).encode()
    seeding.stack.pin_set = pins
    seeding.cohort = (tee, release)
    return pins


def _runner_file(tmp_path: Path, fid: str) -> tuple[Path, str]:
    record = bundle.runner_record(fid)
    path = tmp_path / f"runner-{fid}.json"
    path.write_text(json.dumps(record))
    return path, canonical_sha256(record)


@pytest.mark.parametrize("fresh", [False, True])
async def test_an_oracle_run_through_the_fake_writes_lines_from_its_verified_export(
    seeding, tmp_path, monkeypatch, fresh: bool
) -> None:
    """End to end: the budgets-sized run is admitted, polled to terminal, its export read and
    verified; two lines keyed from it, the runner record sized with in each key. The export
    is the run the tool submitted: its spec and manifest carry the request's nonce. With a
    fresh nonce, the API serving this authentic export of an older request gives no line: a
    ``SeedStop``."""
    view = bundle.load("SR-01")
    _pin_signed(seeding, monkeypatch, view)
    _fixture_cohort(seeding, view)
    if not fresh:
        monkeypatch.setattr(seed_mod, "new_client_nonce", lambda: view["spec"]["client_nonce"])
    for task in view["spec"]["tasks"]:
        _register_identity(
            seeding.stack,
            task["images"]["agent"],
            "terminal-bench-2",
            task["task_id"],
            "agent_ready",
        )
    seeding.candidate = {
        "schema": "chutes.sandbox-candidate-catalog.v1",
        "sets": [_fixture_candidate(view)],
    }
    runner_path, runner_sha = _runner_file(tmp_path, "SR-01")
    seeding.stack.run_scripts.append(
        {
            "id": view["run_id"],
            "view": {
                "state": "completed",
                "stopped": None,
                "runner": {"build_record_sha256": runner_sha},
            },
            "bundle": bundle.export(view, pin_set=seeding.stack.pin_set),
            "polls": 1,
        }
    )
    argv = ("--runner-record", str(runner_path), "--runner-record-sha256", runner_sha)
    original = seeding.argv

    def argv_with_tasks(*extra, **kw):
        out = original(*extra, **kw)
        out[out.index("--tasks") + 1] = "train-fasttext,regex-log"
        return out

    seeding.argv = argv_with_tasks  # type: ignore[method-assign]
    code = await seeding.run(*argv, mode="oracle-run")
    (body,) = seeding.stack.run_requests
    assert body["tasks"] == ["regex-log", "train-fasttext"]  # candidate order, one run
    assert (body["client_nonce"] == view["spec"]["client_nonce"]) is not fresh
    # The accepting sweep's run asks for its cohort's TEE.
    assert body["tee"] == seeding.cohort[0] == "tdx"
    if fresh:
        assert code == seed_mod.EXIT_STOPPED and seeding.lines("evidence") == []
        assert {r["outcome"] for r in seeding.lines("records")} == {"stop27"}
        return
    assert code == 0
    lines = seeding.lines("evidence")
    assert [line["evidence"]["ref"] for line in lines] == ["trial:t1", "trial:t2"]
    assert all(
        line["evidence"]["key"]["runner"]["build_record_sha256"] == runner_sha for line in lines
    )
    assert any(r["path"].endswith("/evidence") for r in seeding.stack.requests)


@pytest.mark.parametrize("cohort", [None, ("sev-snp", "s1"), ("tdx", "r2")])
async def test_only_an_accepting_sweeps_run_asks_for_a_tee(seeding, cohort) -> None:
    """``submit_run`` asks for the accepting sweep's cohort TEE, so the sandbox API binds the
    run there or refuses it; a run without a cohort asks for none (``any``)."""
    sent: list[tuple[str | None, dict]] = []

    class Client:
        async def whoami(self) -> dict:
            return {"capacity": {"sandbox_role_free": 6, "run_active": False}}

        async def start_run(self, body, *, idempotency_key, tee=None) -> dict:
            assert idempotency_key
            sent.append((tee, body))
            return {"id": "run-x", "state": "completed"}

    ctx = _oracle_ctx(seeding)
    ctx.client = Client()  # type: ignore[assignment]
    ctx.cohort = None if cohort is None else seed_mod.SeedCohort(*cohort)
    view = await seed_mod.submit_run(ctx, {"set_id": "s"})
    assert view["id"] == "run-x"
    assert sent == [(None if cohort is None else cohort[0], {"set_id": "s"})]


def _oracle_run_script(seeding, tmp_path, monkeypatch, finish_phases):
    """The SR-01 oracle run, scripted terminal with the given finish phases."""
    view = bundle.load("SR-01")
    _pin_signed(seeding, monkeypatch, view)
    _fixture_cohort(seeding, view)
    monkeypatch.setattr(seed_mod, "new_client_nonce", lambda: view["spec"]["client_nonce"])
    for task in view["spec"]["tasks"]:
        _register_identity(
            seeding.stack,
            task["images"]["agent"],
            "terminal-bench-2",
            task["task_id"],
            "agent_ready",
        )
    seeding.candidate = {
        "schema": "chutes.sandbox-candidate-catalog.v1",
        "sets": [_fixture_candidate(view)],
    }
    runner_path, runner_sha = _runner_file(tmp_path, "SR-01")
    seeding.stack.run_scripts.append(
        {
            "id": view["run_id"],
            "view": {
                "state": "completed",
                "stopped": None,
                "runner": {"build_record_sha256": runner_sha},
            },
            "bundle": bundle.export(view, pin_set=seeding.stack.pin_set),
            "polls": 1,
            "finish_phases": finish_phases,
        }
    )
    original = seeding.argv

    def argv_with_tasks(*extra, **kw):
        out = original(*extra, **kw)
        out[out.index("--tasks") + 1] = "train-fasttext,regex-log"
        return out

    seeding.argv = argv_with_tasks  # type: ignore[method-assign]
    return ("--runner-record", str(runner_path), "--runner-record-sha256", runner_sha)


async def test_the_export_is_fetched_only_after_the_run_retires(
    seeding, tmp_path, monkeypatch
) -> None:
    """The sandbox API reports ``completed`` before the runner's close is stored, so an export
    fetched then holds an incomplete runner chain (crosscheck ``pending``) and the tool would
    stop with a ``SeedStop``. The tool waits through the API's finishing phases and fetches the
    export once the run has retired; the lines come from that export."""
    argv = _oracle_run_script(
        seeding,
        tmp_path,
        monkeypatch,
        ["manifest_stored", "close_requested", "close_stored", "retired"],
    )
    code = await seeding.run(*argv, mode="oracle-run")
    assert code == 0
    assert seeding.stack.export_phases == ["retired"]
    assert [line["evidence"]["ref"] for line in seeding.lines("evidence")] == [
        "trial:t1",
        "trial:t2",
    ]


@pytest.mark.parametrize("slots", [None, "6"])
async def test_mode_p_through_the_fake_submits_beside_an_active_run(
    seeding, tmp_path, monkeypatch, slots
) -> None:
    """Modes S and P end to end: whoami first reports a run active elsewhere on
    the stack. Mode S (no ``--runner-slots``) pauses until it reads false; mode P
    (``--runner-slots 6``) submits at once into a free runner slot. Either way the run's
    verified export gives the same two lines."""
    argv = _oracle_run_script(seeding, tmp_path, monkeypatch, ["retired"])
    if slots is not None:
        argv = (*argv, "--runner-slots", slots)
    busy = dict(seeding.stack.capacity, run_active=True)
    seeding.stack.capacity_script = [busy]
    assert await seeding.run(*argv, mode="oracle-run") == 0
    whoamis = len(seeding.stack.calls("GET", "/v1/auth/whoami"))
    assert whoamis == (1 if slots else 2)
    assert len(seeding.stack.run_requests) == 1
    assert [line["evidence"]["ref"] for line in seeding.lines("evidence")] == [
        "trial:t1",
        "trial:t2",
    ]


async def test_a_run_that_never_retires_stops_naming_its_phase(
    seeding, tmp_path, monkeypatch
) -> None:
    """A terminal run still finishing after the bound gives no line, never an export
    fetched mid-finish; each submitted task records stop27 naming the phase seen."""
    argv = _oracle_run_script(seeding, tmp_path, monkeypatch, ["close_requested"])
    code = await seeding.run(*argv, mode="oracle-run")
    assert code == seed_mod.EXIT_STOPPED
    assert seeding.stack.export_phases == []
    assert seeding.lines("evidence") == []
    records = seeding.lines("records")
    assert {r["outcome"] for r in records} == {"stop27"}
    assert all("close_requested" in r["detail"] for r in records)


def _generator():
    spec = importlib.util.spec_from_file_location("generate", REPO_ROOT / "catalog/generate.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


async def test_each_oracle_run_line_passes_the_generator_against_the_kept_export(
    seeding, tmp_path, monkeypatch, capsys
) -> None:
    """The sandbox API rebuilds every export (a new ``bundle.json.created_at``), so
    the generator can verify a line only against the bytes the tool hashed. The tool keeps them
    as ``<bundles>/<bundle_sha256>.tar`` (the generator's ``--bundles`` layout), written
    atomically, and its output names that directory. Each line it writes then passes the
    generator's ``oracle_run_ok`` and ``key_matches`` (the candidate's expected key, the cohort
    of the pin set ``GET /v1/pins`` serves) against the kept bytes."""
    view = bundle.load("SR-01")
    session = _session(view, "t1")
    pins = _fixture_cohort(seeding, view)
    _pin_signed(seeding, monkeypatch, view)
    monkeypatch.setattr(seed_mod, "new_client_nonce", lambda: view["spec"]["client_nonce"])
    for task in view["spec"]["tasks"]:
        _register_identity(
            seeding.stack,
            task["images"]["agent"],
            "terminal-bench-2",
            task["task_id"],
            "agent_ready",
        )
    seeding.candidate = {
        "schema": "chutes.sandbox-candidate-catalog.v1",
        "sets": [_fixture_candidate(view)],
    }
    runner_path, runner_sha = _runner_file(tmp_path, "SR-01")
    served = bundle.export(view, pin_set=pins)
    seeding.stack.run_scripts.append(
        {
            "id": view["run_id"],
            "view": {
                "state": "completed",
                "stopped": None,
                "runner": {"build_record_sha256": runner_sha},
            },
            "bundle": served,
            "polls": 1,
        }
    )
    argv = seeding.argv(
        "--runner-record", str(runner_path), "--runner-record-sha256", runner_sha, mode="oracle-run"
    )
    argv[argv.index("--tasks") + 1] = "regex-log,train-fasttext"
    HOLDER.set_token(PASSWORD)
    try:
        args = seed_mod.parser().parse_args(argv)
        code = await seed_mod.run_seed(args, sleep=seeding.sleep, poll_seconds=0)
    finally:
        HOLDER.clear()
    assert code == 0
    bundles = seeding.out / "bundles"
    generate = _generator()
    # The fixtures' plans are the sandbox runtime's scenario plans, not hosted_plan's
    # (test_generate.OracleRuns).
    plans = {"agent": session["egress"]["plan_sha256"], "grader": None}
    monkeypatch.setattr(generate, "expected_plans", lambda harness, mode, allow: plans)
    decider = generate._Decider(
        generate.SetsInputs(
            mode="x2",
            candidate=seeding.candidate,
            task_list={},
            reviewed_at="",
            source_commit="",
            bundles=bundles,
            cohort=generate.Cohort.from_bytes(pins),
            runner_records=[runner_sha],
        )
    )
    cset = seeding.candidate["sets"][0]
    lines = generate.load_evidence([seeding.out / "accepting.evidence.jsonl"])
    assert [line["evidence"]["ref"] for line in lines] == ["trial:t1", "trial:t2"]
    for line in lines:
        key = line["evidence"]["key"]
        assert decider.oracle_run_ok(line, cset["set_id"], key["task_id"]) == (True, "")
        task = next(t for t in cset["tasks"] if t["task_id"] == key["task_id"])
        expected = decider.expected_key(cset, task, cset["recommended_allow"])
        assert decider.key_matches(key, expected, cset["set_id"])
    digest = hashlib.sha256(served).hexdigest()
    assert {line["evidence"]["key"]["bundle_sha256"] for line in lines} == {digest}
    assert [p.name for p in bundles.iterdir()] == [f"{digest}.tar"]  # no partial file left
    assert (bundles / f"{digest}.tar").read_bytes() == served
    assert f"bundles: {bundles}" in capsys.readouterr().out.splitlines()


async def test_an_oracle_run_stop_cause_through_the_fake_exits_with_the_stop(
    seeding, tmp_path, monkeypatch
) -> None:
    view = bundle.load("SR-08")
    _pin_signed(seeding, monkeypatch, view)
    _fixture_cohort(seeding, view)
    monkeypatch.setattr(seed_mod, "new_client_nonce", lambda: view["spec"]["client_nonce"])
    for task in view["spec"]["tasks"]:
        _register_identity(
            seeding.stack,
            task["images"]["agent"],
            "terminal-bench-2",
            task["task_id"],
            "agent_ready",
        )
    seeding.candidate = {
        "schema": "chutes.sandbox-candidate-catalog.v1",
        "sets": [_fixture_candidate(view)],
    }
    runner_path, runner_sha = _runner_file(tmp_path, "SR-08")
    seeding.stack.run_scripts.append(
        {
            "id": view["run_id"],
            "view": {
                "state": "failed",
                "stopped": "trial_fault",
                "runner": {"build_record_sha256": runner_sha},
            },
            "bundle": bundle.export(view),
        }
    )
    argv = seeding.argv(
        "--runner-record", str(runner_path), "--runner-record-sha256", runner_sha, mode="oracle-run"
    )
    argv[argv.index("--tasks") + 1] = "regex-log,train-fasttext"
    args = seed_mod.parser().parse_args(argv)
    HOLDER.set_token(PASSWORD)
    try:
        code = await seed_mod.run_seed(args, sleep=seeding.sleep, poll_seconds=0)
    finally:
        HOLDER.clear()
    assert code == seed_mod.EXIT_STOPPED
    assert [line["evidence"]["ref"] for line in seeding.lines("evidence")] == ["trial:t1"]


async def test_a_terminal_run_whose_export_is_not_served_stops(seeding, tmp_path) -> None:
    """A run without its export gives no line; each submitted task records stop27."""
    view = bundle.load("SR-01")
    for task in view["spec"]["tasks"]:
        _register_identity(
            seeding.stack,
            task["images"]["agent"],
            "terminal-bench-2",
            task["task_id"],
            "agent_ready",
        )
    seeding.candidate = {
        "schema": "chutes.sandbox-candidate-catalog.v1",
        "sets": [_fixture_candidate(view)],
    }
    runner_path, runner_sha = _runner_file(tmp_path, "SR-01")
    seeding.stack.run_scripts.append(
        {
            "id": view["run_id"],
            "view": {
                "state": "completed",
                "stopped": None,
                "runner": {"build_record_sha256": runner_sha},
            },
            "bundle": None,
        }
    )
    argv = seeding.argv(
        "--runner-record", str(runner_path), "--runner-record-sha256", runner_sha, mode="oracle-run"
    )
    argv[argv.index("--tasks") + 1] = "regex-log,train-fasttext"
    args = seed_mod.parser().parse_args(argv)
    HOLDER.set_token(PASSWORD)
    try:
        code = await seed_mod.run_seed(args, sleep=seeding.sleep, poll_seconds=0)
    finally:
        HOLDER.clear()
    assert code == seed_mod.EXIT_STOPPED
    assert seeding.lines("evidence") == []
    records = seeding.lines("records")
    assert sorted((r["task_id"], r["outcome"]) for r in records) == [
        ("regex-log", "stop27"),
        ("train-fasttext", "stop27"),
    ]
