"""A hosted OpenShell variant trial through pinned Harbor on the fake API, past the agent create
(the variant runner fault's end-to-end check): the runner TD's recording client with the run's
relay, an installed Claude Code driver, a run spec v7 and its signed variant identity. A second
trial's agent sandbox is created and fails its start: its claim names the codes the sandbox API's
view gave.

- the agent sandbox's create carries the spec's agent plan unchanged (no setup phase);
- the binding: the agent TD's signed v5 session passes the runner's pre-use check (the variant's
  plan v2 derived from the spec's agent plan, its ``run-relay`` provider, the fence, the create's
  plan digest and the OpenShell release pin), then the relay admission: the trial's relay token
  sealed by the runner to that session (``hosted-policy-v1`` with the ``run-relay`` profile for
  port 18443) and installed (``PUT /openshell/credentials``) before the sandbox is bound and used;
- the agent phase: the driver's ``test -x`` and the CLI's one turn run there (Harbor's set(A)
  sends nothing: the sandbox starts in it);
- the restore: one egress advance, into grading;
- the identity: the fake API refuses an exec ``user`` on the variant sandbox before its grade
  handoff as chutes-api does (``identity_from_policy``), so no exec before the advance names one,
  and Harbor's mount directories are made as root after it;
- the verdict: the verifier runs in grading and the bound reward file gives the claim.

The task is synthetic (``tests.fakes.harbor_tasks``), the TEE roots synthetic
(``tests.fakes.tee``) and every value a dummy. The CLI is a stand-in script at a path in the
sandbox's own root: the image's real path is under ``/usr``, which the fake executor mounts from
the host read-only. sandboxd's grade handoff (the fresh root container made from the agent's final
filesystem at the advance into grading, in the same TD) is not modelled: the fake API has no
container to hand off, so the verifier runs in the agent's root after the advance.

With ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` (``scripts/check.sh``'s verify-extra tests, in the
Harbor env, which installs the extra) a missing extra fails this test; without it the test is
skipped, and a skip is not evidence."""

from __future__ import annotations

import dataclasses
import os
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes_runner import agents, installed_cli, variant
from chutes_sandboxes_runner import binding as binding_mod
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial
from chutes_sandboxes_runner.results import SHARED_LABEL

from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.credentials import HOLDER
from tests.fakes import evidence_v3 as e3
from tests.fakes import evidence_v5 as e5
from tests.fakes import runner_td as fakes
from tests.fakes import tee
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task

pytestmark = pytest.mark.anyio

TRIAL = "trial-0001"
SHARED_SET = {
    "set_id": "terminal-bench-2",
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": "shared", "label": SHARED_LABEL},
}
STAND_IN_CLI = "/opt/fixture-cli/claude.exe"
STAND_IN_SCRIPT = "#!/bin/bash\nset -euo pipefail\necho 42 > /app/answer.txt\n"


@pytest.fixture
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    yield pinned
    HOLDER.clear()


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    yield chutes_env
    HOLDER.clear()


class TrialGate:
    """The trial's model gate as the trial path and the relay's admission use it (no model call
    is made: the CLI is a stand-in); its sealed state is recorded."""

    def __init__(self, recorder) -> None:
        self.recorder = recorder
        self.secrets: list[str] = []
        self.ended = False
        self.finished = False
        self.state = dataclasses.make_dataclass("State", [("latched", bool, False)])()

    def add_secret(self, value: str) -> None:
        self.secrets.append(value)

    def start_trial(self, trial_id: str, attempt: int) -> None:
        self.trial = (trial_id, attempt)

    def end_agent_phase(self) -> None:
        self.ended = True

    async def finish_trial(self) -> None:
        self.finished = True

    def model_calls(self, trial_id: str) -> dict[str, Any]:
        return ss.model_calls_aggregate(self.recorder.records, trial_id)


def _spec(built) -> dict[str, Any]:
    """Run spec v7 (the variant's) whose agent plan is the one ``built``'s session derives from."""
    plan = e5.hosted_spec_plan()
    return {
        "schema": ss.RUN_SPEC_SCHEMA_V7,
        "run_id": built.session["run_id"],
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


async def test_a_hosted_variant_trial_runs_past_its_create_to_a_recorded_verdict(
    runner_env, synthetic, tmp_path, monkeypatch
) -> None:
    built = e5.hosted_variant(relay_root_spki="ab" * 32, trial_id=TRIAL, run_id="run-fixture")
    spec = _spec(built)
    plan = spec["egress"]["plans"]["agent"]
    # The image's CLI path is under the host's /usr in the fake executor: the driver and its argv
    # take a stand-in path in the sandbox's own root (the relay profile and policy keep theirs).
    claude_code = agents.CLAUDE_CODE
    stand_in = dataclasses.replace(claude_code, binary=STAND_IN_CLI)
    monkeypatch.setattr(installed_cli.ClaudeCodeCli, "CLI", stand_in)
    monkeypatch.setattr(agents, "CLAUDE_CODE", stand_in)

    def seed(root) -> None:
        cli = root / STAND_IN_CLI.lstrip("/")
        cli.parent.mkdir(parents=True, exist_ok=True)
        cli.write_text(STAND_IN_SCRIPT)
        cli.chmod(0o755)

    installed: list[bytes] = []
    # What the runner had recorded when the TD installed the envelope: no sandbox_bound yet.
    bound_at_install: list[int] = []

    def credentials(sbx, body: bytes) -> dict[str, Any]:
        installed.append(body)
        bound_at_install.append(sum(1 for r in sink.records if r["op"] == "sandbox_bound"))
        return {
            "envelope_sha256": ss.sha256_hex(body),
            "providers": [{"name": "run-relay", "status": "installed"}],
        }

    runner_env.next_ids = [built.sandbox_id]
    runner_env.on_create = seed
    runner_env.variant_run_ids = {spec["run_id"]}

    def attested(sbx):
        # The agent TD's signed session, bound to this create (its lifetime, process and image), as
        # the sandbox API verifies it; signed again by the synthetic boot key.
        if sbx.id != built.sandbox_id:
            return None
        params = ss.create_view(sbx.create_body)
        session = built.session
        session["lifetime_max_seconds"] = params["lifetime_seconds"]
        session["process"] = dict(session["process"], requested=params["process"])
        session["task_image"] = dict(
            session["task_image"],
            repository=agent_image["repository"],
            manifest_digest=agent_image["manifest_digest"],
            build_record_sha256=agent_image["build_record_sha256"],
            upstream_reference=None,
        )
        session["runtime"] = binding_mod.session_runtime(
            session, agent_image, spec=spec, builds=bindings.builds, imports={}
        )
        built.signature = e3.sign_session(session, built.vm)
        return e5.attestation_view(synthetic, built)

    runner_env.attestation_view = attested
    runner_env.openshell_credentials = credentials

    sink = fakes.SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await fakes.opened(sink, recorder)
    # The agent image's build record as the runner image bakes it (under 4 GiB: tmpfs).
    build = {
        "image": {
            "repository": "sandbox/tasks/terminal-bench-2/hello-world/agent_ready",
            "uncompressed_bytes": 1 << 30,
        }
    }
    build_sha = canonical_sha256(build)
    agent_image = {
        "kind": "build",
        "repository": build["image"]["repository"],
        "manifest_digest": "sha256:" + "a" * 64,
        "build_record_sha256": build_sha,
    }
    bindings = binding_mod.Bindings(
        spec=spec, runner_sandbox_id=fakes.RUNNER_SID, builds={build_sha: build}
    )
    bindings.variant = variant.RunnerRelay(
        relay=variant.rl.Relay(model="m/x"),
        spec=spec,
        session={
            "keys": {
                "relay_root_spki_sha256": built.session["openshell"]["relay"]["issuer_spki_sha256"]
            }
        },
        agent=claude_code,
        address=e5.RELAY["address"],
        table=e5.table_with(built),
    )
    gate = TrialGate(recorder)
    identity = ("build_ref", build_sha)
    bindings.open_trial(TRIAL, {"images": {"agent": agent_image, "grader": None}}, gate=gate)
    client = binding_mod.RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=runner_env.transport(),
        recorder=recorder,
        bindings=bindings,
    )
    task = make_task(tmp_path / "tasks", name="hello-world")
    trial_spec = HarborTrialSpec(
        run_id=spec["run_id"],
        trial_id=TRIAL,
        task_id=task.name,
        set_doc=SHARED_SET,
        task_dir=task,
        run_allow=list(spec["egress"]["allow"]),
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": identity, "grader": None},
        agent_name="claude-code",
        agent_kwargs=installed_cli.agent_kwargs("claude-code", "m/x-TEE"),
        egress_plan=plan,
        variant={"sandbox_variant": "openshell", "openshell": spec["openshell"]},
    )
    out = await run_harbor_trial(
        trial_spec, client=client, gate=gate, allowed_agents=frozenset({"claude-code"})
    )
    sbx = runner_env.sandboxes[built.sandbox_id]

    # the create: the spec's agent plan, unchanged (no setup phase), for the run's agent
    assert sbx.create_body["egress"] == plan and plan["setup"] is None
    assert canonical_sha256(sbx.create_body["egress"]) == canonical_sha256(plan)
    # the relay admission: the run-relay profile for port 18443 in the session the runner sealed
    # to, one envelope installed, the trial served, then the sandbox bound
    assert spec["openshell"]["run_relay_profile_sha256"].startswith("f2e93be1")
    assert built.session["openshell"]["providers"] == [
        {"name": "run-relay", "profile_sha256": spec["openshell"]["run_relay_profile_sha256"]}
    ]
    assert len(installed) == 1 and bindings.variant.relay.serves(TRIAL)
    bound = [r for r in sink.records if r["op"] == "sandbox_bound"]
    assert [r["data"]["sandbox_id"] for r in bound] == [built.sandbox_id]
    # the order: the envelope was installed before the sandbox was bound
    assert bound_at_install == [0]
    # the agent phase: the driver's check and the CLI's turn ran there; the restore advanced once,
    # into grading, and the verifier ran after it
    advances = [
        r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["grading"]
    execs = [
        (r["egress_phase"], r) for r in sbx.records if r["op"] == "exec" and r["stage"] == "accept"
    ]
    phases = [phase for phase, _ in execs]
    assert phases[0] == "agent" and "setup" not in phases and phases[-1] == "grading"
    # the identity: nothing refused; no exec before the handoff named a user; the mount
    # directories were made after it, as root, before the agent logs were read
    sent = [e for e in runner_env.exec_log if e["sandbox_id"] == built.sandbox_id]
    assert sent and not any(e["refused"] for e in sent)
    assert all(e["user"] is None for e in sent if e["phase"] != "grading")
    mounts = [e for e in sent if "chmod 777" in e["argv"][-1]]
    assert len(mounts) == 1 and mounts[0]["phase"] == "grading" and mounts[0]["user"] == "root"
    assert "/logs/agent" in mounts[0]["argv"][-1] and "/logs/verifier" in mounts[0]["argv"][-1]
    assert gate.ended and gate.finished
    # the verdict: the bound reward file decides a completed trial
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    assert result["verdict"] is not None


async def test_a_hosted_variant_agent_that_fails_its_start_is_claimed_with_its_codes(
    runner_env, synthetic, tmp_path, monkeypatch
) -> None:
    """The agent sandbox is created and the sandbox API's view goes ``failed`` before ``running``
    (``sandbox_start_failed`` with the start's ``details.td_code`` and ``details.reason``): the
    runner records ``sandbox_unadmitted {not_running}`` as the view gave it, seals and installs
    nothing, binds nothing, deletes the sandbox, and claims ``platform_fault`` with one runner
    harness_error naming the record's codes, the start's two codes and the failure's class and code;
    never the view's message."""
    built = e5.hosted_variant(relay_root_spki="ab" * 32, trial_id=TRIAL, run_id="run-fixture")
    spec = _spec(built)
    plan = spec["egress"]["plans"]["agent"]
    installed: list[bytes] = []

    def credentials(sbx, body: bytes) -> dict[str, Any]:
        installed.append(body)
        return {"envelope_sha256": ss.sha256_hex(body), "providers": []}

    runner_env.next_ids = [built.sandbox_id]
    runner_env.openshell_credentials = credentials
    runner_env.faults.start_failure = "sandbox_start_failed"
    runner_env.faults.start_failure_details = {
        "td_code": "session_failed",
        "reason": "openshell_release",
    }
    sink = fakes.SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await fakes.opened(sink, recorder)
    build = {
        "image": {
            "repository": "sandbox/tasks/terminal-bench-2/hello-world/agent_ready",
            "uncompressed_bytes": 1 << 30,
        }
    }
    build_sha = canonical_sha256(build)
    agent_image = {
        "kind": "build",
        "repository": build["image"]["repository"],
        "manifest_digest": "sha256:" + "a" * 64,
        "build_record_sha256": build_sha,
    }
    bindings = binding_mod.Bindings(
        spec=spec, runner_sandbox_id=fakes.RUNNER_SID, builds={build_sha: build}
    )
    bindings.variant = variant.RunnerRelay(
        relay=variant.rl.Relay(model="m/x"),
        spec=spec,
        session={
            "keys": {
                "relay_root_spki_sha256": built.session["openshell"]["relay"]["issuer_spki_sha256"]
            }
        },
        agent=agents.CLAUDE_CODE,
        address=e5.RELAY["address"],
        table=e5.table_with(built),
    )
    gate = TrialGate(recorder)
    bindings.open_trial(TRIAL, {"images": {"agent": agent_image, "grader": None}}, gate=gate)
    client = binding_mod.RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=runner_env.transport(),
        recorder=recorder,
        bindings=bindings,
    )
    task = make_task(tmp_path / "tasks", name="hello-world")
    trial_spec = HarborTrialSpec(
        run_id=spec["run_id"],
        trial_id=TRIAL,
        task_id=task.name,
        set_doc=SHARED_SET,
        task_dir=task,
        run_allow=list(spec["egress"]["allow"]),
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", build_sha), "grader": None},
        agent_name="claude-code",
        agent_kwargs=installed_cli.agent_kwargs("claude-code", "m/x-TEE"),
        egress_plan=plan,
        variant={"sandbox_variant": "openshell", "openshell": spec["openshell"]},
    )
    out = await run_harbor_trial(
        trial_spec, client=client, gate=gate, allowed_agents=frozenset({"claude-code"})
    )
    sbx = runner_env.sandboxes[built.sandbox_id]

    # the create happened, with the spec's agent plan; then nothing ran in the sandbox
    assert sbx.create_body["egress"] == plan and sbx.deleted
    assert not installed and not bindings.variant.relay.serves(TRIAL)
    ops = [r["op"] for r in sink.records]
    assert "sandbox_bound" not in ops
    (unadmitted,) = [r["data"] for r in sink.records if r["op"] == "sandbox_unadmitted"]
    assert unadmitted == {
        "trial_id": TRIAL,
        "sandbox_id": built.sandbox_id,
        "reason": "not_running",
        "observed_state": "failed",
        "error_code": "sandbox_start_failed",
    }
    assert bindings.unadmitted[built.sandbox_id] == {
        "reason": "not_running",
        "state": "failed",
        "error_code": "sandbox_start_failed",
        "td_code": "session_failed",
        "td_reason": "openshell_release",
    }
    # the claim: platform_fault naming the codes and the class, never the view's message
    result = out.result
    assert result["class"] == "platform_fault" and result["verdict"] is None
    (item,) = result["detail"]
    assert (item["source"], item["code"]) == ("runner", "harness_error")
    assert item["message"] == (
        "agent sandbox created, candidate never started: sandbox_unadmitted not_running, state "
        "failed, sandbox_start_failed, td_code session_failed, reason openshell_release; "
        "ChutesPlatformFault sandbox_start_failed"
    )
    assert "fake" not in item["message"]
