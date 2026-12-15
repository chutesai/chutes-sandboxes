"""Harbor's ``--ek`` trust boundary (client 0.4.0) with the pinned Harbor 0.25.0's own ``Trial`` and
``Job`` against the fake API.

The agent rule read from the trial's own ``config.json`` with Harbor's model (an oracle trial's
file has no ``agent``: ``exclude_defaults``), ``share=job`` for the oracle only, a model agent in a
shared VM only with ``agent_grader=opt_in``, an unreadable config counted as another agent, the
derived domain names, the separate verifier joining its trial's domain and the domain closed at
the trial's end, ``boundary_mismatch`` before use, and the evidence plugin's placement and
``leaderboard_eligible``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
    VerifierConfig,
)
from harbor.trial.trial import Trial

import chutes_sandboxes.harbor as ch
from chutes_sandboxes.client import DOMAIN_LIFETIME_SECONDS
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError, ChutesScoredFailure
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_multi_step_task, make_task

pytestmark = pytest.mark.anyio
IMPORT = "chutes_sandboxes.harbor:ChutesEnvironment"
SEPARATE = 'environment_mode = "separate"\n'
ANSWER = 'artifacts = ["/app/answer.txt"]\n'
SHARED = {"boundary": "shared_vm"}
DOMAINS = "/v1/trust-domains"


@pytest.fixture(autouse=True)
def _no_plugin_state():
    yield
    ch._EVIDENCE.clear()
    ch._EVIDENCE_PLUGINS = 0


def _config(
    task: Path, tmp_path: Path, *, kwargs=None, agent: str = "oracle", job_id=None
) -> TrialConfig:
    return TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=AgentConfig(name=agent),
        environment=EnvironmentConfig(import_path=IMPORT, kwargs=kwargs or {}),
        verifier=VerifierConfig(),
        job_id=job_id,
    )


async def _run(task: Path, tmp_path: Path, *, config: TrialConfig | None = None, **kw):
    trial = await Trial.create(config or _config(task, tmp_path, **kw))
    from harbor.trial.hooks import TrialEvent

    ch._EVIDENCE_PLUGINS += 1
    envs = ch._EVIDENCE.setdefault(str(trial._id), [])

    async def done(event) -> None:
        ch._EVIDENCE.pop(str(event.trial_id), None)
        ch._EVIDENCE_PLUGINS -= 1

    trial.add_hook(TrialEvent.END, done)
    result = await trial.run()
    return trial, result, envs


def _creates(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes")]


def _trial_name(trial) -> str:
    """``harbor-<sha256(job_id || NUL || trial_name || NUL || trial_id)[:16]>``: the trial's
    attempt (Harbor's ``Trial._id``, its environments' ``context_id``) is part of the name."""
    seed = f"{trial.config.job_id or ''}\0{trial.config.trial_name}\0{trial._id}"
    return "harbor-" + hashlib.sha256(seed.encode()).hexdigest()[:16]


def _job_name(job_id: str) -> str:
    return "harbor-" + hashlib.sha256(job_id.encode()).hexdigest()[:16]


def _exception(result) -> str:
    assert result.exception_info is not None
    return result.exception_info.exception_message


# ------------------------------------------------- Harbor's config.json, read with its model


async def test_harbor_writes_an_oracle_trials_config_without_its_agent(
    chutes_env, tmp_path
) -> None:
    """On Harbor 0.25.0, ``Trial.run`` writes ``config.json`` (``_init_result``,
    ``exclude_defaults``) before it starts the environment, and an oracle trial's file has no
    ``agent`` key, because the oracle is Harbor's default agent. Read with Harbor's own model it is
    the oracle, so the oracle shares with neither flag; read as raw JSON it would not be."""
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial, result, envs = await _run(task, tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    raw = json.loads(trial.paths.config_path.read_text())
    assert "agent" not in raw
    assert {env.checked_agent for env in envs} == {"oracle"}
    domain = _trial_name(trial)
    assert [b["trust_domain"] for b in _creates(chutes_env)] == [domain, domain]
    assert all(b["boundary"] == "shared_vm" and "slot_class" not in b for b in _creates(chutes_env))


async def test_an_unreadable_config_counts_as_another_agent(chutes_env, tmp_path) -> None:
    """Fail closed: a trial config that cannot be read is not the oracle's. Without the opt-in the
    trial's sandbox may not share; with it the trial cannot be named; share=job never. No request
    is sent in any case."""
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    cases = [
        ({}, "agent_grader_needs_opt_in"),
        ({"agent_grader": "opt_in"}, "invalid_request"),
        ({"share": "job"}, "share_job_needs_oracle"),
        ({"share": "job", "agent_grader": "opt_in"}, "share_job_needs_oracle"),
    ]
    for index, (extra, expected) in enumerate(cases):
        paths = TrialPaths(tmp_path / f"trial-{index}")
        paths.mkdir()
        if index % 2:
            paths.config_path.write_text("{not json")
        env = ch.ChutesEnvironment(
            environment_dir=make_task(tmp_path / f"t{index}") / "environment",
            environment_name="hello-world",
            session_id=f"s{index}",
            trial_paths=paths,
            task_env_config=TaskEnv(docker_image="python:3.12-slim"),
            phase_network_policies=[NetworkPolicy()] * 2,
            **SHARED,
            **extra,
        )
        with pytest.raises(ChutesRequestError) as info:
            await env.start(force_build=False)
        code = info.value.details.get("reason") or info.value.error_code
        assert code == expected, (extra, info.value)
        assert env.checked_agent is None and env.sandbox_id is None
    assert chutes_env.requests == []


# --------------------------------------------------------------------- the agent rule


async def test_share_job_with_a_model_agent_is_refused_before_any_create(
    chutes_env, tmp_path
) -> None:
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    for kwargs in ({"share": "job"}, {"share": "job", "agent_grader": "opt_in"}):
        _, result, envs = await _run(task, tmp_path, kwargs={**SHARED, **kwargs}, agent="nop")
        assert result.exception_info.exception_type == "ChutesRequestError"
        assert "for the oracle agent only; this trial's agent is nop" in _exception(result)
        assert result.verifier_result is None
    assert (
        chutes_env.calls("POST", "/v1/sandboxes") == [] and chutes_env.calls("POST", DOMAINS) == []
    )


async def test_a_named_domain_spans_trials_so_it_is_for_the_oracle_only(
    chutes_env, tmp_path
) -> None:
    task = make_task(tmp_path / "tasks")
    kwargs = {**SHARED, "trust_domain": "my-graders", "agent_grader": "opt_in"}
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs, agent="nop")
    assert "for the oracle agent only" in _exception(result)
    assert chutes_env.requests == []
    _, result, envs = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    assert [b["trust_domain"] for b in _creates(chutes_env)] == ["my-graders"]
    assert chutes_env.calls("DELETE", "/v1/trust-domains/{id}") == []  # the caller's domain
    # A named domain the environment creates gets an explicit lifetime too.
    assert json.loads(chutes_env.calls("POST", DOMAINS)[0]["body"]) == {
        "name": "my-graders",
        "lifetime_seconds": DOMAIN_LIFETIME_SECONDS,
    }


async def test_a_model_agent_in_its_trials_vm_needs_the_opt_in(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    _, result, _ = await _run(task, tmp_path, kwargs=SHARED, agent="nop")
    assert result.exception_info.exception_type == "ChutesRequestError"
    assert "--ek agent_grader=opt_in" in _exception(result)
    assert chutes_env.requests == []
    kwargs = {**SHARED, "agent_grader": "opt_in", "slot_class": "small"}
    trial, result, envs = await _run(task, tmp_path, kwargs=kwargs, agent="nop")
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 0.0}  # nop wrote nothing: graded, 0
    domain = _trial_name(trial)
    creates = _creates(chutes_env)
    assert [(b["trust_domain"], b["slot_class"]) for b in creates] == [(domain, "small")] * 2
    agent_env, verifier_env = envs
    assert agent_env.checked_agent == verifier_env.checked_agent == "nop"
    document = ch.trial_evidence("t", envs)
    assert document["agent_checked"] == "nop"
    assert document["grading_placement"] == "shared_vm_grader"
    assert document["grading_label"] == (
        "Grader shared a VM with the agent, not counted for leaderboard claims"
    )
    assert document["leaderboard_eligible"] is False


async def test_a_job_that_mixes_agents_refuses_its_model_trials_before_their_creates(
    chutes_env, tmp_path
) -> None:
    """share=job: each trial checks its own agent at its start. The oracle trials share the job's
    domain, ``harbor-<sha256(job_id)[:16]>``; the nop trial is refused before any create."""
    from harbor.job import Job
    from harbor.models.job.config import JobConfig

    config = JobConfig(
        job_name="mixed",
        jobs_dir=tmp_path / "jobs",
        tasks=[TaskConfig(path=make_task(tmp_path / "tasks"))],
        agents=[AgentConfig(name="oracle"), AgentConfig(name="nop"), AgentConfig(name="oracle")],
        environment=EnvironmentConfig(import_path=IMPORT, kwargs={**SHARED, "share": "job"}),
    )
    job = await Job.create(config)
    job_result = await job.run()
    results = {r.trial_name: r for r in job_result.trial_results}
    refused = [r for r in results.values() if r.exception_info is not None]
    assert len(results) == 3 and len(refused) == 1
    assert refused[0].agent_info.name == "nop"
    assert "share=job" in refused[0].exception_info.exception_message
    names = {b["trust_domain"] for b in _creates(chutes_env)}
    assert names == {_job_name(str(job._id))} and len(_creates(chutes_env)) == 2
    (domain,) = chutes_env.trust_domains.values()
    assert len(domain["members"]) == 1  # both oracle trials packed into one member
    assert chutes_env.calls("DELETE", "/v1/trust-domains/{id}") == []  # a job's domain stays


# ------------------------------------------------------- trial domains and their close


async def test_a_trials_derived_domain_is_its_own_and_closed_at_its_end(
    chutes_env, tmp_path
) -> None:
    """share=trial (the default): the agent sandbox and the separate verifier's join
    ``harbor-<sha256(job_id || "\\0" || trial_name)[:16]>`` on one member; the domain is closed
    once the verifier has stopped, after both sandboxes are deleted. A second trial has its own."""
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    first, result, envs = await _run(task, tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    second, result, _ = await _run(task, tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    names = [_trial_name(trial) for trial in (first, second)]
    assert [b["trust_domain"] for b in _creates(chutes_env)] == [names[0]] * 2 + [names[1]] * 2
    agent_env, verifier_env = envs
    agent, grader = (chutes_env.sandboxes[e.sandbox_id] for e in envs)
    assert agent.boundary["member"]["member_id"] == grader.boundary["member"]["member_id"]
    assert grader.boundary["cotenants"]["before_or_during_life"] == 1  # the agent, before it
    deletes = [r["path"] for r in chutes_env.requests if r["method"] == "DELETE"]
    assert deletes[:3] == [
        f"/v1/sandboxes/{agent.id}",
        f"/v1/sandboxes/{grader.id}",
        f"/v1/trust-domains/{names[0]}",
    ]
    assert [d["state"] for d in chutes_env.trust_domains.values()] == ["closing", "closing"]
    bodies = [json.loads(r["body"]) for r in chutes_env.calls("POST", DOMAINS)]
    assert bodies[0] == {"name": names[0], "lifetime_seconds": DOMAIN_LIFETIME_SECONDS}
    document = ch.trial_evidence("t", envs)
    assert [s["boundary"]["mode"] for s in document["sandboxes"]] == ["shared_vm"] * 2
    entry = document["sandboxes"][1]["boundary"]
    assert entry["label"] == f"Shared VM (trust domain `{names[0]}`)"
    assert entry["trust_domain_id"] == agent.boundary["trust_domain"]["id"]
    assert entry["member_id"] == grader.boundary["member"]["member_id"]
    assert entry["slot_class"] == "medium"  # the API's default
    assert document["leaderboard_eligible"] is False


async def test_a_multi_step_trial_closes_its_domain_after_its_last_verifier(
    chutes_env, tmp_path
) -> None:
    task = make_multi_step_task(tmp_path / "tasks")
    trial, result, envs = await _run(task, tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    domain = _trial_name(trial)
    assert len(envs) == 3 and {b["trust_domain"] for b in _creates(chutes_env)} == {domain}
    order = [(r["method"], r["route"]) for r in chutes_env.requests if r["method"] == "DELETE"]
    assert order.count(("DELETE", "/v1/trust-domains/{id}")) == 1
    assert order[-1] == ("DELETE", "/v1/trust-domains/{id}")


async def test_a_shared_verifier_task_closes_its_domain_at_the_agents_stop(
    chutes_env, tmp_path
) -> None:
    trial, result, envs = await _run(make_task(tmp_path / "tasks"), tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    assert len(envs) == 1
    assert len(chutes_env.calls("DELETE", "/v1/trust-domains/{id}")) == 1
    document = ch.trial_evidence("t", envs)
    assert document["grading_placement"] == "agent_sandbox"
    assert document["grading_label"] == "Verifier in the agent's sandbox"
    assert document["leaderboard_eligible"] is False  # its sandbox was in a shared VM


async def test_a_failed_domain_close_never_masks_the_reward(chutes_env, tmp_path) -> None:
    chutes_env.faults.status_once[("DELETE", "/v1/trust-domains/{id}")] = [
        (500, "internal_error", False, {})
    ] * 5
    _, result, _ = await _run(make_task(tmp_path / "tasks"), tmp_path, kwargs=SHARED)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert len(chutes_env.calls("DELETE", "/v1/trust-domains/{id}")) == 1  # tried, then logged


# ----------------------------------------------------------------- isolated and evidence


async def test_isolated_trials_send_no_boundary_and_are_leaderboard_eligible(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """The default, whatever the environment says (no variable sets the boundary): no boundary
    field, no domain request, the agent never read, an eligible trial."""
    monkeypatch.setenv("CHUTES_SANDBOX_BOUNDARY", "shared_vm")
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    _, result, envs = await _run(task, tmp_path)
    assert result.exception_info is None, result.exception_info
    assert all("boundary" not in body for body in _creates(chutes_env))
    assert (
        chutes_env.calls("POST", DOMAINS) == []
        and chutes_env.calls("GET", "/v1/trust-domains/{id}") == []
    )
    document = ch.trial_evidence("t", envs)
    assert document["schema"] == "chutes.sandbox-harbor-trial-evidence.v3"
    assert document["agent_checked"] is None
    assert document["model"] == {
        "agent": "oracle",
        "model": None,
        "model_id": None,
        "route": "none",
        "endpoint": None,
        "endpoint_source": None,
        "installed_agent": False,
        "attested": None,
        "label": "no model calls",
        "opt_out": False,
        "gateway": None,
    }
    assert document["grading_placement"] == "isolated_grader"
    assert document["grading_label"] == "Isolated grader"
    assert document["leaderboard_eligible"] is True
    assert [s["boundary"] for s in document["sandboxes"]] == [
        {
            "mode": "isolated",
            "label": "Isolated VM",
            "trust_domain": None,
            "trust_domain_id": None,
            "member_id": None,
            "slot_class": None,
        }
    ] * 2


def _named_env(tmp_path, name: str, **kwargs):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / f"trial-{name}")
    trial_paths.mkdir()
    return ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / f"tasks-{name}", name=name) / "environment",
        environment_name=name,
        session_id=f"{name}__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
        **kwargs,
    )


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"share": "trial"}, "trust_domain_without_shared"),
        ({"boundary": "isolated", "agent_grader": "opt_in"}, "trust_domain_without_shared"),
        ({"slot_class": "small"}, "trust_domain_without_shared"),
        ({"trust_domain": "mine"}, "trust_domain_without_shared"),
        ({"boundary": "shared"}, "invalid_request"),
        ({"boundary": "shared_vm", "share": "run"}, "invalid_request"),
        ({"boundary": "shared_vm", "agent_grader": "yes"}, "invalid_request"),
        ({"boundary": "shared_vm", "slot_class": "huge"}, "invalid_request"),
        ({"boundary": "shared_vm", "trust_domain": "Mine"}, "invalid_request"),
    ],
)
def test_boundary_settings_are_checked_at_construction(chutes_env, tmp_path, kwargs, code) -> None:
    with pytest.raises(ChutesRequestError) as info:
        _named_env(tmp_path, "a", **kwargs)
    assert (info.value.details.get("reason") or info.value.error_code) == code
    assert chutes_env.requests == []


def test_a_hosted_or_attached_sandbox_takes_no_boundary_kwarg(chutes_env, tmp_path) -> None:
    run = {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}
    for index, kwargs in enumerate(({"run": run}, {"attach_sandbox_id": "sbx-1"})):
        with pytest.raises(ChutesRequestError) as info:
            _named_env(tmp_path, f"h{index}", boundary="shared_vm", **kwargs)
        assert info.value.details == {"reason": "set_by_run"}


async def test_a_hosted_sandbox_in_a_shared_run_is_not_checked_against_isolated(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """A run-owned sandbox's boundary is its run spec's (the runner checks its signed session):
    the adapter compares nothing, even when the view names a shared VM."""
    from chutes_sandboxes.plans import hosted_plan

    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    chutes_env.faults.bind_boundary = {"mode": "shared_vm", "trust_domain": {}, "member": {}}
    net = 'network_mode = "no-network"\n'
    task = make_task(
        tmp_path / "tasks",
        environment=net,
        agent='network_mode = "allowlist"\nallowed_hosts = []\n',
        verifier=net,
    )
    plan = hosted_plan("harbor", "agent", "shared", [])
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info


# ------------------------------------------------------- boundary_mismatch before any use


async def test_a_shared_create_whose_view_names_another_boundary_is_closed_before_use(
    chutes_env, tmp_path
) -> None:
    chutes_env.faults.bind_boundary = {"mode": "isolated"}
    env = _named_env(tmp_path, "a", boundary="shared_vm", trust_domain="mine")
    (env.trial_paths.config_path).write_text(
        TrialConfig(task=TaskConfig(path=tmp_path)).model_dump_json(exclude_defaults=True)
    )
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "the create asked for a shared VM, and the view names isolated" in info.value.message
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    assert chutes_env.calls("GET", "/v1/sandboxes/{id}") == []  # not even its running poll


async def test_a_shared_sandbox_whose_signed_session_differs_is_closed_before_use(
    chutes_env, tmp_path
) -> None:
    chutes_env.faults.session_boundary = {
        "member": None,
        "mode": "isolated",
        "slot": None,
        "trust_domain": None,
    }
    env = _named_env(tmp_path, "a", boundary="shared_vm", trust_domain="mine")
    env.trial_paths.config_path.write_text(
        TrialConfig(task=TaskConfig(path=tmp_path)).model_dump_json(exclude_defaults=True)
    )
    # This environment has no setup phase, so its candidate counts as started at begin. A
    # ``boundary_mismatch`` closed before use is still a pre-start fault: nothing ran in the
    # sandbox, and nothing a candidate does causes it.
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "its signed session names isolated" in info.value.message
    assert env.candidate_started is True
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    assert len(chutes_env.calls("GET", "/v1/sandboxes/{id}/attestation")) == 1
    with pytest.raises(ChutesPlatformFault):  # the stop raises it as it stands
        await env.stop(delete=True)


def _owner(chutes_env):
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    return SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=chutes_env.transport(),
    )


def _oracle_config(tmp_path: Path) -> str:
    """An oracle trial's ``config.json`` as Harbor writes it (no ``agent``: the default)."""
    return TrialConfig(task=TaskConfig(path=tmp_path)).model_dump_json(exclude_defaults=True)


async def test_a_domain_in_another_tee_is_refused_before_any_create(chutes_env, tmp_path) -> None:
    owner = _owner(chutes_env)
    await owner.create_trust_domain("in-tdx", tee="tdx")
    await owner.aclose()
    env = _named_env(tmp_path, "in-tdx", boundary="shared_vm", trust_domain="in-tdx", tee="sev-snp")
    env.trial_paths.config_path.write_text(_oracle_config(tmp_path))
    with pytest.raises(ChutesRequestError) as info:
        await env.start(force_build=False)
    assert info.value.details.get("reason") == "tee_differs_from_domain"
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_a_closed_or_expired_named_domain_is_replaced_by_a_new_one(
    chutes_env, tmp_path
) -> None:
    """A named domain that has been closed, or has expired, takes no more
    sandboxes; the environment joins a new domain of that name (a new id) instead of failing."""
    owner = _owner(chutes_env)
    old = await owner.create_trust_domain("going")
    await owner.close_trust_domain("going")
    await owner.aclose()
    seen = []
    for index in range(2):
        env = _named_env(tmp_path, f"going{index}", boundary="shared_vm", trust_domain="going")
        env.trial_paths.config_path.write_text(_oracle_config(tmp_path))
        await env.start(force_build=False)
        seen.append(env._boundary.domain_id)
        await env.stop(delete=True)
        chutes_env.pass_time(86400)  # the next trial finds it expired
    assert len({old["id"], *seen}) == 3
    ids = [sbx.boundary["trust_domain"]["id"] for sbx in chutes_env.sandboxes.values()]
    assert ids == seen


async def test_a_retried_trial_never_joins_its_earlier_attempts_domain(
    chutes_env, tmp_path
) -> None:
    """Harbor's retry runs the same trial config again as a new ``Trial``. The
    attempt's id is part of the derived name, so the retry's sandboxes get a domain, and so a VM,
    of their own, never the one an earlier attempt's agent ran in."""
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    config = _config(task, tmp_path, kwargs={**SHARED, "agent_grader": "opt_in"}, agent="nop")
    first, _, _ = await _run(task, tmp_path, config=config)
    second, _, _ = await _run(task, tmp_path, config=config)
    assert first.config.trial_name == second.config.trial_name and first._id != second._id
    names = [b["trust_domain"] for b in _creates(chutes_env)]
    assert names == [_trial_name(first)] * 2 + [_trial_name(second)] * 2
    members = {}
    for sbx in chutes_env.sandboxes.values():
        members.setdefault(sbx.boundary["trust_domain"]["name"], set()).add(
            sbx.boundary["member"]["member_id"]
        )
    assert not members[names[0]] & members[names[-1]]


async def test_a_jobs_domain_is_replaced_once_too_short_for_a_trial(chutes_env, tmp_path) -> None:
    """Against the fake's lifetime rule: a job's domain lives the API's longest, and
    once its remaining life no longer covers a trial's sandbox plus the margin the next trial
    closes it and joins a new one of the same name, rather than being refused."""
    import uuid

    task = make_task(tmp_path / "tasks")
    job_id = uuid.uuid4()
    kwargs = {**SHARED, "share": "job"}
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs, job_id=job_id)
    assert result.exception_info is None, result.exception_info
    (first,) = chutes_env.trust_domains.values()
    assert first["name"] == _job_name(str(job_id))
    assert first["expires"] - first["created"] == DOMAIN_LIFETIME_SECONDS
    chutes_env.pass_time(DOMAIN_LIFETIME_SECONDS - 7200)  # 2 h left: too short
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs, job_id=job_id)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    states = sorted(d["state"] for d in chutes_env.trust_domains.values())
    assert states == ["closing", "open"]
    assert {b["trust_domain"] for b in _creates(chutes_env)} == {_job_name(str(job_id))}
    assert len(chutes_env.calls("DELETE", "/v1/trust-domains/{id}")) == 1


async def test_a_create_in_a_job_domain_another_process_replaced_is_sent_once_more(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """Another Harbor process of the job replaces the job's domain between
    this trial's join and its create, which names the domain by name and so lands in the new
    one. The sandbox is deleted before its first use, the environment joins again and sends the
    create once more under a new key, and the trial runs and is graded in the new domain instead
    of failing with ``boundary_mismatch``."""
    import uuid

    from chutes_sandboxes.client import SandboxClient

    original = SandboxClient.create_sandbox
    keys: list[str] = []

    async def replaced_first(self, body, *, idempotency_key, **kwargs):
        if not keys:  # the other process closes the job's domain and opens a new one
            owner = _owner(chutes_env)
            await owner.close_trust_domain(body["trust_domain"])
            await owner.create_trust_domain(
                body["trust_domain"], lifetime_seconds=DOMAIN_LIFETIME_SECONDS
            )
            await owner.aclose()
        keys.append(idempotency_key)
        return await original(self, body, idempotency_key=idempotency_key, **kwargs)

    monkeypatch.setattr(SandboxClient, "create_sandbox", replaced_first)
    task = make_task(tmp_path / "tasks")
    job_id = uuid.uuid4()
    _, result, envs = await _run(task, tmp_path, kwargs={**SHARED, "share": "job"}, job_id=job_id)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert len(keys) == 2 and keys[0] != keys[1]
    misplaced, used = chutes_env.sandboxes.values()
    new = used.boundary["trust_domain"]["id"]
    assert misplaced.deleted and misplaced.boundary["trust_domain"]["id"] == new
    assert chutes_env.trust_domains[new]["state"] == "open"
    assert envs[0]._boundary.domain_id == new and envs[0].sandbox_id == used.id
    execs = {r["path"].split("/")[3] for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")}
    assert execs == {used.id}
    states = sorted(d["state"] for d in chutes_env.trust_domains.values())
    assert states == ["closing", "open"]
    assert len(chutes_env.calls("DELETE", "/v1/trust-domains/{id}")) == 1  # the other process's


async def test_a_shared_sandbox_whose_signed_session_runs_another_runtime_is_never_retried(
    chutes_env, tmp_path
) -> None:
    """A sandbox whose
    signed session runs gVisor in a runc domain is closed before its first use with
    ``boundary_mismatch`` as a ``ChutesScoredFailure``: a trust failure, never retried, unlike the
    pre-start fault of any other boundary mismatch."""
    chutes_env.session_document = lambda sbx: {
        "schema": "chutes.sandbox-session.v5",
        "role": "console",
        "sandbox_variant": "standard",
        "openshell": None,
        "oci_runtime": {"name": "gvisor", "release": "release-20261116.0"},
        "boundary": {"mode": "shared_vm"},
        "tee_type": sbx.tee_type,
    }
    env = _named_env(tmp_path, "a", boundary="shared_vm", trust_domain="mine")
    env.trial_paths.config_path.write_text(
        TrialConfig(task=TaskConfig(path=tmp_path)).model_dump_json(exclude_defaults=True)
    )
    with pytest.raises(ChutesScoredFailure) as info:
        await env.start(force_build=False)
    assert not isinstance(info.value, ChutesPlatformFault) and not info.value.retryable
    assert info.value.error_code == "boundary_mismatch"
    assert "the view names container runtime runc, and its signed session gvisor" in (
        info.value.message
    )
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_a_separate_verifiers_runtime_mismatch_is_a_trust_failure_too(
    chutes_env, tmp_path
) -> None:
    """The same rule in a separate verifier's environment: its sandbox's signed session runs gVisor
    in the trial's runc domain, so it is closed before use with ``boundary_mismatch`` as a
    ``ChutesScoredFailure`` naming the runtime (``closed_before_use``), not classified as the
    verifier's other pre-start faults are."""
    created: list = []
    chutes_env.on_sandbox = created.append

    def edit(sbx, document):
        if len(created) == 2 and sbx is created[1]:  # the verifier's
            return {
                **document,
                "schema": "chutes.sandbox-session.v5",
                "sandbox_variant": "standard",
                "openshell": None,
                "oci_runtime": {"name": "gvisor", "release": "release-20261116.0"},
            }
        return document

    chutes_env.session_edit = edit
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial, result, envs = await _run(task, tmp_path, kwargs=SHARED)
    assert result.verifier_result is None and len(created) == 2
    agent_env, verifier_env = envs
    failure = verifier_env._failure
    assert type(failure) is ChutesScoredFailure and not failure.retryable
    assert failure.error_code == "boundary_mismatch"
    assert failure.details == {"closed_before_use": True, "field": "container_runtime"}
    assert "the view names container runtime runc, and its signed session gvisor" in (
        failure.message
    )
    assert created[1].deleted and agent_env._failure is None


async def test_a_named_domain_whose_view_names_another_runtime_is_never_retried(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """The same rule at the join: the domain Harbor creates (runc) answers with a view naming
    gVisor; the start fails before any sandbox with a ``ChutesScoredFailure``."""
    from chutes_sandboxes import client as client_mod

    original = client_mod._decoded

    def decoded(response):
        document = original(response)
        if isinstance(document, dict) and "uuid" in document:
            document = {**document, "container_runtime": "gvisor"}
        return document

    monkeypatch.setattr(client_mod, "_decoded", decoded)
    env = _named_env(tmp_path, "a", boundary="shared_vm", trust_domain="mine")
    env.trial_paths.config_path.write_text(
        TrialConfig(task=TaskConfig(path=tmp_path)).model_dump_json(exclude_defaults=True)
    )
    with pytest.raises(ChutesScoredFailure) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "boundary_mismatch" and not info.value.retryable
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_an_isolated_sandbox_whose_signed_session_is_shared_is_closed_before_use(
    chutes_env, tmp_path
) -> None:
    """An isolated sandbox's signed session is read before its first use (one
    read, for its TEE and boundary, which the barrier does not repeat): a session that names a
    shared VM closes it before anything runs, a pre-start fault."""
    chutes_env.faults.session_boundary = {
        "member": {},
        "mode": "shared_vm",
        "slot": {},
        "trust_domain": {"id": "1" * 64, "kind": "direct"},
    }
    env = _named_env(tmp_path, "a", tee="tdx")
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "boundary_mismatch" and info.value.retryable
    assert "its signed session names shared_vm" in info.value.message
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_a_separate_verifiers_boundary_mismatch_is_scored_as_it_starts_after_the_agent(
    chutes_env, tmp_path
) -> None:
    """A separate verifier's sandbox starts after its agent's candidate ran: a
    ``boundary_mismatch`` there is classified as its other pre-start faults are (scored, since
    the candidate ran), never a retryable fault that would re-run the trial."""
    created: list = []

    def on_sandbox(sbx) -> None:
        created.append(sbx)
        if len(created) == 2:  # the verifier's: its signed session names another domain
            sbx.signed_boundary = {
                "member": {"member_id": "another"},
                "mode": "shared_vm",
                "slot": {"class": "medium"},
                "trust_domain": {"id": "4" * 64, "kind": "direct"},
            }

    chutes_env.on_sandbox = on_sandbox
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial, result, envs = await _run(task, tmp_path, kwargs=SHARED)
    assert result.verifier_result is None and len(created) == 2
    agent_env, verifier_env = envs
    failure = verifier_env._failure
    assert failure.error_code == "boundary_mismatch" and not failure.retryable
    assert "its signed session names another trust domain" in failure.message
    assert created[1].deleted
