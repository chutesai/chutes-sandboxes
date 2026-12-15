"""The seeding tool on a separate verifier's set (``separate_verifier``). Console mode: after the
agent trial the grader sandbox starts from the task's ``grader_ready`` on the hosted grader plan for
R and receives the artifacts as in a hosted run; the evidence key's ``plans`` are both hosted plans.
Oracle-run mode: each task's ``grader_ready`` is submitted, and an export whose grader plan is not
the separate verifier's is not the run. Every task here is synthetic."""

from __future__ import annotations

import pytest
from chutes_sandboxes_runner import seed as seed_mod

from chutes_sandboxes.catalog import SEPARATE_VERIFIER, evidence_tree
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.plans import hosted_plan, plan_sha256
from tests.fakes.fake_api import PASSWORD
from tests.fakes.harbor_tasks import make_task
from tests.harbor_pinned.test_harbor_sv import BUNDLED, COLLECT, PATCH
from tests.harbor_pinned.test_seed_and_canary import RECOMMENDED, Seeding, _identity

pytestmark = pytest.mark.anyio
SET = "deepswe-1-1"
TASK = "demo-task"
AGENT_SHA, GRADER_SHA = "c" * 64, "e" * 64
AGENT_DIGEST, GRADER_DIGEST = "sha256:" + "5" * 64, "sha256:" + "6" * 64
GRADER_TEST = (
    "#!/bin/bash\nmkdir -p /logs/verifier\n"
    f'[[ "$(cat {PATCH})" == "42" ]] && echo 1 > /logs/verifier/reward.txt'
    " || echo 0 > /logs/verifier/reward.txt\n"
)


@pytest.fixture
def seeding(chutes_env, tmp_path, monkeypatch) -> Seeding:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    chutes_env.tar_root_member = True
    return _separate(Seeding(chutes_env, tmp_path))


def _separate(seeding: Seeding) -> Seeding:
    """The seeding candidate with one DeepSWE-like separate-verifier task, both images registered,
    and the grader image holding the tests."""
    task_dir = make_task(
        seeding.tasks_root / SET,
        TASK,
        verifier='environment_mode = "separate"\n',
        extra=COLLECT,
        top=f'artifacts = ["{PATCH}"]\n',
    )
    (task_dir / "tests/Dockerfile").write_text(BUNDLED)
    images = {
        "agent_ready": _identity(SET, TASK, "agent_ready", AGENT_SHA, AGENT_DIGEST),
        "grader_ready": _identity(SET, TASK, "grader_ready", GRADER_SHA, GRADER_DIGEST),
    }
    for variant, identity in images.items():
        seeding.stack.registrations.append(
            {
                "sha": identity["build_record_sha256"],
                "set_id": SET,
                "task_id": TASK,
                "variant": variant,
                "repository": identity["repository"],
                "manifest_digest": identity["manifest_digest"],
            }
        )
    (item,) = seeding.candidate["sets"]
    item.update(set_id=SET, grading_mode=SEPARATE_VERIFIER)
    item["tasks"] = [
        {
            "task_id": TASK,
            "path": TASK,
            "tree_sha256": evidence_tree("harbor", SET, task_dir=task_dir),
            "tests_tree_sha256": "d" * 64,
            "docker_image": None,
            "images": images,
        }
    ]
    seeding.set_id = SET
    seeding.images = images

    def hook(sbx) -> None:
        if sbx.create_body.get("build_ref") == GRADER_SHA:
            target = sbx.root / "tests/test.sh"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(GRADER_TEST)
            target.chmod(0o755)

    seeding.stack.on_sandbox = hook
    return seeding


async def _run_console(seeding: Seeding) -> int:
    argv = seeding.argv()
    argv[argv.index("--tasks") + 1] = TASK
    HOLDER.set_token(PASSWORD)
    try:
        return await seed_mod.run_seed(
            seed_mod.parser().parse_args(argv), sleep=seeding.sleep, poll_seconds=0
        )
    finally:
        HOLDER.clear()


async def test_console_seed_grades_a_separate_verifier_in_its_grader_ready(seeding) -> None:
    assert await _run_console(seeding) == 0
    by_role = {}
    for sbx in seeding.stack.sandboxes.values():
        by_role[sbx.create_body["build_ref"]] = sbx
    agent, grader = by_role[AGENT_SHA], by_role[GRADER_SHA]
    assert agent.owner["kind"] == grader.owner["kind"] == "console"
    agent_plan = hosted_plan("harbor", "agent", SEPARATE_VERIFIER, RECOMMENDED)
    grader_plan = hosted_plan("harbor", "grader", SEPARATE_VERIFIER, RECOMMENDED)
    assert agent.plan == agent_plan and grader.plan == grader_plan
    # The grader received the agent sandbox's artifacts archive as downloaded.
    (download,) = [
        r
        for r in agent.records
        if r["op"] == "tar_get" and r["stage"] == "outcome" and r["path"] == "/logs/artifacts"
    ]
    (upload,) = [r for r in grader.records if r["op"] == "tar_put" and r["stage"] == "outcome"]
    assert upload["archive"] == download["archive"]
    (line,) = seeding.lines("evidence")
    evidence = line["evidence"]
    assert evidence["reward_micros"] == 1_000_000
    key = evidence["key"]
    assert key["agent_image"] == seeding.images["agent_ready"]
    assert key["grader_image"] == seeding.images["grader_ready"]
    assert key["plans"] == {"agent": plan_sha256(agent_plan), "grader": plan_sha256(grader_plan)}
    (record,) = seeding.lines("records")
    assert record["outcome"] == "finished" and record["class"] == "completed"
    assert record["install_record"] is None and record["has_install_step"] is False
    assert set(record["observations"]) == {"agent", "grader"}


def test_an_oracle_request_submits_each_tasks_grader_ready(seeding) -> None:
    ctx = _oracle_ctx(seeding)
    request = seed_mod.build_run_request(ctx, [TASK])
    entry = request["candidate"]["entries"][TASK]
    assert entry["grader"] is not None and entry["agent"] is not None
    without = seeding.candidate["sets"][0]["tasks"][0]["images"]
    without["grader_ready"] = None
    with pytest.raises(seed_mod.SeedRefused, match="no registered grader image"):
        seed_mod.build_run_request(_oracle_ctx(seeding), [TASK])


def _oracle_ctx(seeding: Seeding):
    from tests.harbor_pinned.test_seed_and_canary import _oracle_ctx as base

    (item,) = seeding.candidate["sets"]
    return base(seeding, cset=item)


def test_an_export_whose_grader_plan_is_not_the_separate_verifiers_is_not_the_run(
    seeding,
) -> None:
    """Oracle-run mode: the export's spec must carry the hosted grader plan for its R (the
    evidence key's plans.grader names it); another is not the run submitted."""
    from types import SimpleNamespace

    ctx = _oracle_ctx(seeding)
    request = seed_mod.build_run_request(ctx, [TASK], client_nonce="n" * 32)

    def mismatch(grader_plan):
        spec = {
            "schema": "chutes.sandbox-run-spec.v6",
            "client_nonce": request["client_nonce"],
            "agent": "oracle",
            "set": {"set_id": SET, "candidate_catalog_sha256": ctx.candidate_sha256},
            "tasks": [{"task_id": TASK}],
            "egress": {
                "allow": request["egress"]["allow"],
                "plans": {"agent": None, "grader": grader_plan},
            },
            # A run spec v6 (v5's shape) signs its boundary (run_mismatch checks it as v3's).
            "boundary": dict(seed_mod.ISOLATED_RUN),
        }
        run = SimpleNamespace(
            run_id="r1", spec=spec, manifest={"client_nonce": request["client_nonce"]}
        )
        return seed_mod.run_mismatch(ctx, {"id": "r1"}, run, request)

    wanted = hosted_plan("harbor", "grader", SEPARATE_VERIFIER, RECOMMENDED)
    for other in (
        hosted_plan("harbor", "grader", "patch_transfer", RECOMMENDED),
        hosted_plan("harbor", "agent", SEPARATE_VERIFIER, RECOMMENDED),
        None,
    ):
        assert "another grader plan than the separate verifier's" in str(mismatch(other))
    assert "another grader plan" not in str(mismatch(wanted))
