"""The candidate catalog's acceptance chain on one fixture.

Local upstream repositories at full commits and a task list naming them; C0 from
``generate.py candidate``; the new TB2 task and the new patch-transfer SWE task (whose pinned
test.sh installs) built with the fake executor and checked by ``verify_artifact``; C1 from the
record files; materialized from C1 with the tree check; registered in the fake API; seeded in
console mode (pinned Harbor's oracle through the fake, the build record trees checked); and
``generate.py sets --mode x2`` listing both tasks from that evidence. The served
``catalog/sets.json`` stays byte-unchanged; an oracle-run line is support only from its verified
export, so a console line relabelled oracle-run lists nothing.
"""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

import pytest
from chutes_sandboxes_builder.batch import run_batch
from chutes_sandboxes_builder.record import build_record_sha256
from chutes_sandboxes_builder.trusted import verify_artifact
from chutes_sandboxes_runner import seed as seed_mod

from chutes_sandboxes.catalog import load_catalog, load_catalog_file
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.fake_api import PASSWORD, write_platform_endpoints
from tests.fakes.harbor_tasks import make_task
from tests.harbor_pinned.test_harbor_run import _seed, _seed_testbed
from tests.unit.test_candidate_pipeline import (
    SERVED,
    SWE,
    SWE_PATH,
    TB2,
    _git_repo,
    _materialize,
    _sha,
    _spec,
    _task,
    generate,
)
from tests.unit.test_generate import facts_for

pytestmark = pytest.mark.anyio
NEW_TB2, OLD_TB2 = "train-fasttext", "regex-log"
NEW_SWE, OLD_SWE = "astropy__astropy-12907", "pytest-dev__pytest-5809"
BUILT = (
    (TB2, NEW_TB2, "agent_ready"),
    (SWE, NEW_SWE, "agent_ready"),
    (SWE, NEW_SWE, "grader_ready"),
)
SWE_TEST = (
    "#!/bin/bash\nset -uo pipefail -x\ncd /testbed\n"
    "source /opt/miniconda3/bin/activate\nconda activate testbed\n"
    "export LANG=en_US.UTF-8\n{install}"
    "mkdir -p /logs/verifier\n"
    "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt\n"
)


def _files(task: Path, prefix: str) -> dict[str, bytes]:
    return {
        f"{prefix}/{path.relative_to(task).as_posix()}": path.read_bytes()
        for path in sorted(task.rglob("*"))
        if path.is_file()
    }


def _swe(root: Path, name: str, base: str, *, install: bool) -> Path:
    """A patch-transfer task the fake's oracle passes: the solution edits the testbed, the
    grader applies the patch, runs the install exec (when test.sh has the line), then test.sh.
    ``test_patch`` is what the builder's leak check reads."""
    config = {
        "repo": "pytest-dev/pytest",  # the instance identity grader_ready reads
        "version": "5.0",
        "environment_setup_commit": "c" * 40,
        "base_commit": base,
        "test_patch": f"diff --git a/t.py b/t.py\n+{name}\n" * 8,
    }
    return make_task(
        root,
        name,
        docker_image=None,
        dockerfile=f"FROM swebench/sweb.eval.x86_64.{name.lower()}:latest\n",
        test_sh=SWE_TEST.format(install="python -m pip install -e .\n" if install else ""),
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps(config).encode()},
    )


class Chain:
    """The one fixture: upstream repositories, the task list naming them, and the paths."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        src = tmp_path / "src"
        tb2 = {}
        for name in (OLD_TB2, NEW_TB2):
            task = make_task(src / "tb2", name, dockerfile="FROM python:3.12-slim\nRUN true\n")
            tb2.update(_files(task, name))
        _seed(tmp_path / "probe")
        base = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=tmp_path / "probe/testbed",
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        swe = {}
        for name, install in ((OLD_SWE, False), (NEW_SWE, True)):
            swe.update(_files(_swe(src / "swe", name, base, install=install), f"{SWE_PATH}/{name}"))
        tb2_url, tb2_commit = _git_repo(tmp_path / "up-tb2", tb2)
        swe_url, swe_commit = _git_repo(tmp_path / "up-swe", swe)
        doc = copy.deepcopy(load_catalog())
        for item in doc["sets"]:
            if item["set_id"] == TB2:
                item["source"].update(name=tb2_url, pin=tb2_commit, path="")
            if item["set_id"] == SWE:
                item["source"].update(name=swe_url, pin=swe_commit, path=SWE_PATH)
        self.task_list = tmp_path / "sets.json"
        self.task_list.write_text(json.dumps(doc, indent=2) + "\n")
        self.task_list_sha = _sha(self.task_list.read_bytes())
        self.records = tmp_path / "out"  # run_batch's record files (``_spec``)

    def candidate(self, name: str, *extra: str) -> tuple[Path, str]:
        out = self.tmp / f"{name}.json"
        argv = ["candidate", "--task-list", str(self.task_list)]
        argv += ["--task-list-sha256", self.task_list_sha, "--work", str(self.tmp / f"w-{name}")]
        assert generate.main([*argv, "--out", str(out), *extra]) == 0
        return out, _sha(out.read_bytes())


async def _seed_console(
    chain: Chain, candidate: tuple[Path, str], set_id: str, task: str, root: Path
) -> tuple[Path, Path]:
    """``seed.py --mode console --sweep accepting`` on one task; its evidence and records."""
    out = chain.tmp / f"seed-{set_id}"
    argv = [
        *("--mode", "console", "--sweep", "accepting", "--cohort-tee", "tdx"),
        *("--cohort-release-id", "r2"),
        *("--candidate", str(candidate[0]), "--candidate-sha256", candidate[1]),
        *("--set", set_id, "--tasks", task, "--api-url", "https://sandbox.test"),
        *("--platform-endpoints", str(write_platform_endpoints(chain.tmp / "platform.json"))),
        *("--password-file", str(chain.tmp / "pw"), "--out-dir", str(out)),
        *("--tasks-root", str(root), "--trials-dir", str(chain.tmp / "trials")),
        *("--records", str(chain.records)),
    ]
    HOLDER.set_token(PASSWORD)
    try:
        code = await seed_mod.run_seed(seed_mod.parser().parse_args(argv), poll_seconds=0)
    finally:
        HOLDER.clear()
    assert code == 0
    return out / "accepting.evidence.jsonl", out / "accepting.records.jsonl"


async def test_one_chain_from_the_candidate_to_the_x2_task_list(
    chutes_env, tmp_path, monkeypatch, capsys
) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    served = SERVED.read_bytes()
    chain = Chain(tmp_path)

    # C0: every task at each Harbor pin; the SWE entries carry their pinned install step.
    c0_path, c0_sha = chain.candidate("c0")
    c0 = load_catalog_file(c0_path, c0_sha)
    assert _task(c0, SWE, NEW_SWE)["has_install_step"] is True
    assert _task(c0, SWE, OLD_SWE)["has_install_step"] is False

    # Build (fake executor) from C0, then the trusted check against it.
    staged = tmp_path / "staged"
    for set_id, task in ((TB2, NEW_TB2), (SWE, NEW_SWE)):
        assert _materialize(c0_path, c0_sha, set_id, task, staged) == 0
    for set_id, task, variant in BUILT:
        (outcome,) = run_batch(_spec(tmp_path, c0, set_id, task, variant), FakeBuildExecutor())
        assert outcome.status == "built", outcome.message
        verify_artifact(
            catalog=c0,
            set_id=set_id,
            task_id=task,
            variant=variant,
            archive=Path(outcome.archive),
            record_path=Path(outcome.record),
            tests_dir=staged / set_id / task / "tests",
        )

    # C1 from the record files (every set of the task list).
    c1_path, c1_sha = chain.candidate("c1", "--records", str(chain.records))
    c1 = load_catalog_file(c1_path, c1_sha)
    records = {}
    for set_id, task, variant in BUILT:
        record = json.loads((chain.records / f"{task}.{variant}.record.json").read_text())
        identity = _task(c1, set_id, task)["images"][variant]
        assert identity["build_record_sha256"] == build_record_sha256(record)
        records[(set_id, task, variant)] = (record, identity)

    # Materialize from C1 with the tree check; the fake API registers the builds.
    root = tmp_path / "tasks-root"
    for set_id, task in ((TB2, NEW_TB2), (SWE, NEW_SWE)):
        assert _materialize(c1_path, c1_sha, set_id, task, root) == 0
    for (set_id, task, variant), (_record, identity) in records.items():
        chutes_env.registrations.append(
            {
                "sha": identity["build_record_sha256"],
                "set_id": set_id,
                "task_id": task,
                "variant": variant,
                "repository": identity["repository"],
                "manifest_digest": identity["manifest_digest"],
            }
        )

    # Console seeding through the fake, on C1 and the record files.
    chutes_env.on_create = _seed_testbed
    tb2_lines, tb2_records = await _seed_console(chain, (c1_path, c1_sha), TB2, NEW_TB2, root)
    swe_lines, swe_records = await _seed_console(chain, (c1_path, c1_sha), SWE, NEW_SWE, root)
    (swe_record,) = [json.loads(line) for line in swe_records.read_text().splitlines()]
    assert swe_record["install_record"]["exit_code"] == 0  # the install exec ran and passed

    # generate.py sets --mode x2 from that evidence.
    pins = tmp_path / "pins.json"
    pins.write_bytes(chutes_env.pin_set)
    out = tmp_path / "x2.json"
    facts = facts_for(c1_path, tmp_path)  # its per-task values name candidate tasks only
    argv = [
        *("sets", "--mode", "x2", "--candidate", str(c1_path), "--candidate-sha256", c1_sha),
        *("--task-list", str(chain.task_list), "--task-list-sha256", chain.task_list_sha),
        *("--reviewed-at", "2026-10-13T00:00:00Z"),
        *("--source-commit", "0" * 40, "--records", str(chain.records), "--pins", str(pins)),
        *("--evidence", str(tb2_lines), "--evidence", str(swe_lines)),
        *("--seeding-records", str(tb2_records), "--seeding-records", str(swe_records)),
        *("--exclusions", str(facts), "--exclusions-sha256", _sha(facts.read_bytes())),
    ]
    capsys.readouterr()
    assert generate.main([*argv, "--out", str(out)]) == 0, capsys.readouterr().err
    doc = json.loads(out.read_text())
    sets = {item["set_id"]: item for item in doc["sets"]}
    for set_id, task, grader in ((TB2, NEW_TB2, False), (SWE, NEW_SWE, True)):
        (listed,) = [t for t in sets[set_id]["tasks"] if t["task_id"] == task]
        agent = records[(set_id, task, "agent_ready")][1]
        assert listed["image"]["build_record_sha256"] == agent["build_record_sha256"]
        assert listed["evidence"]["reward_micros"] == 1_000_000
        assert listed["evidence"]["key"]["tree_sha256"] == _task(c1, set_id, task)["tree_sha256"]
        assert (listed["grader_image"] is not None) is grader
    excluded = {e["task_id"]: e["reason"] for e in sets[SWE]["excluded_tasks"]}
    assert excluded[OLD_SWE] == "not_seeded"
    assert SERVED.read_bytes() == served

    # An oracle-run line is support only from its verified export: the TB2 console line
    # relabelled oracle-run names none, so in place of the console line it lists nothing.
    trial = tmp_path / "oracle-run.jsonl"
    line = json.loads(tb2_lines.read_text().splitlines()[0])
    trial.write_text(json.dumps(dict(line, mode="oracle-run")) + "\n")
    alone = tmp_path / "oracle-run.json"
    oracle_argv = [str(trial) if a == str(tb2_lines) else a for a in argv]
    assert generate.main([*oracle_argv, "--out", str(alone)]) == 0, capsys.readouterr().err
    sets = {item["set_id"]: item for item in json.loads(alone.read_text())["sets"]}
    assert NEW_TB2 not in {t["task_id"] for t in sets[TB2]["tasks"]}
    assert SERVED.read_bytes() == served
