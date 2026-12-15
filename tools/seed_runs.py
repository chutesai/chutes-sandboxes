"""Signed hosted-run fixtures: oracle runs for the seeding tool and the generator, and model runs
for the benchmark driver, ``tools/b1_driver.py`` (``B1-*``).

    python tools/seed_runs.py --sek8s <sek8s root>            # write tests/fixtures/seed_runs/
    python tools/seed_runs.py --sek8s <sek8s root> --check    # regenerate and compare (fails)

Each fixture is one hosted run written record by record with the sandbox runtime's scenario builder
(``tests/fixtures/sandbox_runner_scenarios.py`` at the given sek8s root, the generator of the shared
runner corpus): the runner TD's and every sandbox TD's sessions are signed and their chains linked
and signed with the scenario builder's synthetic test keys, so the bundle passes the shared record
validator and ``check_run_bundle`` as the sandbox API would export it. The oracle trials are the
shapes seeding decides; the model runs (Terminus-2, the builder's provider and model) carry the
outcome classes and evidence flags the benchmark driver counts, on the same TB2 tasks, so the runner
record is the one the oracle fixtures name. Task build identities use this repository's convention
(``sandbox/tasks/<set>/<task>/<variant>``); the egress plans are the scenario builder's (R in the
agent phase, setup and grading null: its TDs do not model egress phase advances), so a generator
test that compares plans against ``hosted_plan`` takes the fixture's plans as the expected ones.
Each fixture's expected cross-check state and flags are asserted when it is written. Nothing here is
a credential: every key is a synthetic, label-derived test key. Each fixture also carries the runner
build record its runner TD names (``runner_record``: the fields the tool reads; its canonical sha256
is the session's, the spec's and the manifest's ``build_record_sha256``), and its view carries that
record under ``builds`` as the sandbox API exports it (``builds/<sha256>.json``), where the
generator reads the build tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "runners"))

from chutes_sandboxes_runner import sandbox_session as ss  # noqa: E402

from chutes_sandboxes.catalog import build_repository  # noqa: E402

OUT = ROOT / "tests/fixtures/seed_runs"
SCHEMA = "chutes.sandbox-seed-run-fixture.v1"
GENERATOR = "tools/seed_runs.py"
TB2 = "terminal-bench-2"
SWE = "swebench-verified"
# A SWE-bench Verified test.sh prefix through its install line (the generator's install step).
INSTALL_PREFIX = (
    "#!/bin/bash\nset -uxo pipefail\nsource /opt/miniconda3/bin/activate\n"
    "conda activate testbed\ncd /testbed\npython -m pip install -e ."
)
PATCH = b"diff --git a/f.py b/f.py\n+fix\n"


def _load(sek8s: Path) -> Any:
    fixtures = sek8s / "tests" / "fixtures"
    if not (fixtures / "sandbox_runner_scenarios.py").is_file():
        raise SystemExit(f"no sandbox_runner_scenarios.py under {fixtures}")
    sys.path.insert(0, str(fixtures))
    import sandbox_runner_goldens as goldens  # type: ignore[import-not-found]
    import sandbox_runner_scenarios as scenarios  # type: ignore[import-not-found]

    return goldens, scenarios


# The runner build records: one per harness listing every fixture task of that harness (one
# registered record lists every task its image carries). A first pass over the fixtures collects
# the tasks; the second names the final record in every runner session, spec and manifest.
_TASKS: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
_PHASES: dict[str, dict[str, int]] = {}
_FINAL: dict[str, dict[str, Any]] = {}


def client_nonce(gid: str) -> str:
    """The fixture's ``client_nonce``: what its request sent, in its spec and signed manifest
    (the readers bind a run to the request's nonce)."""
    return hashlib.sha256(f"client nonce {gid}".encode()).hexdigest()[:32]


def candidate_catalog_sha256(gid: str) -> str:
    """An oracle fixture's ``set.candidate_catalog_sha256``: the candidate its request
    submitted (seeding binds a run to the request's candidate
    digest, and its task images to the request's references)."""
    return hashlib.sha256(f"candidate catalog {gid}".encode()).hexdigest()


def _collect(spec: dict[str, Any]) -> None:
    """A spec's tasks as its harness's runner record lists them (the fields the seeding tool and
    the generator read: set, task, tree, build tree, timeouts, attempts); the tree and the build
    tree are the spec's."""
    harness = spec["set"]["harness"]
    for task in spec["tasks"]:
        tree = task["tree_sha256"]
        _TASKS.setdefault(harness, {})[(spec["set"]["set_id"], task["task_id"])] = {
            "set_id": spec["set"]["set_id"],
            "task_id": task["task_id"],
            "tree_sha256": tree,
            "build_tree_sha256": task["tree_sha256"],
            "timeouts": dict(task["timeouts"]),
            "attempts_allowed": task["attempts_allowed"],
        }
    _PHASES.setdefault(harness, dict(spec["phase_budgets"]))


def runner_record(harness: str) -> dict[str, Any]:
    return {
        "harness": harness,
        "phase_budgets": dict(_PHASES[harness]),
        "tasks": [_TASKS[harness][k] for k in sorted(_TASKS[harness])],
    }


def _digest(harness: str) -> str:
    return "sha256:" + hashlib.sha256(f"runner image {harness}".encode()).hexdigest()


def _record_sha(harness: str) -> str:
    """The harness's runner record sha256 (a placeholder during the first pass)."""
    record = _FINAL.get(harness)
    return ss.canonical_sha256(record) if record is not None else "0" * 64


def _oracle(scenarios: Any, gid: str, *, agent: str = "oracle", **kw: Any) -> Any:
    """A hosted-run scenario whose spec, runner session and manifest name its harness's runner
    build record (by canonical sha256) and image: an oracle run, or a model run (the scenario
    builder's provider and model) when ``agent`` names the harness's model agent."""
    harness = kw.get("harness", "harbor")

    class Oracle(scenarios.Scenario):  # type: ignore[misc, name-defined]
        def _identities(self, task: str, *, imported: bool) -> None:
            """This repository's task image repository (``sandbox/tasks/<set>/<task>/<variant>``,
            the builder's ``repository_for``) in each build record and identity."""
            super()._identities(task, imported=imported)
            source = self.set_id
            for (task_id, role), identity in list(self.identities.items()):
                if task_id != task or identity["kind"] != "build":
                    continue
                record = self.builds.pop(identity["build_record_sha256"])
                repository = build_repository(source, task, f"{role}_ready")
                record["set_id"] = source
                record["image"]["repository"] = repository
                sha = ss.canonical_sha256(record)
                self.builds[sha] = record
                self.identities[(task_id, role)] = dict(
                    identity, repository=repository, build_record_sha256=sha
                )

        def _spec(self, tasks: tuple) -> dict:
            spec = super()._spec(tasks)
            spec["client_nonce"] = client_nonce(self.gid)
            if agent == "oracle":
                spec["set"]["candidate_catalog_sha256"] = candidate_catalog_sha256(self.gid)
            _collect(spec)
            spec["runner_image"] = {
                "repository": f"sandbox/runner/{harness}",
                "manifest_digest": _digest(harness),
                "build_record_sha256": _record_sha(harness),
            }
            return spec

        def finish(
            self,
            *,
            status: str = "completed",
            stopped: str | None = None,
            deadline: dict | None = None,
            run_finish: bool = True,
        ) -> dict:
            """The scenario builder's finish with the manifest's ``client_nonce`` the spec's (the
            runner's manifest copies it), before ``run_finish`` signs the manifest's digest."""
            manifest = super().finish(
                status=status, stopped=stopped, deadline=deadline, run_finish=False
            )
            manifest["client_nonce"] = self.spec["client_nonce"]
            if run_finish:
                self.runner.event(
                    "run_finish",
                    {
                        "run_id": self.run_id,
                        "status": status,
                        "manifest_sha256": ss.canonical_sha256(manifest),
                    },
                )
                self.run_call("finish", None, {"state": status})
                self.runner.close_s1()
            return manifest

    original = scenarios.make_runner_session

    def session(**options: Any) -> Any:
        return original(
            **options, build_record_sha256=_record_sha(harness), manifest_digest=_digest(harness)
        )

    scenarios.make_runner_session = session
    try:
        provider = None if agent == "oracle" else "chutes"
        return Oracle(gid, agent=agent, provider=provider, **kw)
    finally:
        scenarios.make_runner_session = original


def _honest(goldens: Any, sc: Any, trial_id: str, task_id: str, attempt: int = 1) -> None:
    goldens._honest_trial(sc, trial_id, task_id, attempt, chats=0)


def _in_flight(sc: Any, trial_id: str, task_id: str) -> tuple[Any, Any]:
    t = sc.trial(trial_id, task_id)
    t.open()
    td = t.create("agent")
    t.bind(td)
    t.exec(td, ["bash", "-c", "bash /oracle/solve.sh"], b"ok\n")
    return t, td


def sr01(goldens: Any, scenarios: Any) -> dict:
    """Two complete trials."""
    sc = _oracle(scenarios, "SR-01", set_id=TB2, tasks=("regex-log", "train-fasttext"))
    sc.start()
    _honest(goldens, sc, "t1", "regex-log")
    _honest(goldens, sc, "t2", "train-fasttext")
    sc.finish()
    return sc.view()


def sr02(goldens: Any, scenarios: Any) -> dict:
    """An established cut: t1 complete; t2 and t3 in flight at the ``api_signal`` cut, t2 by its own
    posted cut claim, t3 finalized by the sandbox API from the signed record (its claim's POST was
    lost); fix-git never started."""
    sc = _oracle(
        scenarios,
        "SR-02",
        set_id=TB2,
        tasks=("regex-log", "train-fasttext", "chess-best-move", "fix-git"),
        run_deadline_seconds=3600,
    )
    sc.start()
    _honest(goldens, sc, "t1", "regex-log")
    (t2, a), (t3, b) = (
        _in_flight(sc, "t2", "train-fasttext"),
        _in_flight(sc, "t3", "chess-best-move"),
    )
    signal = sc.claim_sent + (3600 + 5) * 10**9
    sc.runner.at(signal)
    record = sc.deadline("api_signal", ["t2", "t3"], cut_ns=signal + 10**9, signal_ns=signal)
    t2.delete(a)
    t2.result("platform_fault", None, detail=(goldens.RUN_DEADLINE,))
    t3.delete(b)
    t3.result("platform_fault", None, detail=(goldens.RUN_DEADLINE,), post="lost")
    sc.results["t3"] = {
        "class": "platform_fault",
        "source": "api",
        "detail_codes": ["run_deadline"],
    }
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={"source": "api_signal", "elapsed_seconds": record["data"]["elapsed_seconds"]},
    )
    return sc.view()


def sr03(goldens: Any, scenarios: Any) -> dict:
    """A signed non-cut: t1 signs ``failed`` before the cut and is not in flight; t2 is
    cut. t1 stays a scored failure, never a cut."""
    sc = _oracle(
        scenarios,
        "SR-03",
        set_id=TB2,
        tasks=("regex-log", "train-fasttext"),
        run_deadline_seconds=3600,
    )
    sc.start()
    (t1, a), (t2, b) = _in_flight(sc, "t1", "regex-log"), _in_flight(sc, "t2", "train-fasttext")
    t1.exec(a, ["bash", "/tests/test.sh"], b"FAIL\n")
    t1.delete(a)
    t1.result("failed", 0)
    signal = sc.claim_sent + (3600 + 5) * 10**9
    sc.runner.at(signal)
    record = sc.deadline("api_signal", ["t2"], cut_ns=signal + 10**9, signal_ns=signal)
    t2.delete(b)
    t2.result("platform_fault", None, detail=(goldens.RUN_DEADLINE,))
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={"source": "api_signal", "elapsed_seconds": record["data"]["elapsed_seconds"]},
    )
    return sc.view()


def _patch_trial(sc: Any, trial_id: str, task_id: str, install_exit: int) -> None:
    t = sc.trial(trial_id, task_id)
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.exec(agent, ["bash", "-c", "bash /oracle/solve.sh"], b"solved\n")
    _, _, _, diff = t.exec(agent, ["git", "diff", "--binary"], PATCH)
    t.delete(agent)
    grader = t.create("grader")
    t.bind(grader)
    _, _, put, _ = t.call(
        grader,
        "file_put",
        {"path": "/tmp/patch.diff", "mode": 0o644},
        body=PATCH,
        result={"content": PATCH},
    )
    t.call(
        grader,
        "exec",
        {
            "exec_id": f"install{trial_id}",
            "argv": ["bash", "-c", INSTALL_PREFIX],
            "timeout_seconds": 600,
        },
        result={"stdout": b"installed\n", "exit_code": install_exit},
    )
    t.exec(grader, ["bash", "/tests/test.sh"], b"5 passed\n")
    t.delete(grader)
    t.delete(agent, close=None)
    t.delete(grader, close=None)
    t.result(
        "completed",
        1_000_000,
        patch={
            "agent_exec_seq": diff["seq"],
            "grader_file_put_seq": put["seq"],
            "sha256": hashlib.sha256(PATCH).hexdigest(),
        },
    )


def sr04(goldens: Any, scenarios: Any) -> dict:
    """Patch transfer with the grader install exec: t1's exits 0, t2's exits 1;
    both are decided completed at 1,000,000."""
    sc = _oracle(
        scenarios,
        "SR-04",
        set_id=SWE,
        grading_mode="patch_transfer",
        tasks=("astropy__astropy-12907", "django__django-11087"),
    )
    sc.start()
    _patch_trial(sc, "t1", "astropy__astropy-12907", 0)
    _patch_trial(sc, "t2", "django__django-11087", 1)
    sc.finish()
    return sc.view()


def sr05(goldens: Any, scenarios: Any) -> dict:
    """regex-log's attempt 1 create is lost and its recovery refused
    (``allocation_unverified``), so its attempt 2 is J10 ``unproven``; two complete trials."""
    sc = _oracle(
        scenarios, "SR-05", set_id=TB2, tasks=("regex-log", "train-fasttext", "chess-best-move")
    )
    sc.start()
    first = sc.trial("a1", "regex-log", attempt=1)
    first.open()
    first.create("agent", answers=("lost", "capacity"), start="unallocated")
    first.result("platform_fault", None)
    _honest(goldens, sc, "a2", "regex-log", attempt=2)
    _honest(goldens, sc, "t2", "train-fasttext")
    _honest(goldens, sc, "t3", "chess-best-move")
    sc.finish()
    return sc.view()


def sr07(goldens: Any, scenarios: Any) -> dict:
    """A Harbor TB2 oracle run on an imported identity (its ``imports/`` row)."""
    sc = _oracle(scenarios, "SR-07", tasks=("regex-log",), imports=("regex-log",))
    sc.start()
    _honest(goldens, sc, "t1", "regex-log")
    sc.finish()
    return sc.view()


def sr08(goldens: Any, scenarios: Any) -> dict:
    """A run the runner stopped for a cause other than the deadline (``trial_fault``): t1
    complete, train-fasttext never started."""
    sc = _oracle(scenarios, "SR-08", set_id=TB2, tasks=("regex-log", "train-fasttext"))
    sc.start()
    _honest(goldens, sc, "t1", "regex-log")
    sc.finish(status="failed", stopped="trial_fault")
    return sc.view()


def sr09(goldens: Any, scenarios: Any) -> dict:
    """J11: a run-owned TD that no trial names ran an operation; t1 is complete."""
    sc = _oracle(scenarios, "SR-09", set_id=TB2, tasks=("regex-log",))
    sc.start()
    _honest(goldens, sc, "t1", "regex-log")
    ghost = scenarios.TD(
        sc, f"{sc.gid}/ghost", "t-ghost", "agent", sc.identity("regex-log", "agent")
    )
    ghost.boot()
    request = {
        "exec_id": "ghost",
        "argv": ["bash", "-c", "curl example.invalid"],
        "timeout_seconds": 600,
    }
    data = ss.accept_data("exec", request)
    ghost.accept("exec", "exec:ghost", data)
    ghost.outcome("exec", "exec:ghost", scenarios.td_outcome("exec", data, "completed"))
    sc.tds.append(ghost)
    sc.finish()
    return sc.view()


# The benchmark driver's model runs: Terminus-2 on the TB2 tasks above, so the
# harness's runner record (its tasks and their timeouts) is the one the oracle fixtures name.
MODEL_AGENT = "terminus-2"


def _model_failed(sc: Any, trial_id: str, task_id: str) -> None:
    """A scored failure: the agent chats once and the tests fail."""
    t = sc.trial(trial_id, task_id)
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    t.exec(agent, ["bash", "/tests/test.sh"], b"FAIL\n")
    t.delete(agent)
    t.result("failed", 0)


def _start_failed(sc: Any, trial_id: str, task_id: str, attempt: int) -> None:
    """A pre-start platform fault: the TD self-closes ``start_failed`` before its begin."""
    t = sc.trial(trial_id, task_id, attempt)
    t.open()
    td = t.create("agent", start="failed_begin")
    t.unadmitted(td, "not_running", "failed", "sandbox_start_failed")
    t.delete(td, close=None)
    t.result("platform_fault", None)


def b101(goldens: Any, scenarios: Any) -> dict:
    """Completed, failed, and a task whose two attempts are pre-start platform faults."""
    sc = _oracle(
        scenarios,
        "B1-01",
        agent=MODEL_AGENT,
        set_id=TB2,
        tasks=("regex-log", "train-fasttext", "chess-best-move"),
    )
    sc.start()
    goldens._honest_trial(sc, "t1", "regex-log", 1, chats=2)
    _model_failed(sc, "t2", "train-fasttext")
    _start_failed(sc, "a1", "chess-best-move", 1)
    _start_failed(sc, "a2", "chess-best-move", 2)
    sc.finish()
    return sc.view()


def b102(goldens: Any, scenarios: Any) -> dict:
    """The requeued task alone, again a platform fault on both attempts."""
    sc = _oracle(scenarios, "B1-02", agent=MODEL_AGENT, set_id=TB2, tasks=("chess-best-move",))
    sc.start()
    _start_failed(sc, "a1", "chess-best-move", 1)
    _start_failed(sc, "a2", "chess-best-move", 2)
    sc.finish()
    return sc.view()


def b103(goldens: Any, scenarios: Any) -> dict:
    """A lost create and a failed upload: regex-log's attempt 1 create is lost and its recovery
    refused (``allocation_unverified``), so its attempt 2 is J10 ``unproven``; train-fasttext's
    upload has a failed TD outcome, which carries no digest (``input_unverified``), and fails."""
    sc = _oracle(
        scenarios, "B1-03", agent=MODEL_AGENT, set_id=TB2, tasks=("regex-log", "train-fasttext")
    )
    sc.start()
    first = sc.trial("a1", "regex-log", attempt=1)
    first.open()
    first.create("agent", answers=("lost", "capacity"), start="unallocated")
    first.result("platform_fault", None)
    goldens._honest_trial(sc, "a2", "regex-log", 2, chats=1)
    t = sc.trial("t2", "train-fasttext")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    t.call(
        agent,
        "file_put",
        {"path": "/app/input.txt", "mode": 0o644},
        body=b"input\n",
        td_status="failed",
        td_error="payload_too_large",
        answer="td_failed",
    )
    t.exec(agent, ["bash", "/tests/test.sh"], b"FAIL\n")
    t.delete(agent)
    t.result("failed", 0)
    sc.finish()
    return sc.view()


def b104(goldens: Any, scenarios: Any) -> dict:
    """An established ``api_signal`` cut: regex-log completed, train-fasttext cut in flight,
    fix-git never started."""
    sc = _oracle(
        scenarios,
        "B1-04",
        agent=MODEL_AGENT,
        set_id=TB2,
        tasks=("regex-log", "train-fasttext", "fix-git"),
        run_deadline_seconds=3600,
    )
    sc.start()
    goldens._honest_trial(sc, "t1", "regex-log", 1, chats=1)
    t2, td = _in_flight(sc, "t2", "train-fasttext")
    t2.chat()
    signal = sc.claim_sent + (3600 + 5) * 10**9
    sc.runner.at(signal)
    record = sc.deadline("api_signal", ["t2"], cut_ns=signal + 10**9, signal_ns=signal)
    t2.delete(td)
    t2.result("platform_fault", None, detail=(goldens.RUN_DEADLINE,))
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={"source": "api_signal", "elapsed_seconds": record["data"]["elapsed_seconds"]},
    )
    return sc.view()


def b105(goldens: Any, scenarios: Any) -> dict:
    """J11 fails: a run-owned TD that no trial names ran an operation (``runner_unbound``)."""
    sc = _oracle(scenarios, "B1-05", agent=MODEL_AGENT, set_id=TB2, tasks=("regex-log",))
    sc.start()
    goldens._honest_trial(sc, "t1", "regex-log", 1, chats=1)
    ghost = scenarios.TD(
        sc, f"{sc.gid}/ghost", "t-ghost", "agent", sc.identity("regex-log", "agent")
    )
    ghost.boot()
    request = {"exec_id": "ghost", "argv": ["bash", "-c", "true"], "timeout_seconds": 600}
    data = ss.accept_data("exec", request)
    ghost.accept("exec", "exec:ghost", data)
    ghost.outcome("exec", "exec:ghost", scenarios.td_outcome("exec", data, "completed"))
    sc.tds.append(ghost)
    sc.finish()
    return sc.view()


# (id, title, builder, expected: dotted path -> value)
FIXTURES: list[tuple[str, str, Callable[..., dict], dict[str, Any]]] = [
    ("SR-01", "Two complete trials", sr01, {"state": "pass"}),
    (
        "SR-02",
        "An established deadline cut, claim and API paths, one task never started",
        sr02,
        {
            "state": "pass",
            "flags.trials.t2.deadline_cut": True,
            "flags.trials.t3.deadline_cut": True,
        },
    ),
    (
        "SR-03",
        "A signed failed result outside the cut stays failed",
        sr03,
        {
            "state": "pass",
            "flags.trials.t1.deadline_cut": False,
            "flags.trials.t2.deadline_cut": True,
        },
    ),
    (
        "SR-04",
        "Patch transfer with the grader install exec (exit 0 and exit 1)",
        sr04,
        {"state": "pass"},
    ),
    (
        "SR-05",
        "allocation_unverified attempt 1, J10 unproven attempt 2, two complete trials",
        sr05,
        {
            "flags.trials.a1.execution_evidence_complete": False,
            "flags.trials.a2.j10": "unproven",
            "flags.trials.t2.execution_evidence_complete": True,
        },
    ),
    ("SR-07", "A Harbor TB2 oracle run on an import", sr07, {"state": "pass"}),
    ("SR-08", "Stopped trial_fault", sr08, {"state": "pass"}),
    ("SR-09", "J11: a ghost TD with an operation", sr09, {"state": "fail"}),
    (
        "B1-01",
        "A model run: completed, failed, and two pre-start platform faults of one task",
        b101,
        {
            "state": "pass",
            "flags.trials.a2.j10": "pass",
            "flags.trials.t2.execution_evidence_complete": True,
        },
    ),
    ("B1-02", "A model run: the requeued task faults again", b102, {"state": "pass"}),
    (
        "B1-03",
        "A model run: allocation_unverified, an unproven retry and an input_unverified upload",
        b103,
        {
            "state": "incomplete",
            "flags.trials.a1.allocation_unverified": ["c0003"],
            "flags.trials.a2.j10": "unproven",
            "flags.trials.t2.input_unverified": ["c0016"],
        },
    ),
    (
        "B1-04",
        "A model run cut by api_signal, one task never started",
        b104,
        {"state": "pass", "flags.trials.t2.deadline_cut": True},
    ),
    ("B1-05", "A model run with a ghost TD (J11)", b105, {"state": "fail"}),
]


def _dig(doc: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        doc = doc[part]
    return doc


def build(sek8s: Path) -> dict[str, bytes]:
    goldens, scenarios = _load(sek8s)
    for _fid, _title, builder, _expected in FIXTURES:  # first pass: the records' tasks
        builder(goldens, scenarios)
    for harness in _TASKS:
        _FINAL[harness] = runner_record(harness)
    out: dict[str, bytes] = {}
    for fid, title, builder, expected in FIXTURES:
        view = builder(goldens, scenarios)
        harness = view["spec"]["set"]["harness"]
        record = _FINAL[harness]
        view["builds"] = dict(sorted({**view["builds"], _record_sha(harness): record}.items()))
        checked = ss.check_run_bundle(view)
        got = {"state": checked["crosscheck"]["state"], "flags": checked["flags"]}
        for path, value in expected.items():
            if _dig(got, path) != value:
                raise SystemExit(f"{fid}: {path} is {_dig(got, path)!r}, not {value!r}")
        doc = {
            "schema": SCHEMA,
            "id": fid,
            "title": title,
            "generator": GENERATOR,
            "scenarios": "sek8s:tests/fixtures/sandbox_runner_scenarios.py",
            "runner_record": _FINAL[harness],
            "view": view,
        }
        out[f"{fid}.json"] = (
            json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sek8s", required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    files = build(Path(args.sek8s))
    if args.check:
        bad = 0
        present = {p.name for p in OUT.glob("*.json")} if OUT.is_dir() else set()
        for name in sorted(set(files) | present):
            mine = OUT / name
            if name not in files:
                print(f"EXTRA fixture: {mine}")
                bad += 1
            elif not mine.is_file() or mine.read_bytes() != files[name]:
                print(f"DIFFERS or missing: {mine}")
                bad += 1
        print("seed-run fixtures equal" if not bad else f"{bad} seed-run fixture(s) differ")
        return 1 if bad else 0
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    print(f"wrote {len(files)} fixtures to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
