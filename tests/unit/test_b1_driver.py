"""The benchmark driver (``tools/b1_driver.py``), against the fake API only.

The runs are the signed model-run fixtures ``B1-*`` (``tests/fixtures/seed_runs/``, written by
``tools/seed_runs.py`` with the sandbox runtime's scenario builder) exported as the sandbox API
would (``tests/fakes/bundle.py``) and served by the fake's ``POST /v1/runs`` scripts."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import io
import itertools
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.evidence import TrialEvidence, read_export, verify_export

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256
from chutes_sandboxes.catalog import load_catalog
from tests.conftest import REPO_ROOT
from tests.fakes import bundle
from tests.fakes.fake_api import PASSWORD

_spec = importlib.util.spec_from_file_location("b1_driver", REPO_ROOT / "tools/b1_driver.py")
assert _spec is not None and _spec.loader is not None
drv = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = drv  # dataclasses resolve their module's annotations
_spec.loader.exec_module(drv)

pytestmark = pytest.mark.anyio
TB2 = "terminal-bench-2"
SWE = "swebench-verified"
PROVIDER, MODEL = "chutes", "moonshotai/Kimi-K2.6-TEE"
OTHER_BEARER = "another-valid-bearer-0123456789abcdef"


def _listing(tb2: list[str], swe: list[str] | None = None) -> dict[str, Any]:
    """The packaged task list with these TB2 (and SWE) tasks listed, as ``GET /v1/sets``."""
    doc = load_catalog()
    for item in doc["sets"]:
        ids = {TB2: tb2, SWE: swe}.get(item["set_id"])
        if ids is not None:
            item["tasks"] = [
                {"task_id": t, "image": None, "grader_image": None, "evidence": None} for t in ids
            ]
    return doc


class B1:
    """The driver's inputs on the fake: the fixtures' runner record, the password file, the
    ledger, a fake sleep and a clock that advances an hour per reading."""

    def __init__(self, stack: Any, tmp_path: Path) -> None:
        self.stack, self.tmp = stack, tmp_path
        self.record = bundle.runner_record("B1-01")
        self.sha = canonical_sha256(self.record)
        self.record_path = tmp_path / "runner-record.json"
        self.record_path.write_text(json.dumps(self.record))
        self.password = tmp_path / "password"
        self.password.write_text(PASSWORD + "\n")
        self.ledger = tmp_path / "b1.jsonl"
        self.sleeps: list[float] = []
        self.on_sleep: list[Any] = []
        self.ticks = itertools.count(0, 3600)
        self.out = io.StringIO()
        self.transport: httpx.AsyncBaseTransport | None = None
        stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move", "fix-git"])

    def script(
        self, fid: str, view: dict | None = None, *, nonce: str | None = None, **fields: Any
    ) -> dict[str, Any]:
        """A run script whose export is fixture ``fid`` (or ``view``); the driver submits it with
        the export's ``client_nonce`` (the run it asked for), or with ``nonce``."""
        view = view or bundle.load(fid)
        return {
            "nonce": nonce or view["spec"]["client_nonce"],
            "id": view["run_id"],
            "view": {
                "state": "completed",
                "stopped": view["manifest"]["stopped"],
                "failure_reason": None,
                "runner": {"build_record_sha256": self.sha},
                **fields,
            },
            "bundle": bundle.export(view),
            "polls": 0,
        }

    def argv(self, *extra: str, select: str = "all", stage: str = "pilot", set_id: str = TB2):
        return [
            "run",
            "--stage",
            stage,
            "--set",
            set_id,
            "--select",
            select,
            "--runner-record",
            str(self.record_path),
            "--runner-record-sha256",
            self.sha,
            "--model-provider",
            PROVIDER,
            "--model-name",
            MODEL,
            "--api-url",
            "https://sandbox.test",
            "--password-file",
            str(self.password),
            "--ledger",
            str(self.ledger),
            "--poll-seconds",
            "0",
            "--busy-seconds",
            "5",
            *extra,
        ]

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        for hook in self.on_sleep:
            hook()

    async def run(self, *extra: str, fresh_nonces: bool = False, **kw: Any) -> int:
        """The driver, its nth submitted run sending the nth script's nonce (then fresh ones);
        with ``fresh_nonces``, the driver's own fresh nonce for every run."""
        args = drv.parser().parse_args(self.argv(*extra, **kw))
        nonces = iter([str(script["nonce"]) for script in self.stack.run_scripts])
        options: dict[str, Any] = {}
        if not fresh_nonces:
            options["nonce"] = lambda: next(nonces, "0f" * 16)
        return await drv.run_main(
            args,
            transport=self.transport or self.stack.transport(),
            sleep=self.sleep,
            clock=lambda: next(self.ticks),
            out=self.out,
            **options,
        )

    def lines(self) -> list[dict[str, Any]]:
        if not self.ledger.exists():
            return []
        return [json.loads(line) for line in self.ledger.read_text().splitlines()]

    def kinds(self) -> list[str]:
        return [line["kind"] for line in self.lines()]

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [line for line in self.lines() if line["kind"] == kind]

    def posts(self) -> list[dict[str, Any]]:
        return self.stack.calls("POST", "/v1/runs")


@pytest.fixture
def b1(fake_stack, tmp_path, monkeypatch) -> B1:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    return B1(fake_stack, tmp_path)


class Refusing(httpx.AsyncBaseTransport):
    """The fake, except that ``POST /v1/runs`` is answered with ``reply`` (status, body)."""

    def __init__(self, inner: httpx.AsyncBaseTransport, status: int, body: dict) -> None:
        self.inner, self.status, self.body = inner, status, body
        self.posts = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/v1/runs":
            self.posts += 1
            return httpx.Response(self.status, json=self.body, request=request)
        return await self.inner.handle_async_request(request)


def _refusing(b1: B1, code: str = "invalid_request", **details: Any) -> Refusing:
    body = {"error_code": code, "message": code, "retryable": False, "request_id": "req-1"}
    if details:
        body["details"] = details
    return Refusing(b1.stack.transport(), 400, body)


# --------------------------------------------------------------- runs, classes and requeues


async def test_a_platform_fault_is_queued_once_and_failed_or_completed_never(b1) -> None:
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01"), b1.script("B1-02")]
    assert await b1.run() == 0
    assert b1.kinds() == ["selection", "submitted", "run", "submitted", "run"]
    first, second = b1.of("run")
    assert first["run_id"] == "run-b1-01"
    assert first["tasks"] == ["regex-log", "train-fasttext", "chess-best-move"]
    assert first["final"] == {
        "regex-log": "completed",
        "train-fasttext": "failed",
        "chess-best-move": "platform_fault",
    }
    assert first["classes"] == {"completed": 1, "failed": 1, "platform_fault": 1}
    assert first["trial_classes"] == {"completed": 1, "failed": 1, "platform_fault": 2}
    assert (first["requeued"], first["exhausted"]) == (["chess-best-move"], [])
    # The requeued task runs once more, alone, and its second fault stands.
    assert second["tasks"] == ["chess-best-move"]
    assert (second["requeued"], second["exhausted"]) == ([], ["chess-best-move"])
    bodies = b1.stack.run_requests
    assert [body["tasks"] for body in bodies] == [first["tasks"], ["chess-best-move"]]
    for body in bodies:
        # A model run on the set's own R: no agent override, key, candidate or egress.
        assert set(body) == {"set_id", "tasks", "model", "client_nonce"}
        assert body["model"] == {"provider": PROVIDER, "name": MODEL}
    # Each export is the run its request asked for: the request's nonce, never null.
    signed = [bundle.load(fid)["spec"]["client_nonce"] for fid in ("B1-01", "B1-02")]
    assert [body["client_nonce"] for body in bodies] == signed and None not in signed
    assert len(b1.posts()) == 2


async def test_the_ledger_and_output_never_carry_the_password(b1) -> None:
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01"), b1.script("B1-02")]
    assert await b1.run() == 0
    assert PASSWORD not in b1.ledger.read_text()
    assert PASSWORD not in b1.out.getvalue()
    for request in b1.stack.requests:
        assert PASSWORD.encode() not in request["body"]
        assert PASSWORD not in request["url"]


async def test_the_run_line_carries_the_checkpoint_figures_and_a_cost_line(b1) -> None:
    b1.stack.run_scripts = [b1.script("B1-03")]
    args = ("--tasks", "regex-log,train-fasttext", "--usd-per-day", "36")
    assert await b1.run(*args, select="tasks") == 0
    (line,) = b1.of("run")
    figures = line["figures"]
    # input_unverified: t2's upload has no TD digest; a2 retries after an allocation_unverified a1.
    assert (figures["input_unverified"], figures["input_unverified_trials"]) == (1, ["t2"])
    assert figures["unproven_retries"] == ["a2"]
    # allocation_unverified: a1's lost create whose recovery was refused.
    assert (figures["allocation_unverified"], figures["allocation_unverified_trials"]) == (
        1,
        ["a1"],
    )
    assert line["final"] == {"regex-log": "completed", "train-fasttext": "failed"}
    assert line["requeued"] == [] and line["crosscheck"] == "incomplete"
    # Runner records: every verified runner record counted once, per trial or for the run.
    view = bundle.load("B1-03")
    run = verify_export(read_export(bundle.export(view)))
    records = run.records
    assert sum(figures["trial_records"].values()) + figures["run_records"] == len(records)
    accepts = {
        r["data"]["call_id"]: r["data"].get("trial_id")
        for r in records
        if r["stage"] == "accept" and "call_id" in r["data"]
    }
    for trial_id, count in figures["trial_records"].items():
        named = [r for r in records if r["data"].get("trial_id") == trial_id]
        settled = [
            r
            for r in records
            if r["stage"] == "outcome"
            and "trial_id" not in r["data"]
            and accepts.get(r["data"].get("call_id")) == trial_id
        ]
        assert count == len(named) + len(settled) and settled
    assert set(figures["trial_records"]) == {"a1", "a2", "t2"}
    # The cost line: the wall time (one clock hour), W, and the verified chat records' usage.
    cost = line["cost"]
    usage = [ss.model_calls_aggregate(records, t) for t in ("a1", "a2", "t2")]
    assert cost["model_calls"] == sum(u["calls"] for u in usage) == 2
    assert cost["prompt_tokens"] == sum(u["prompt_tokens"] for u in usage) > 0
    assert cost["completion_tokens"] == sum(u["completion_tokens"] for u in usage) > 0
    assert cost["wall_seconds"] == 3600 and cost["standing_usd"] == 1.5
    assert cost["worst_case_seconds"] == b1.of("submitted")[0]["worst_case_seconds"]
    out = b1.out.getvalue()
    assert "input_unverified uploads 1, unproven retries 1" in out
    assert "allocation_unverified creates 1" in out
    assert "runner records per trial: a1 " in out


def _process(
    b1: B1, fid: str, view: dict | None = None, *, nonce: str | None = None, **run: Any
) -> tuple[Any, Any]:
    view = view or bundle.load(fid)
    request = {
        "set_id": TB2,
        "tasks": [t["task_id"] for t in view["spec"]["tasks"]],
        "model": {"provider": PROVIDER, "name": MODEL},
        "client_nonce": nonce or view["spec"]["client_nonce"],
    }
    sizing = drv.make_sizing(b1.record, next(s for s in _listing([])["sets"] if s["set_id"] == TB2))
    driver = drv.Driver(
        client=None,  # type: ignore[arg-type]
        ledger=drv.Ledger(b1.ledger),
        stage="pilot",
        set_id=TB2,
        sizing=sizing,
        record_sha256=b1.sha,
        provider=PROVIDER,
        model=MODEL,
        out=b1.out,
    )
    run_view = {
        "id": view["run_id"],
        "state": "completed",
        "failure_reason": None,
        "runner": {"build_record_sha256": b1.sha},
        **run,
    }
    verified = verify_export(read_export(bundle.export(view)))
    return driver, lambda: driver.process(run_view, verified, request, wall_seconds=60)


def test_a_deadline_cut_and_a_task_never_started_are_queued_once(b1) -> None:
    driver, process = _process(b1, "B1-04")
    assert process() == ["train-fasttext", "fix-git"]
    (line,) = b1.of("run")
    assert line["final"] == {
        "regex-log": "completed",
        "train-fasttext": "platform_fault",
        "fix-git": "not_started",
    }
    assert line["stopped"] == "deadline"
    # A second outcome of the same kind stands.
    assert process() == []
    assert b1.of("run")[1]["exhausted"] == ["train-fasttext", "fix-git"]


# ------------------------------------------------------------------------------- stops


async def test_a_failing_rule_stops_the_driver(b1) -> None:
    b1.stack.run_scripts = [b1.script("B1-05")]
    assert await b1.run("--tasks", "regex-log", select="tasks") == 3
    assert b1.kinds() == ["selection", "submitted", "run", "stop"]
    stop = b1.of("stop")[0]
    assert stop["rule"] == "S-3" and "J11" in stop["reason"]
    assert stop["run_id"] == "run-b1-05" and len(b1.posts()) == 1


async def test_an_incomplete_runner_chain_stops_the_driver(b1) -> None:
    view = bundle.load("B1-01")
    view["runner"]["records"] = view["runner"]["records"][:-3]
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01", view)]
    assert await b1.run() == 3
    assert b1.kinds() == ["selection", "submitted", "run", "stop"]
    assert b1.of("stop")[0]["rule"] == "S-19"
    assert b1.of("run")[0]["requeued"] == []  # nothing is queued from a stopped run
    assert len(b1.posts()) == 1


async def test_a_latched_run_exported_by_the_api_stops_the_driver(b1) -> None:
    """The sandbox API's export of a run whose runner TD latched an evidence failure after its
    results says fail in its report and flags, while the export's bytes alone evaluate to pass. The
    run fails offline: S-3, nothing queued."""
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    script = b1.script("B1-01")
    script["bundle"] = bundle.export(bundle.load("B1-01"), latched=True)
    b1.stack.run_scripts = [script]
    assert await b1.run() == 3
    assert b1.kinds() == ["selection", "submitted", "run", "stop"]
    stop = b1.of("stop")[0]
    assert stop["rule"] == "S-3" and "J1" in stop["reason"]
    (line,) = b1.of("run")
    assert line["crosscheck"] == "fail" and line["requeued"] == []


def _trial(cls: str, codes: list[str], cut: bool) -> TrialEvidence:
    return TrialEvidence(
        trial_id="t1",
        task_id="regex-log",
        attempt=1,
        signed=None,
        claim=None,
        decided={"class": cls, "detail_codes": codes},
        flags={},
        deadline_cut=cut,
    )


def test_the_deadline_stop_names_an_unestablished_deadline_fault_and_a_scored_cut() -> None:
    assert drv.deadline_violations({"t1": _trial("platform_fault", ["run_deadline"], False)})
    assert drv.deadline_violations({"t1": _trial("completed", [], True)})
    assert drv.deadline_violations({"t1": _trial("failed", ["post_start"], True)})
    assert not drv.deadline_violations({"t1": _trial("platform_fault", ["run_deadline"], True)})
    assert not drv.deadline_violations({"t1": _trial("platform_fault", [], False)})


def test_the_api_finalizing_a_signed_completed_trial_as_a_deadline_cut_stops(b1) -> None:
    view = bundle.load("B1-04")
    view["results"]["t1"] = {
        "class": "platform_fault",
        "detail_codes": ["run_deadline"],
        "source": "api",
    }
    _driver, process = _process(b1, "B1-04", view)
    with pytest.raises(drv.Stop) as caught:
        process()
    assert "S-25: t1 is platform_fault/run_deadline without an established cut" in (
        caught.value.reason
    )


async def test_the_api_refusing_w_stops_the_driver(b1) -> None:
    b1.transport = _refusing(
        b1,
        field="tasks",
        reason="worst_case_exceeds_lifetime",
        worst_case_seconds=90000,
        lifetime_seconds=86400,
    )
    assert await b1.run() == 3
    assert b1.kinds() == ["selection", "stop"]
    assert b1.of("stop")[0]["rule"] == "S-27"


async def test_any_other_refusal_ends_the_invocation(b1) -> None:
    b1.transport = _refusing(b1, "task_not_listed")
    assert await b1.run() == 1
    assert b1.kinds() == ["selection", "refused"]
    assert b1.of("refused")[0]["code"] == "task_not_listed"


@pytest.mark.parametrize(
    "change",
    ["runner", "tasks"],
)
async def test_an_export_that_is_not_the_run_submitted_stops(b1, change: str) -> None:
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    if change == "runner":
        b1.stack.run_scripts = [b1.script("B1-01", runner={"build_record_sha256": "0" * 64})]
    else:  # another run's export under this run's id
        other = bundle.load("B1-02")
        other["run_id"] = "run-b1-01"
        script = b1.script("B1-01")
        script["bundle"] = bundle.export(other)
        b1.stack.run_scripts = [script]
    assert await b1.run() == 3
    assert b1.kinds() == ["selection", "submitted", "stop"]
    assert b1.of("stop")[0]["rule"] == "export"


async def test_an_authentic_export_of_an_older_request_is_not_the_run_submitted(b1) -> None:
    """The sandbox API serves an authentic, verifiable export of an earlier run for the
    same selection; its signed spec and manifest carry that run's nonce, not the fresh one
    this run was submitted with. Nothing of it is counted and the driver stops."""
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01")]
    assert await b1.run(fresh_nonces=True) == 3
    assert b1.kinds() == ["selection", "submitted", "stop"]
    (body,) = b1.stack.run_requests
    assert body["client_nonce"] != bundle.load("B1-01")["spec"]["client_nonce"]
    (stop,) = b1.of("stop")
    assert stop["rule"] == "export" and "client_nonce" in stop["reason"]


def test_a_signed_manifest_without_the_submitted_nonce_is_not_the_run(b1) -> None:
    driver, _ = _process(b1, "B1-01")
    view = bundle.load("B1-01")
    run = verify_export(read_export(bundle.export(view)))
    request = {
        "set_id": TB2,
        "tasks": [t["task_id"] for t in view["spec"]["tasks"]],
        "model": {"provider": PROVIDER, "name": MODEL},
        "client_nonce": view["spec"]["client_nonce"],
    }
    run_view = {"id": run.run_id, "runner": {"build_record_sha256": b1.sha}}
    assert driver.mismatch(run_view, run, request) == ""
    assert "client_nonce" in driver.mismatch(run_view, run, dict(request, client_nonce=None))
    run.view["manifest"] = dict(run.view["manifest"], client_nonce="a1" * 16)
    assert "manifest" in driver.mismatch(run_view, run, request)


async def test_a_cancelled_run_stops_without_queueing(b1) -> None:
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01", state="cancelled")]
    assert await b1.run() == 3
    assert b1.of("run")[0]["requeued"] == [] and b1.of("stop")[0]["rule"] == "cancelled"
    assert len(b1.posts()) == 1


# ------------------------------------------------------------------- submission and keys


def _never_started(run_id: str) -> dict:
    """A run the sandbox API failed ``runner_unavailable`` before any runner claimed it: no runner,
    never started, no trial, and no export served."""
    return {
        "nonce": "0f" * 16,
        "id": run_id,
        "view": {
            "state": "failed",
            "failure_reason": "runner_unavailable",
            "runner": None,
            "started_at": None,
        },
        "trials": [],
        "bundle": None,
        "polls": 0,
    }


async def test_a_run_that_never_started_is_not_started_and_queued_once(b1) -> None:
    """A run failed ``runner_unavailable`` before any runner claimed it ran nothing, so
    the driver fetches no export: its tasks are ``not_started``, queued once, and the next
    submission waits until whoami shows the runner role free. The requeued run then completes."""
    b1.stack.run_scripts = [_never_started("run-never"), b1.script("B1-03")]
    busy = {**b1.stack.capacity, "runner_role_live": 1}
    b1.stack.capacity_script = [busy, busy]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 0
    assert b1.kinds() == ["selection", "submitted", "run", "submitted", "run"]
    first, second = b1.of("run")
    assert first["run_id"] == "run-never" and first["failure_reason"] == "runner_unavailable"
    assert first["final"] == {"regex-log": "not_started", "train-fasttext": "not_started"}
    assert (first["requeued"], first["exhausted"]) == (["regex-log", "train-fasttext"], [])
    assert first["bundle_sha256"] is None and first["figures"]["run_records"] == 0
    assert second["run_id"] == "run-b1-03"
    assert [body["tasks"] for body in b1.stack.run_requests] == [
        ["regex-log", "train-fasttext"]
    ] * 2
    assert not b1.of("stop")
    assert b1.sleeps.count(0) >= 2  # two busy whoami answers waited out before the resubmission
    checkpoint = "\n".join(drv.checkpoint_text(b1.lines()))
    assert "runs" in checkpoint  # the not_started line sums like any other run line


async def test_a_run_that_started_and_failed_runner_unavailable_still_needs_its_export(b1) -> None:
    """That exception is narrow: a run that had a runner (or trials) is verified as before, so
    a missing export still stops the driver."""
    script = _never_started("run-had-runner")
    script["view"]["runner"] = {"build_record_sha256": b1.sha}
    b1.stack.run_scripts = [script]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 3
    (stop,) = b1.of("stop")
    assert stop["rule"] == "export"


async def test_the_export_is_fetched_only_after_the_run_leaves_its_finishing_phases(b1) -> None:
    """A run that is terminal while the sandbox API is still finishing it (``manifest_stored``
    ... ``close_stored``) is polled until it retires, and only then is its export fetched."""
    phases = ["manifest_stored", "close_requested", "collecting", "close_stored", "retired"]
    b1.stack.run_scripts = [{**b1.script("B1-03"), "finish_phases": phases}]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 0
    assert b1.stack.export_phases == ["retired"]
    assert [line["run_id"] for line in b1.of("run")] == ["run-b1-03"]


async def test_a_run_that_never_leaves_finishing_stops_without_an_export(b1, monkeypatch) -> None:
    """A terminal run still finishing after ``RETIRE_WAIT_SECONDS`` stops the invocation
    (exit 3) with nothing fetched, never a false S-19 over a half-written export."""
    monkeypatch.setattr(drv, "RETIRE_WAIT_SECONDS", 3)
    b1.stack.run_scripts = [{**b1.script("B1-03"), "finish_phases": ["close_requested"]}]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 3
    assert b1.stack.export_phases == []
    (stop,) = b1.of("stop")
    assert stop["run_id"] == "run-b1-03" and "still finishing" in json.dumps(stop)


async def test_a_lost_submission_is_resent_under_the_same_key(b1) -> None:
    b1.stack.run_scripts = [b1.script("B1-03")]
    # Every attempt of the first submission loses its reply after the API created the run.
    b1.stack.faults.sequence[("POST", "/v1/runs")] = ["lost"] * 5
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 0
    keys = {post["idempotency_key"] for post in b1.posts()}
    assert len(b1.posts()) == 6 and len(keys) == 1
    assert list(b1.stack.public_runs) == ["run-b1-03"]  # one run, never a second
    assert b1.of("submitted")[0]["idempotency_key"] in keys
    assert b1.sleeps.count(5) == 1


async def test_runner_busy_backs_off_and_submits_under_a_new_key(b1) -> None:
    other = {
        "id": "run-other",
        "body": {"set_id": TB2, "tasks": ["regex-log"]},
        "view": {},
        "trials": [],
        "bundle": b"",
        "polls": 2,
    }
    b1.stack.public_runs["run-other"] = other

    def elapse() -> None:
        other["polls"] = max(0, other["polls"] - 1)

    b1.on_sleep.append(elapse)
    b1.stack.run_scripts = [b1.script("B1-03")]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 0
    keys = [post["idempotency_key"] for post in b1.posts()]
    assert len(keys) == 3 and len(set(keys)) == 3  # a definitive refusal created nothing
    assert b1.sleeps[:2] == [5, 5]
    assert set(b1.stack.public_runs) == {"run-other", "run-b1-03"}


# ------------------------------------------------------------------------ the credential


async def test_the_password_is_read_from_its_file_only(b1, monkeypatch) -> None:
    # The environment's token is never read: with the right one only there, the API refuses.
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", PASSWORD)
    b1.password.write_text(OTHER_BEARER + "\n")
    assert await b1.run() == 1
    assert b1.kinds() == [] and b1.stack.requests[0]["route"] == "/v1/sets"


async def test_a_missing_password_file_refuses_before_any_request(b1) -> None:
    b1.password.unlink()
    assert await b1.run() == 1
    assert b1.stack.requests == [] and b1.kinds() == []


def test_the_cli_takes_the_password_by_path_and_no_key() -> None:
    ap = drv.parser()
    sub = next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction))
    options = {o for command in sub.choices.values() for o in command._option_string_actions}
    assert "--password-file" in options
    assert not [o for o in options if o != "--password-file" and "password" in o]
    assert not [o for o in options if "key" in o or "token" in o]


# ------------------------------------------------------------------------ selection, sizing


def _swe_pool() -> list[str]:
    """500 ids over SWE-bench Verified's 12 repositories, in its proportions."""
    sizes = {
        "django__django": 231,
        "sympy__sympy": 75,
        "sphinx-doc__sphinx": 44,
        "matplotlib__matplotlib": 34,
        "scikit-learn__scikit-learn": 32,
        "astropy__astropy": 22,
        "pydata__xarray": 22,
        "pytest-dev__pytest": 19,
        "pylint-dev__pylint": 10,
        "psf__requests": 8,
        "mwaskom__seaborn": 2,
        "pallets__flask": 1,
    }
    return [f"{repo}-{1000 + i}" for repo, n in sizes.items() for i in range(n)]


def test_the_stratified_pilot_records_seed_strata_and_list_sha() -> None:
    pool = _swe_pool()
    pilot = drv.stratified_pilot(pool, 50, 7)
    tasks = pilot["tasks"]
    assert len(tasks) == 50 == len(set(tasks)) and set(tasks) <= set(pool)
    assert (pilot["seed"], pilot["size"]) == (7, 50)
    assert pilot["list_sha256"] == hashlib.sha256(canonical_bytes(sorted(tasks))).hexdigest()
    strata = pilot["strata"]
    assert len(strata) == 12 and sum(s["pool"] for s in strata.values()) == 500
    for name, entry in strata.items():
        assert entry["chosen"] and all(drv.stratum(t) == name for t in entry["chosen"])
        # At least one each; the remaining 38 in proportion to the rest of each pool.
        share = 1 + 38 * (entry["pool"] - 1) / (500 - 12)
        assert abs(len(entry["chosen"]) - share) < 1
    assert sorted(t for s in strata.values() for t in s["chosen"]) == tasks
    # Deterministic in the seed, independent of the pool's order; another seed differs.
    assert drv.stratified_pilot(list(reversed(pool)), 50, 7) == pilot
    assert drv.stratified_pilot(pool, 50, 8)["list_sha256"] != pilot["list_sha256"]
    # The rank is sha256("<seed>\n<task_id>"): the chosen task of a one-pick stratum.
    flask = strata["pallets__flask"]["chosen"]
    assert flask == ["pallets__flask-1000"]
    seaborn = sorted(
        ["mwaskom__seaborn-1000", "mwaskom__seaborn-1001"],
        key=lambda t: hashlib.sha256(f"7\n{t}".encode()).hexdigest(),
    )
    assert strata["mwaskom__seaborn"]["chosen"] == seaborn[:1]


def test_the_pilot_refuses_ids_that_are_not_swe_tasks() -> None:
    with pytest.raises(drv.Refused):
        drv.stratified_pilot(["regex-log", "fix-git"], 1, 7)
    with pytest.raises(drv.Refused):
        drv.stratified_pilot(_swe_pool(), 501, 7)


def test_allocation_is_exact_with_fewer_picks_than_strata() -> None:
    assert drv.allocate({"a": 5, "b": 3, "c": 2}, 2) == {"a": 1, "b": 1, "c": 0}
    assert drv.allocate({"a": 1, "b": 1}, 2) == {"a": 1, "b": 1}
    assert drv.allocate({"a": 9, "b": 1}, 10) == {"a": 9, "b": 1}


async def test_the_pilot_through_the_cli_writes_its_selection_before_submitting(b1) -> None:
    swe = ["astropy__astropy-12907", "django__django-11087"]
    b1.stack.task_list = _listing([], swe + ["django__django-99999"])
    b1.transport = _refusing(b1, "task_not_listed")
    assert await b1.run("--seed", "11", "--pilot-size", "2", select="pilot", set_id=SWE) == 1
    (line,) = b1.of("selection")
    assert line["select"]["mode"] == "pilot" and line["select"]["seed"] == 11
    assert line["tasks"] == swe
    assert line["select"]["list_sha256"] == hashlib.sha256(canonical_bytes(swe)).hexdigest()
    assert line["select"]["strata"] == {
        "astropy__astropy": {"pool": 1, "chosen": ["astropy__astropy-12907"]},
        "django__django": {"pool": 1, "chosen": ["django__django-11087"]},
    }
    # A listed task the runner record does not carry cannot run; it is recorded.
    assert line["not_in_runner_record"] == ["django__django-99999"]
    assert (line["agent"], line["parallel_trials"]) == ("terminus-2", 6)


async def test_rest_selects_what_no_earlier_selection_chose(b1) -> None:
    b1.transport = _refusing(b1, "task_not_listed")
    assert await b1.run("--tasks", "regex-log,fix-git", select="tasks") == 1
    assert await b1.run(select="rest", stage="rest") == 1
    first, rest = b1.of("selection")
    assert first["tasks"] == ["regex-log", "fix-git"]
    assert rest["tasks"] == ["train-fasttext", "chess-best-move"]
    assert rest["stage"] == "rest"


def _long_record(record: dict, agent_seconds: int) -> dict:
    out = copy.deepcopy(record)
    for entry in out["tasks"]:
        if entry["set_id"] == TB2:
            entry["timeouts"] = dict(entry["timeouts"], agent=agent_seconds)
    return out


# At the default p (min(6, a run's tasks)) a run of these 4 tasks has W = 2 w_t + 2,580
# whatever its size, so they fit one run or none (40,000 s: none, below).
@pytest.mark.parametrize("agent_seconds", [900, 30000])
async def test_runs_are_sized_by_budgets_py_over_the_runner_record(b1, agent_seconds) -> None:
    record = _long_record(b1.record, agent_seconds)
    b1.record_path.write_text(json.dumps(record))
    b1.sha = canonical_sha256(record)
    b1.transport = _refusing(b1, "task_not_listed")
    assert await b1.run() == 1
    (line,) = b1.of("selection")
    tasks = ["regex-log", "train-fasttext", "chess-best-move", "fix-git"]
    entries = {e["task_id"]: e for e in record["tasks"] if e["set_id"] == TB2}
    p = budgets.parallel_trials("terminus-2", "harbor", "shared")
    expected = budgets.split_runs(
        [entries[t] for t in tasks], agent="terminus-2", harness="harbor", grading_mode="shared"
    )
    assert [run["tasks"] for run in line["plan"]] == [[tasks[i] for i in r] for r in expected]
    for run in line["plan"]:
        bound = budgets.run_bound(
            [entries[t] for t in run["tasks"]],
            agent="terminus-2",
            harness="harbor",
            grading_mode="shared",
        )
        assert run["worst_case_seconds"] == bound.worst_case_seconds and bound.admitted
        # Each run at the default, min(6, its tasks), which the API gives a run naming none.
        assert p == line["parallel_trials"] == 6
        assert bound.parallel_trials == min(p, len(run["tasks"]))
    assert len(line["plan"]) == {900: 1, 30000: 1}[agent_seconds]


@pytest.mark.parametrize("agent_seconds", [40000, 60000])
async def test_a_task_no_run_can_hold_is_refused_before_any_submission(b1, agent_seconds) -> None:
    record = _long_record(b1.record, agent_seconds)
    b1.record_path.write_text(json.dumps(record))
    b1.sha = canonical_sha256(record)
    assert await b1.run() == 1
    assert b1.kinds() == [] and b1.posts() == []


# ------------------------------------------------------------------- ledger and checkpoint


async def test_the_ledger_is_appended_to_and_never_rewritten(b1) -> None:
    b1.transport = _refusing(b1, "task_not_listed")
    assert await b1.run() == 1
    before = b1.ledger.read_bytes()
    assert await b1.run(stage="again") == 1
    after = b1.ledger.read_bytes()
    assert after.startswith(before) and len(after.splitlines()) == 4
    for line in b1.lines():
        assert line["schema"] == "chutes.sandbox-b1-ledger.v1"


async def test_checkpoint_sums_the_ledgers_runs_without_a_request(b1, monkeypatch) -> None:
    b1.stack.task_list = _listing(["regex-log", "train-fasttext", "chess-best-move"])
    b1.stack.run_scripts = [b1.script("B1-01"), b1.script("B1-02")]
    assert await b1.run() == 0
    count = len(b1.stack.requests)
    out = io.StringIO()
    args = drv.parser().parse_args(["checkpoint", "--ledger", str(b1.ledger), "--stage", "pilot"])
    assert await drv.run_main(args, out=out) == 0
    text = out.getvalue()
    assert "checkpoint (stage pilot): 2 runs, 6 trials, 3 tasks" in text
    assert "final task outcomes: completed 1, failed 1, platform_fault 1" in text
    assert "input_unverified uploads 0 (trials 0); unproven retries 0" in text
    assert "allocation_unverified creates 0 (trials 0)" in text
    per_trial = [n for line in b1.of("run") for n in line["figures"]["trial_records"].values()]
    assert f"min {min(per_trial)}," in text and f"max {max(per_trial)} (6 trials)" in text
    assert len(b1.stack.requests) == count
    # The run command printed the same summary at its end.
    assert "checkpoint (stage pilot): 2 runs, 6 trials, 3 tasks" in b1.out.getvalue()


def test_a_ledger_line_of_another_schema_is_refused(tmp_path) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_text(json.dumps({"schema": "something-else"}) + "\n")
    with pytest.raises(drv.Refused):
        drv.Ledger(path).read()


async def test_a_full_stack_member_cap_backs_off_and_submits_under_a_new_key(b1) -> None:
    """The sandbox API's retryable 503 ``capacity_unavailable`` ``stack_members`` (its stack
    member cap has no room for the run now; nothing was created): the client resends it under its
    key (5 attempts, Retry-After), and once those are spent the driver waits it out like
    ``runner_busy`` and submits the run again under a new key."""
    full = (503, "capacity_unavailable", True, {"Retry-After": "1"}, {"reason": "stack_members"})
    b1.stack.faults.status_once[("POST", "/v1/runs")] = [full] * 5
    b1.stack.run_scripts = [b1.script("B1-03")]
    assert await b1.run("--tasks", "regex-log,train-fasttext", select="tasks") == 0
    keys = [post["idempotency_key"] for post in b1.posts()]
    assert len(keys) == 6 and len(set(keys)) == 2  # the client's 5 under one key, then a new one
    assert keys[:5] == [keys[0]] * 5 and keys[5] != keys[0]
    assert list(b1.stack.public_runs) == ["run-b1-03"]
