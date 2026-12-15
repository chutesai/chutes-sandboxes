"""The run manifest.

``deadline`` is set iff ``stopped == "deadline"`` iff the chain holds the ``run_deadline``
record; ``stopped_detail`` is at most 256 characters, a class name, never a body; the counts
equal the chain's. The chain here is built with ``records.py``'s builders and every record
passes ``validate_runner_record``.
"""

from __future__ import annotations

import base64
import hashlib
import json

import jsonschema
import pytest
from chutes_sandboxes_runner import manifest as mf
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import results as res
from chutes_sandboxes_runner import sandbox_session as ss

from tests.conftest import REPO_ROOT
from tests.unit.test_results import run_spec

SID_A = "780c77ab-6461-4bed-8ae1-c2ac0d0fe965"
SID_B = "0d3c4b6a-1e2f-4a5b-8c7d-9e0f1a2b3c4d"
RUNNER_SID = "5b1e2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d"
HEX = "ab" * 32
RUNNER = {
    "sandbox_id": RUNNER_SID,
    "session_sha256": HEX,
    "image_digest": "sha256:" + "cd" * 32,
    "build_record_sha256": HEX,
}
IMAGE = {
    "kind": "build",
    "repository": "sandbox/tasks/terminal-bench-2/regex-log",
    "manifest_digest": "sha256:" + "e1" * 32,
    "build_record_sha256": HEX,
}
HEAD = rec.Appended(41, "ef" * 32)
FINISHED = "2026-10-13T13:00:00.000000Z"


class Chain:
    """The runner records this TD appended, in order, as sandboxd sequences them."""

    def __init__(self) -> None:
        self.records: list[dict] = []
        self.calls = 0

    def add(self, built: rec.Rec) -> dict:
        kind, stage, data = built
        record = rec.runner_record(kind, stage, data, seq=len(self.records))
        ss.validate_runner_record(record)
        self.records.append(record)
        return record

    def call_id(self) -> str:
        self.calls += 1
        return f"c{self.calls:04d}"

    def chat(self, trial: str, logical: str, status: str, **outcome) -> None:
        call_id = self.call_id()
        self.add(
            rec.model_call_accept(
                call_id=call_id,
                purpose="chat",
                logical_call_id=logical,
                wire_attempt=1,
                trial_id=trial,
                attempt=1,
                provider="chutes",
                url="https://llm.chutes.ai/v1/chat/completions",
                request=b'{"model": "m"}',
                reserved_requests=1,
                reserved_tokens=20_000,
            )
        )
        if status == "missing":
            return
        defaults = {
            "completed": {"http_status": 200, "response": b"{}", "tls_peer_spki_sha256": HEX},
            "failed": {
                "http_status": 429,
                "response": b"slow",
                "tls_peer_spki_sha256": HEX,
                "error_code": "rate_limited",
            },
            "outcome_unknown": {"http_status": None, "response": None},
        }[status]
        self.add(rec.model_call_outcome(call_id=call_id, status=status, **{**defaults, **outcome}))

    def create(self, trial: str, sandbox_id: str | None, role: str = "agent") -> None:
        """A create ``sandbox_call`` pair: completed, naming ``sandbox_id``; or, with
        ``sandbox_id`` None, an outcome never received (``outcome_unknown``)."""
        call_id = self.call_id()
        body = {
            "build_ref": HEX,
            "run": {"run_id": "run-1", "trial_id": trial, "role": role},
            "egress": {"schema": "chutes.sandbox-egress-plan.v1", "agent": {"allow": []}},
        }
        self.add(
            (
                "sandbox_call",
                "accept",
                {
                    "call_id": call_id,
                    "trial_id": trial,
                    "sandbox_id": None,
                    "op": "create",
                    "request_id": f"create:{self.calls:032x}",
                    "params": rec.call_params("create", body),
                    "body": None,
                },
            )
        )
        if sandbox_id is None:
            fields = ss.classify_answer("create", None, None)
            self.add(
                (
                    "sandbox_call",
                    "outcome",
                    {"call_id": call_id, **fields, "sandbox_id": None, "result_sha256": None},
                )
            )
            return
        fields = ss.classify_answer("create", 200, None, after_unknown=False)
        view = {"sandbox_id": sandbox_id}
        self.add(
            (
                "sandbox_call",
                "outcome",
                {
                    "call_id": call_id,
                    **fields,
                    "sandbox_id": sandbox_id,
                    "result_sha256": ss.outcome_digest("create", view),
                },
            )
        )

    def result(self, claim: dict, *, posted: bool) -> None:
        self.add(rec.trial_result(claim=claim))
        call_id = self.call_id()
        body = rec.canonical_body(claim)
        self.add(
            rec.run_call_accept(
                call_id=call_id, route="result", trial_id=claim["trial_id"], body=body
            )
        )
        self.add(
            rec.run_call_outcome(
                call_id=call_id,
                status="completed" if posted else "outcome_unknown",
                http_status=200 if posted else None,
            )
        )


def claim(trial: str, cls: str, reward: int | None, codes: tuple[str, ...] = ()) -> dict:
    return {
        "schema": "chutes.sandbox-trial-result.v1",
        "trial_id": trial,
        "attempt": 1,
        "class": cls,
        "reward_micros": reward,
        "detail": [
            {"source": "runner", "code": code, "sandbox_id": None, "seq": None, "message": None}
            for code in codes
        ],
    }


def run_chain(*, deadline: str | None = None) -> Chain:
    """Two tasks: regex-log has attempt 1 (pre-start fault, posted) and attempt 2 (completed,
    its result post failed); fix-code is cut while open (or never started without a cut)."""
    chain = Chain()
    chain.add(
        rec.run_open(
            run_id="run-1",
            run_spec_sha256=HEX,
            version="0.4.0",
            commit="a" * 40,
            harness="harbor",
            agent="terminus-2",
            provider="chutes",
            model="moonshotai/Kimi-K2.6-TEE",
            claim_sent_ns=1_000_000_000,
            claim_received_ns=1_100_000_000,
        )
    )
    models = chain.call_id()
    chain.add(
        rec.model_call_accept(
            call_id=models,
            purpose="models",
            logical_call_id="models",
            wire_attempt=1,
            trial_id=None,
            attempt=None,
            provider="chutes",
            url="https://llm.chutes.ai/v1/models",
            request=b"GET /v1/models",
            reserved_requests=0,
            reserved_tokens=0,
        )
    )
    chain.add(
        rec.model_call_outcome(
            call_id=models,
            status="completed",
            http_status=200,
            response=b"{}",
            tls_peer_spki_sha256=HEX,
        )
    )
    chain.add(
        rec.run_limits(max_input_tokens=262144, max_output_tokens=16384, source_call_id=models)
    )
    for trial, task, attempt in (("t-1", "regex-log", 1), ("t-2", "regex-log", 2)):
        chain.add(
            rec.trial_open(
                trial_id=trial,
                task_id=task,
                attempt=attempt,
                set_id="terminal-bench-2",
                grading_mode="shared",
            )
        )
    chain.create("t-2", None)  # no answer: allocates nothing the manifest can name
    chain.create("t-2", SID_A)
    chain.add(
        rec.sandbox_bound(
            trial_id="t-2",
            sandbox_id=SID_A,
            role="agent",
            caller_kind="runner",
            session_sha256=HEX,
            image=IMAGE,
            plan_sha256=HEX,
        )
    )
    chain.result(claim("t-1", "platform_fault", None), posted=True)
    usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
    chain.chat("t-2", "l-1", "failed")
    chain.chat("t-2", "l-1", "completed", usage=usage)
    chain.chat("t-2", "l-2", "completed", usage={**usage, "prompt_tokens": 7})
    chain.chat("t-2", "l-3", "outcome_unknown", error_code="timeout")
    chain.chat(
        "t-2",
        "l-4",
        "failed",
        http_status=200,
        response=b"secret",
        withheld="secret_in_body",
        error_code="secret_in_body",
    )
    chain.result(claim("t-2", "completed", 1_000_000), posted=False)
    if deadline is not None:
        chain.add(
            rec.trial_open(
                trial_id="t-3",
                task_id="fix-code",
                attempt=1,
                set_id="terminal-bench-2",
                grading_mode="shared",
            )
        )
        chain.create("t-3", SID_B)
        chain.add(
            rec.sandbox_bound(
                trial_id="t-3",
                sandbox_id=SID_B,
                role="agent",
                caller_kind="runner",
                session_sha256=HEX,
                image=IMAGE,
                plan_sha256=HEX,
            )
        )
        chain.chat("t-3", "l-5", "missing")  # cut in flight: no outcome yet
        chain.add(
            rec.run_deadline(
                source=deadline,
                cut_ns=90_000_000_000_000,
                claim_sent_ns=1_000_000_000,
                signal_received_ns=89_999_000_000_000 if deadline == "api_signal" else None,
                in_flight=["t-3"],
            )
        )
    return chain


def build(chain: Chain, stop: mf.StopState | None = None, status: str = "failed", **kw) -> dict:
    return mf.build_manifest(
        spec=kw.pop("spec", run_spec()),
        runner=RUNNER,
        records=chain.records,
        bodies=kw.pop("bodies", {"count": 12, "bytes": 34_567}),
        chain_head=HEAD,
        stop=stop or mf.StopState(),
        status=status,
        finished_at=FINISHED,
    )


# ------------------------------------------------------------------- stopped and deadline


def test_no_record_no_cause_gives_no_stop_and_no_deadline() -> None:
    doc = build(run_chain(), status="completed")
    assert (doc["stopped"], doc["stopped_detail"], doc["deadline"]) == (None, None, None)


@pytest.mark.parametrize("source", ["runner_clock", "api_signal"])
def test_the_record_makes_stopped_deadline_with_its_source_and_elapsed(source) -> None:
    chain = run_chain(deadline=source)
    record = mf.deadline_record(chain.records)
    doc = build(chain)
    assert doc["stopped"] == "deadline" and doc["stopped_detail"] is None
    assert doc["deadline"] == {"source": source, "elapsed_seconds": record["elapsed_seconds"]}
    assert doc["deadline"]["elapsed_seconds"] == (90_000_000_000_000 - 1_000_000_000) // 10**9


def test_an_earlier_cause_moves_into_stopped_detail() -> None:
    """A result post failed, then the deadline record was appended: ``stopped`` is
    ``deadline`` and the earlier cause is the detail."""
    stop = mf.StopState()
    stop.stop("result_post_failed", TimeoutError("POST result: 504 <html>body</html>"))
    stop.stop("trial_fault", KeyError("later"))  # the first cause wins
    doc = build(run_chain(deadline="api_signal"), stop)
    assert doc["stopped"] == "deadline"
    assert doc["stopped_detail"] == "result_post_failed:TimeoutError"
    assert doc["deadline"]["source"] == "api_signal"
    plain = mf.StopState()
    plain.stop("trial_upsert_refused")
    assert build(run_chain(deadline="runner_clock"), plain)["stopped_detail"] == (
        "trial_upsert_refused"
    )


def test_without_the_record_the_cause_stands_and_deadline_is_null() -> None:
    stop = mf.StopState()
    stop.stop("trial_fault", KeyError("sk-secret-value in the message"))
    doc = build(run_chain(), stop)
    assert doc["stopped"] == "trial_fault" and doc["deadline"] is None
    assert doc["stopped_detail"] == "KeyError"  # the class name, never the message


@pytest.mark.parametrize("cause", ["deadline", "cancel_not_stopped", "stuck", ""])
def test_causes_outside_the_enum_are_refused(cause) -> None:
    """``deadline`` comes only from the record; ``cancel_not_stopped`` is dropped."""
    with pytest.raises(mf.ManifestError):
        mf.StopState().stop(cause)


def test_the_enum_equals_the_schema() -> None:
    schema = res.schema_document(res.RUN_MANIFEST_SCHEMA_ID)
    assert schema["properties"]["stopped"]["enum"] == [None, *mf.STOPPED]
    assert "cancel_not_stopped" not in mf.STOPPED
    state_enum = schema["properties"]["tasks"]["items"]["properties"]["attempts"]["items"]
    assert state_enum["properties"]["state"]["enum"] == list(mf.ATTEMPT_STATES)


@pytest.mark.parametrize("cause", ["model_attestation_failed", "model_attestation_unavailable"])
def test_a_tee_models_attestation_stops_are_causes(cause) -> None:
    """A Chutes TEE model run whose attestation passed no instance stops
    before any trial with one of these causes, in the enum the sandbox API's finish route reads."""
    state = mf.StopState()
    state.stop(cause)
    assert state.resolve(None) == (cause, None, None)
    assert cause in mf.CAUSES


def test_a_second_deadline_record_is_refused() -> None:
    chain = run_chain(deadline="runner_clock")
    chain.records.append(dict(chain.records[-1], seq=len(chain.records)))
    with pytest.raises(mf.ManifestError):
        build(chain)


def test_deadline_iff_stopped_deadline_iff_record_over_every_combination() -> None:
    for deadline in (None, "runner_clock", "api_signal"):
        for cause in (None, *mf.CAUSES):
            stop = mf.StopState()
            if cause is not None:
                stop.stop(cause, RuntimeError("x"))
            doc = build(run_chain(deadline=deadline), stop)
            has_record = mf.deadline_record(run_chain(deadline=deadline).records) is not None
            assert (doc["deadline"] is not None) == (doc["stopped"] == "deadline") == has_record


# ----------------------------------------------------------------- stopped_detail bound


def test_stopped_detail_is_at_most_256_characters() -> None:
    long_error = type("E" * 300, (Exception,), {})
    assert len(mf.exception_detail(long_error())) == 256
    stop = mf.StopState()
    stop.stop("trial_fault", long_error())
    assert len(build(run_chain(), stop)["stopped_detail"]) == 256
    stop = mf.StopState()
    stop.stop("result_post_failed", long_error())
    detail = build(run_chain(deadline="runner_clock"), stop)["stopped_detail"]
    assert len(detail) == 256 and detail.startswith("result_post_failed:EEE")


def test_a_class_name_outside_the_grammar_is_reduced_to_exception() -> None:
    odd = type("Bad Name", (Exception,), {})
    assert mf.exception_detail(odd()) == "Exception"


# ---------------------------------------------------------------- counts are the chain's


def test_counts_equal_the_chain() -> None:
    chain = run_chain(deadline="api_signal")
    doc = build(chain)
    calls = doc["model_calls"]
    assert calls == {
        "logical": 5,  # l-1 (two wire attempts), l-2, l-3, l-4, l-5
        "wire_attempts": 6,
        "completed": 2,  # l-1 (its second attempt) and l-2
        "failed": 3,  # l-3, l-4 and l-5: no wire attempt completed
        "unknown": 2,  # wire attempts: a timeout, and an accept cut in flight (no outcome)
        "withheld": 1,
        "prompt_tokens": 107,
        "completion_tokens": 40,
        "metadata_calls": 1,
    }
    assert calls["completed"] + calls["failed"] == calls["logical"]
    # The shared per-trial aggregate (J7's derivation) agrees on calls, failures and tokens.
    per_trial = [ss.model_calls_aggregate(chain.records, t) for t in ("t-1", "t-2", "t-3")]
    assert sum(a["calls"] for a in per_trial) == calls["logical"]
    assert sum(a["failed_calls"] for a in per_trial) == calls["failed"]
    assert sum(a["prompt_tokens"] for a in per_trial) == calls["prompt_tokens"]
    assert sum(a["completion_tokens"] for a in per_trial) == calls["completion_tokens"]
    accepts = [r for r in chain.records if r["op"] == "model_call" and r["stage"] == "accept"]
    assert len(accepts) == calls["wire_attempts"] + calls["metadata_calls"]


def test_attempts_are_listed_as_the_chain_records_them() -> None:
    doc = build(run_chain(deadline="runner_clock"))
    regex, fix = doc["tasks"]
    assert regex["task_id"] == "regex-log" and fix["task_id"] == "fix-code"
    first, second = regex["attempts"]
    assert first == {
        "trial_id": "t-1",
        "attempt": 1,
        "state": "finished",
        "result_sha256": hashlib.sha256(
            rec.canonical_body(claim("t-1", "platform_fault", None))
        ).hexdigest(),
        "class": "platform_fault",
        "reward_micros": None,
        "sandboxes": [],
    }
    # Finished once its trial_result is in the chain, whether or not the post succeeded.
    assert second["state"] == "finished" and second["class"] == "completed"
    assert second["reward_micros"] == 1_000_000
    assert second["sandboxes"] == [{"sandbox_id": SID_A, "role": "agent", "session_sha256": HEX}]
    (cut,) = fix["attempts"]
    assert cut["state"] == "running" and cut["result_sha256"] is None and cut["class"] is None
    assert cut["sandboxes"][0]["sandbox_id"] == SID_B


def test_sandboxes_are_the_trial_s_completed_creates_with_a_known_session() -> None:
    """A create without an answer allocates nothing listed; a sandbox never bound is listed
    with the session the runner read for it, and not at all without one; a recovered create
    naming the same sandbox is listed once; the role is the create's run binding."""
    chain = Chain()
    chain.create("t-1", None)
    chain.create("t-1", SID_A, role="grader")
    chain.create("t-1", SID_A, role="grader")  # the recovery's answer names the same TD
    chain.create("t-1", SID_B)
    assert mf.trial_sandboxes(chain.records) == {}
    other = "cd" * 32
    assert mf.trial_sandboxes(chain.records, {SID_A: other}) == {
        "t-1": [{"sandbox_id": SID_A, "role": "grader", "session_sha256": other}]
    }


def test_withheld_counts_a_models_lookup_s_withheld_response() -> None:
    chain = Chain()
    chain.add(
        rec.model_call_accept(
            call_id="c0001",
            purpose="models",
            logical_call_id="models",
            wire_attempt=1,
            trial_id=None,
            attempt=None,
            provider="chutes",
            url="https://llm.chutes.ai/v1/models",
            request=b"GET /v1/models",
            reserved_requests=0,
            reserved_tokens=0,
        )
    )
    chain.add(
        rec.model_call_outcome(
            call_id="c0001",
            status="failed",
            http_status=200,
            response=b"secret",
            tls_peer_spki_sha256=HEX,
            withheld="secret_in_body",
            error_code="secret_in_body",
        )
    )
    counts = mf.model_call_counts(chain.records)
    assert counts["withheld"] == 1 and counts["metadata_calls"] == 1
    assert counts["logical"] == counts["wire_attempts"] == counts["failed"] == 0


def test_a_never_started_task_is_listed_without_attempts() -> None:
    doc = build(run_chain(), status="completed")
    assert doc["tasks"][1] == {"task_id": "fix-code", "attempts": []}
    assert [t["task_id"] for t in doc["tasks"]] == [t["task_id"] for t in run_spec()["tasks"]]


def test_limits_come_from_the_record_and_the_spec() -> None:
    doc = build(run_chain())
    assert doc["limits"] == {
        "max_input_tokens": 262144,
        "max_output_tokens": 16384,
        "max_sandbox_members": 6,
    }
    oracle = run_spec("oracle", "harbor", "patch_transfer")
    chain = Chain()
    doc = build(chain, spec=oracle, status="completed")
    assert doc["limits"] == {
        "max_input_tokens": None,
        "max_output_tokens": None,
        "max_sandbox_members": 4,
    }
    assert doc["model_calls"]["wire_attempts"] == 0


def test_an_attempt_of_an_unlisted_task_is_refused() -> None:
    chain = Chain()
    chain.add(
        rec.trial_open(
            trial_id="t-9",
            task_id="not-in-spec",
            attempt=1,
            set_id="terminal-bench-2",
            grading_mode="shared",
        )
    )
    with pytest.raises(mf.ManifestError):
        build(chain)


# ---------------------------------------------------------- the signed form and its record


def test_the_manifest_validates_and_run_finish_commits_to_it() -> None:
    spec = run_spec()
    doc = build(run_chain(deadline="runner_clock"), spec=spec)
    res.validate_run_manifest(doc)
    assert doc["run_spec_sha256"] == ss.canonical_sha256(spec)
    assert doc["client_nonce"] == spec["client_nonce"]
    assert doc["chain_head"] == {"seq": HEAD.seq, "chain_sha256": HEAD.chain_sha256}
    assert doc["runner"] == RUNNER and doc["bodies"] == {"count": 12, "bytes": 34_567}
    kind, stage, data = mf.finish_record(doc)
    ss.validate_runner_record(rec.runner_record(kind, stage, data))
    assert data["manifest_sha256"] == ss.canonical_sha256(doc)
    assert data["status"] == "failed" and data["run_id"] == "run-1"


def test_a_bad_status_or_shape_is_refused() -> None:
    with pytest.raises(mf.ManifestError):
        build(run_chain(), status="running")
    with pytest.raises(jsonschema.ValidationError):
        build(run_chain(), bodies={"count": -1, "bytes": 0})


@pytest.mark.parametrize("nonce", ["stg5-t5-" + "0f" * 16, "0F" * 16, "0f" * 15, 7])
def test_a_refused_spec_whose_nonce_is_outside_the_contract_signs_a_null_nonce(nonce) -> None:
    """A spec whose ``client_nonce`` fails the schema is refused (``spec_mismatch``); its manifest
    carries a null nonce and validates, so the run ends with its signed manifest instead of an
    uncaught ``ValidationError``. The spec's digest still names the refused spec."""
    spec = run_spec()
    spec["client_nonce"] = nonce
    stop = mf.StopState()
    stop.stop("spec_mismatch", ValueError())
    doc = build(Chain(), stop, spec=spec)
    res.validate_run_manifest(doc)
    assert doc["client_nonce"] is None and doc["stopped"] == "spec_mismatch"
    assert doc["run_spec_sha256"] == ss.canonical_sha256(spec)


def test_a_nonce_outside_the_contract_is_refused_unless_the_spec_was() -> None:
    """Only a run the runner refused drops the nonce: any other cause (or none) with such a spec
    still fails validation, and a valid nonce is signed as the spec carries it."""
    spec = run_spec()
    spec["client_nonce"] = "stg5-t5"
    for stop in (None, mf.StopState(cause="budget")):
        with pytest.raises(jsonschema.ValidationError):
            build(Chain(), stop, spec=spec)
    spec["client_nonce"] = "0f" * 16
    stop = mf.StopState()
    stop.stop("spec_mismatch")
    assert build(Chain(), stop, spec=spec)["client_nonce"] == "0f" * 16


# ---------------------------------------------- the golden corpus: its manifests reproduced

CORPUS = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden"
CORPUS_RUNS = sorted(
    p.stem for p in CORPUS.glob("*.json") if json.loads(p.read_text())["view"].get("manifest")
)


def _context_window(view: dict, records: list[dict]) -> int | None:
    """The context window from the run's recorded ``models`` lookup (its stored body)."""
    accepts = {
        r["data"]["call_id"]: r["data"]
        for r in records
        if r["op"] == "model_call" and r["stage"] == "accept"
    }
    for record in records:
        data = record["data"]
        if record["op"] != "model_call" or record["stage"] != "outcome":
            continue
        if accepts[data["call_id"]]["purpose"] == "models" and data["status"] == "completed":
            body = base64.b64decode(view["bodies"][data["response_sha256"]])
            return ss.parse_context_length(body, view["spec"]["model"]["model"])
    return None


@pytest.mark.parametrize("name", CORPUS_RUNS)
def test_build_manifest_reproduces_the_corpus_manifest_from_its_chain(name: str) -> None:
    """Every golden run's manifest, rebuilt from its runner chain (the records before
    ``run_finish``), the spec, the sandboxes' sessions and the chain head: equal, and its
    canonical sha256 is the chain's ``run_finish.manifest_sha256``."""
    view = json.loads((CORPUS / f"{name}.json").read_text())["view"]
    golden = view["manifest"]
    entries = view["runner"]["records"]
    finish_at = next(i for i, e in enumerate(entries) if e["record"]["op"] == "run_finish")
    before = entries[:finish_at]
    records = [e["record"] for e in before if e["record"]["observer"] == "runner"]
    last = before[-1]
    head = {
        "seq": last["record"]["seq"],
        "chain_sha256": ss.record_link(last["record"], last["signature"]),
    }
    session = view["runner"]["session"]
    runner = {
        "sandbox_id": session["sandbox_id"],
        "session_sha256": ss.session_sha256(session),
        "image_digest": session["task_image"]["manifest_digest"],
        "build_record_sha256": session["task_image"]["build_record_sha256"],
    }
    stop = mf.StopState()
    if golden["stopped"] not in (None, "deadline"):
        stop.stop(golden["stopped"])
    window = None
    if view["spec"].get("model") and not any(r["op"] == "run_limits" for r in records):
        # The corpus states its constant window for a run without a lookup record.
        window = _context_window(view, records) or golden["limits"]["max_input_tokens"]
    sessions = {
        sid: ss.session_sha256(sb["session"])
        for sid, sb in view["sandboxes"].items()
        if sb.get("session")
    }
    doc = mf.build_manifest(
        spec=view["spec"],
        runner=runner,
        records=records,
        bodies=golden["bodies"],
        chain_head=head,
        stop=stop,
        status=golden["status"],
        finished_at=golden["finished_at"],
        sessions=sessions,
        max_input_tokens=window,
    )
    assert doc == golden
    assert ss.canonical_sha256(doc) == entries[finish_at]["record"]["data"]["manifest_sha256"]
