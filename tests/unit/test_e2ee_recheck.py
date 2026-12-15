"""R7's recomputation (``chutes_sandboxes.e2ee.recheck``) on hand-made runner records: when it
applies and why not, and the run-level findings, without the verify extra. The whole path over a
signed export, every instance check included, is ``test_verify_e2ee.py``'s (with the extra)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import recheck
from chutes_sandboxes.e2ee.listing import model_entry
from tests.fakes import e2ee as fake

MODEL = {"provider": "chutes", "model": fake.MODEL}
SESSION = hashlib.sha256(b"a runner session").hexdigest()


class Run:
    """Runner records and the bodies they name, written in order."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.bodies: dict[str, bytes] = {}
        self.calls = 0

    def _record(self, op: str, stage: str, data: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.records)
        record = {
            "observer": "runner",
            "op": op,
            "stage": stage,
            "seq": seq,
            "wall_time": f"2026-11-08T12:00:{seq:02d}.000000Z",
            "data": data,
        }
        self.records.append(record)
        return record

    def body(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        self.bodies[digest] = data
        return digest

    def call(
        self,
        purpose: str,
        response: bytes | None,
        *,
        url: str = "https://llm.chutes.ai/v1/models",
        trial_id: str | None = None,
        e2ee: dict[str, Any] | None = None,
        store: bool = True,
    ) -> str:
        self.calls += 1
        call_id = f"c{self.calls:04d}"
        data = {"call_id": call_id, "purpose": purpose, "url": url, "trial_id": trial_id}
        if e2ee is not None:
            data["e2ee"] = e2ee
        self._record("model_call", "accept", data)
        if response is not None:
            digest = self.body(response) if store else hashlib.sha256(response).hexdigest()
            self._record(
                "model_call",
                "outcome",
                {
                    "call_id": call_id,
                    "status": "completed",
                    "http_status": 200,
                    "response_sha256": digest,
                    "response_bytes": len(response),
                },
            )
        return call_id

    def event(self, op: str, data: dict[str, Any]) -> None:
        self._record(op, "event", data)

    def check(self, model: Any = MODEL) -> recheck.Recheck:
        return recheck.recheck_run(
            self.records, self.bodies.get, model=model, session_sha256=SESSION
        )


def test_an_oracle_run_and_an_openrouter_run_make_no_attested_call() -> None:
    oracle = Run().check(model=None)
    assert (oracle.result, oracle.applies) == ("not_applicable", False)
    assert "an oracle run" in oracle.reason
    openrouter = Run().check(model={"provider": "openrouter", "model": "x/y"})
    assert openrouter.result == "not_applicable"
    assert openrouter.reason == "the run's model is an openrouter model: its calls are not attested"


def test_without_a_models_answer_a_run_that_called_the_model_fails() -> None:
    quiet = Run()
    assert quiet.check().result == "not_applicable"
    chatty = Run()
    chatty.call("chat", None, url=ss.E2EE_INVOKE_URL, trial_id="t1")
    found = chatty.check()
    assert found.result == "fail" and "no completed models call" in found.reason
    opened = Run()
    opened.event("trial_open", {"trial_id": "t1"})
    assert opened.check().result == "fail"


def test_a_models_answer_the_export_lacks_is_unverifiable() -> None:
    run = Run()
    run.call("models", fake.model_list_body(), store=False)
    found = run.check()
    assert found.result == "unverifiable" and "models answer's bytes" in found.reason


def test_a_list_that_does_not_decide_fails_a_run_that_called_the_model() -> None:
    run = Run()
    run.call("models", fake.model_list_body(confidential=False))  # a -TEE id marked not TEE
    assert run.check().result == "not_applicable"
    run.call("chat", None, url=ss.E2EE_INVOKE_URL, trial_id="t1")
    found = run.check()
    assert found.result == "fail" and "does not decide the model" in found.reason


def test_a_model_the_list_does_not_mark_tee_is_not_attested() -> None:
    run = Run()
    run.call("models", fake.model_list_body(model="other/plain", confidential=None))
    found = run.check(model={"provider": "chutes", "model": "other/plain"})
    assert (found.result, found.required) == ("not_applicable", False)
    assert "does not mark TEE: its calls are not attested" in found.reason
    run.call("measurements", b"[]", url=ss.MEASUREMENTS_URL)
    stray = run.check(model={"provider": "chutes", "model": "other/plain"})
    assert (
        stray.result == "fail" and "for a model the recorded list does not mark TEE" in stray.reason
    )


def test_a_tee_run_that_made_no_model_call_is_not_applicable() -> None:
    run = Run()
    run.call("models", fake.model_list_body())
    found = run.check()
    assert (found.result, found.required) == ("not_applicable", True)
    assert "the run made no model call" in found.reason


def test_a_tee_run_that_called_the_model_needs_its_measurement_list() -> None:
    run = Run()
    run.call("models", fake.model_list_body())
    run.event("run_limits", {"max_input_tokens": 1})
    run.call("chat", b"{}", url="https://llm.chutes.ai/v1/chat/completions", trial_id="t1")
    found = run.check()
    assert found.result == "fail"
    assert "run_limits names no model attestation for a model that needs it" in found.failing()
    assert "chat call c0002: a chat call went on the plaintext route in a TEE model run" in (
        found.failing()
    )
    listed = Run()
    listed.call("models", fake.model_list_body())
    measured = listed.call("measurements", fake.measurements_body(), url=ss.MEASUREMENTS_URL)
    listed.event(
        "run_limits",
        {
            "model_attestation": {
                "required": True,
                "measurements_call_id": measured,
                "measurements_sha256": "0" * 64,
                "measurements_bytes": 1,
            }
        },
    )
    listed.call("chat", None, url=ss.E2EE_INVOKE_URL, trial_id="t1", e2ee={"chute_id": fake.CHUTE})
    found = listed.check()
    assert "run_limits names another list than its call's answer" in found.failing()
    assert found.measurements is not None and found.measurements["rows"] == 1
    assert found.measurements["via"] == "direct"
    # The chat names no instance the runner passed.
    assert found.chats[0].detail == (
        "encrypted to an instance the runner VM did not pass before the call"
    )
    assert found.to_json()["result"] == "fail"


def test_a_session_that_gives_no_nonce_fails_the_attested_run() -> None:
    run = Run()
    run.call("models", fake.model_list_body())
    run.call("chat", None, url=ss.E2EE_INVOKE_URL, trial_id="t1", e2ee={"chute_id": fake.CHUTE})
    found = recheck.recheck_run(run.records, run.bodies.get, model=MODEL, session_sha256=None)
    assert "the runner session gives no evidence nonce" in found.failing()


def test_a_chat_call_before_its_instances_verdict_fails() -> None:
    """A chat call is checked against the instance verdicts recorded before it: the same
    instance passed only later (or under another evidence call) does not cover it."""
    run = Run()
    run.call("models", fake.model_list_body())
    inst = fake.Instance()
    key = hashlib.sha256(inst.public_key).hexdigest()
    e2ee = {
        "chute_id": fake.CHUTE,
        "instance_id": inst.instance_id,
        "e2e_pubkey_sha256": key,
        "evidence_call_id": "c9999",
    }
    run.call("chat", None, url=ss.E2EE_INVOKE_URL, trial_id="t1", e2ee=e2ee)
    calls = recheck._Calls(run.records)
    (accept,) = calls.of("chat")
    entry = model_entry(fake.model_list_body(), fake.MODEL)

    def passed(seq: int) -> recheck.InstanceRecheck:
        return recheck.InstanceRecheck(
            instance_id=inst.instance_id,
            evidence_call_id="c9999",
            seq=seq,
            e2e_pubkey_sha256=key,
            result="pass",
        )

    later = {("c9999", inst.instance_id): passed(accept["seq"] + 5)}
    found = recheck._chat(calls, run.bodies.get, entry, accept, later)
    assert (found.result, found.detail) == (
        "fail",
        "encrypted to an instance the runner VM did not pass before the call",
    )
    earlier = {("c9999", inst.instance_id): passed(accept["seq"] - 1)}
    found = recheck._chat(calls, run.bodies.get, entry, accept, earlier)
    assert found.result == "pass" and found.detail.endswith("no reply (None)")
    open_ = {("c9999", inst.instance_id): passed(accept["seq"] - 1)}
    open_[("c9999", inst.instance_id)].result = "unproven"
    found = recheck._chat(calls, run.bodies.get, entry, accept, open_)
    assert found.result == "unproven"


def test_online_measurements_names_each_matched_row_against_todays_list() -> None:
    inst = fake.Instance()
    row = fake.measurement_row(inst, name="8xh200 [x]")
    from chutes_sandboxes.e2ee.measurements import parse_measurements

    parsed = parse_measurements(fake.measurements_body(row), via="direct")
    item = recheck.InstanceRecheck(
        instance_id="i", evidence_call_id="c", seq=1, e2e_pubkey_sha256=None, row=parsed.rows[0]
    )
    run = recheck.Recheck(result="pass", reason="", instances=[item, item])
    still = recheck.online_measurements(fake.measurements_body(row), run)
    assert [r["status"] for r in still] == ["still published"]  # one line per row
    renamed = dict(row, name="renamed", version="9")
    found = recheck.online_measurements(fake.measurements_body(renamed), run)
    assert found[0]["status"] == "still published" and found[0]["today"][0]["name"] == "renamed"
    other = fake.measurement_row(fake.Instance(mrtd="C1" * 48), name="other")
    gone = recheck.online_measurements(fake.measurements_body(other), run)
    assert gone[0]["status"] == "no longer published (may be retired)"
    assert gone[0]["list_sha256"] == hashlib.sha256(fake.measurements_body(other)).hexdigest()


def test_online_gpu_needs_the_recorded_request() -> None:
    item = recheck.InstanceRecheck(
        instance_id="i", evidence_call_id="c", seq=1, e2e_pubkey_sha256=None
    )
    assert recheck.online_gpu(item, status=200, answer=b"", keys=None, now=0) is None


def test_the_recheck_reports_as_json() -> None:
    found = recheck.Recheck(result="not_applicable", reason="why")
    assert found.to_json() == {
        "result": "not_applicable",
        "reason": "why",
        "model": None,
        "chute_id": None,
        "required": None,
        "measurements": None,
        "instances": [],
        "chats": [],
        "failing": [],
        "unproven": [],
    }
    assert json.dumps(found.to_json())
