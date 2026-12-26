"""The runner TD on VM image 1.6.0's bound evidence form (``e2ee.evidence``, "The two forms"),
end to end through the fake Chutes API (``tests.fakes.chutes_e2ee_api``, ``bound=True``):

- a bound instance passes I1-I7, NVIDIA is asked under n (the key binding, not
  REPORTDATA[0:32]), the ``gpu_verdict`` accept names n, and J13 (the shared module's
  ``_ModelAttestation``) recomputes every check as passed;
- an instance refused for its form (a 1.5.0 row, NVSwitch evidence naming switches, no workload, a
  mixed body) stops the run with ``model_attestation_failed``, its verdict detail naming the code;
- every record each of these runs writes passes the shared module's record checks: sandboxd's
  intake (``intake_line``) and the full runner-record rules (``validate_runner_record``). With
  ``CHUTES_SANDBOXES_SERVED_SHARED_MODULE`` naming a file, that file is the module the records are
  checked with (the copy the served member images carry), else this package's copy.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
from types import ModuleType

import pytest
from chutes_sandboxes_runner import sandbox_session as ss

from chutes_sandboxes.e2ee import evidence as e2ee_evidence
from chutes_sandboxes.e2ee import nonce as e2ee_nonce
from tests.fakes import e2ee as e2ee_fakes
from tests.fakes.e2ee import CHUTE, measurement_row
from tests.unit.test_runner_e2ee import (
    IDS,
    _stopped,
    accepts,
    body,
    e2ee_td,
    j13,
    make_chutes,
    of,
    outcomes,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
SERVED_MODULE_ENV = "CHUTES_SANDBOXES_SERVED_SHARED_MODULE"


def _validator() -> ModuleType:
    path = os.environ.get(SERVED_MODULE_ENV)
    if not path:
        return ss
    name = "served_sandbox_session"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def _intake(td) -> int:
    """Every record of the run through the module's intake and full runner-record rules, in
    chain order; the number checked."""
    module = _validator()
    session = td.sink.handover_doc["session"]
    order = module.RunnerOrder()
    kinds = module.runner_kind_stages(session)
    first = td.records[0]["seq"]
    for offset, record in enumerate(td.records):
        line = module.canonical(
            {"op": "append", "kind": record["op"], "stage": record["stage"], "data": record["data"]}
        )
        module.intake_line(order, line, first + offset, kinds=kinds)
        module.validate_runner_record(record)
    return len(td.records)


def _bound_chutes(**kw):
    chutes = make_chutes(bound=True, **kw)
    chutes.rows = [measurement_row(chutes.instances[0], version=e2ee_fakes.BOUND_VERSION)]
    return chutes


async def test_a_bound_instance_is_attested_under_n_and_j13_agrees(tmp_path, monkeypatch) -> None:
    chutes = _bound_chutes()
    td = await e2ee_td(tmp_path, chutes, calls=2)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    (evidence,) = of(td, "evidence")
    done = outcomes(td)
    (verdict,) = done[evidence["call_id"]]["e2ee"]["instances"]
    assert tuple(verdict) == ss.INSTANCE_VERDICT_KEYS
    assert verdict["verdict"] == "pass" and set(verdict["checks"].values()) == {"pass"}
    assert verdict["measurement"]["version"] == e2ee_fakes.BOUND_VERSION
    assert verdict["gpu"]["switch_evidence"] == "absent"
    # NVIDIA was asked under n, and the gpu_verdict accept names it.
    nonce = evidence["e2ee"]["nonce"]
    inst = chutes.instances[0]
    n = e2ee_nonce.key_binding(nonce, inst.e2e_pubkey).hex()
    (gpu,) = of(td, "gpu_verdict")
    assert gpu["e2ee"]["nonce"] == n
    assert json.loads(body(td, gpu["request_sha256"]))["nonce"] == n
    answer = json.loads(body(td, done[evidence["call_id"]]["response_sha256"]))
    (entry,) = answer["evidence"]
    quote = e2ee_evidence.parse_tdx_quote(__import__("base64").b64decode(entry["quote"]))
    assert quote.report_data[:32].hex() != n
    assert entry["workload"]["chute_id"] == CHUTE
    # Both chat calls went to the instance, under its key.
    chats = of(td, "chat")
    assert len(chats) == 2 and {c["e2ee"]["instance_id"] for c in chats} == {IDS[0]}
    # J13 recomputes every check as passed.
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass", found
    (instance,) = found["instances"]
    assert {k: v["result"] for k, v in instance["recheck"].items()} == dict.fromkeys(
        ("I1", "I2", "I4", "I5", "I6", "I7", "collateral"), "pass"
    ), instance["recheck"]
    assert "VM image 1.6.0 form" in instance["recheck"]["I4"]["detail"]
    assert _intake(td) == len(td.records)


@pytest.mark.parametrize(
    "edit, failing, code",
    [
        (
            lambda c: setattr(c, "rows", [measurement_row(c.instances[0], version="1.5.0")]),
            "I6",
            e2ee_evidence.FORM_MISMATCH,
        ),
        (
            lambda c: c.bound_changes.update(
                switch_text=json.dumps([{"evidence": "AA==", "certificate": "c"}])
            ),
            "I7",
            "nvswitch_unappraised",
        ),
        (
            lambda c: c.bound_changes.update(
                signed_changes={"workload": None}, outer_changes={"workload": None}
            ),
            "I4",
            e2ee_evidence.WORKLOAD_MISSING,
        ),
        (
            lambda c: c.bound_changes.update(signed_changes={"nvtrust_evidence": "[]"}),
            "I4",
            e2ee_evidence.FORM_MIXED,
        ),
    ],
    ids=["row-1.5.0", "switches", "no-workload", "mixed"],
)
async def test_an_instance_refused_for_its_form_stops_the_run(
    tmp_path, edit, failing, code
) -> None:
    chutes = _bound_chutes()
    edit(chutes)
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_failed")
    (evidence,) = of(td, "evidence")
    (verdict,) = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == "fail" and verdict["checks"][failing] == "fail"
    assert code in verdict["detail"], verdict["detail"]
    assert len(verdict["detail"]) <= ss.MAX_VERDICT_DETAIL
    assert not chutes.invoked
    assert _intake(td) == len(td.records)


async def test_an_unbound_run_asks_nvidia_under_reportdata(tmp_path) -> None:
    """The earlier form: NVIDIA asked under REPORTDATA[0:32]."""
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    (evidence,) = of(td, "evidence")
    answer = json.loads(body(td, outcomes(td)[evidence["call_id"]]["response_sha256"]))
    (entry,) = answer["evidence"]
    quote = e2ee_evidence.parse_tdx_quote(__import__("base64").b64decode(entry["quote"]))
    (gpu,) = of(td, "gpu_verdict")
    assert gpu["e2ee"]["nonce"] == quote.report_data[:32].hex()
    assert all(a["purpose"] != "chat" or a["e2ee"]["instance_id"] == IDS[0] for a in accepts(td))
    assert _intake(td) == len(td.records)
