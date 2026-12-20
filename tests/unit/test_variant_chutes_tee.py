"""An OpenShell variant run of a Chutes TEE model, billed to the signed-in user's Chutes account.

* Its run spec v7 (the sandbox API's ``runner_td.variant_spec`` with ``billing`` after ``model``)
  passes the runner's checks: the schema (v7 takes the optional ``billing``), the variant's own
  (``variant.spec_problems``), the run limits, the budget recomputation, the set's agents and the
  shared module's billing form.
* The relay serves nothing before the model's instances are attested: a run whose attestation
  fails stops before the relay starts (no trial, no call to the model); the run that attests
  starts the relay afterwards (``test_runner_e2ee``'s variant run).
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any

import pytest
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner import td_main, variant
from chutes_sandboxes_runner.results import validate_run_spec

from chutes_sandboxes.credentials import HOLDER
from tests.fakes.e2ee import MODEL
from tests.unit.test_runner_e2ee import _stopped, e2ee_td, make_chutes
from tests.unit.test_td_main import (
    ISOLATED_RUN,
    _relay_material,
    _variant_runner,
    _variant_spec,
    make_run,
)

pytestmark = pytest.mark.anyio
BILLING = {"provider": "chutes", "account": "c1:" + "ab" * 32}


def _billed_tee_variant() -> tuple[dict[str, Any], dict[str, Any]]:
    spec, record = make_run("GT-01")
    spec["model"]["provider"] = "chutes"
    spec["model"]["model"] = MODEL
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V9
    spec["boundary"] = copy.deepcopy(ISOLATED_RUN)
    _variant_spec(spec)
    billed: dict[str, Any] = {}
    for key, value in spec.items():
        billed[key] = value
        if key == "model":
            billed["billing"] = dict(BILLING)
    return billed, record


async def test_a_billed_chutes_tee_variant_spec_passes_the_runners_checks() -> None:
    spec, record = _billed_tee_variant()
    assert spec["schema"] == ss.RUN_SPEC_SCHEMA_V7
    assert spec["model"]["provider"] == "chutes" and MODEL.endswith(ss.TEE_MODEL_SUFFIX)
    validate_run_spec(spec)
    assert variant.spec_problems(spec) == []
    assert td_main.run_limit_problems(spec) == []
    assert td_main.recompute_spec(spec, record) == []
    assert td_main.agent_problems(spec) == []
    assert ss.billing_ok(spec["billing"], spec)
    # The same spec without billing (an unbilled form) is taken too; a billing of another provider
    # is not the shared module's form.
    unbilled = {key: value for key, value in spec.items() if key != "billing"}
    validate_run_spec(unbilled)
    assert not ss.billing_ok({"provider": "openrouter", "account": BILLING["account"]}, spec)


async def test_a_tee_variant_run_whose_attestation_fails_never_starts_its_relay(
    tmp_path, monkeypatch
) -> None:
    started: list = []

    async def spy(**kwargs):
        started.append(kwargs)
        raise AssertionError("the relay started before the model was attested")

    monkeypatch.setattr(variant, "start_relay", spy)
    chutes = make_chutes()
    chutes.nras_changes.update({"*": {"overall": {"x-nvidia-overall-att-result": False}}})
    root, material = _relay_material()
    td = await e2ee_td(
        tmp_path, chutes, spec_edit=_variant_spec, session_edit=_variant_runner(root)
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    try:
        await asyncio.wait_for(td.start(), 60)
        assert td.spec["schema"] == ss.RUN_SPEC_SCHEMA_V7
        _stopped(td, "model_attestation_failed")
        assert started == [] and not chutes.invoked
    finally:
        # The runner holds the run credential process-wide; no later test may read it.
        HOLDER.clear()


async def test_a_variant_run_whose_own_list_says_not_tee_stops_before_any_trial(
    tmp_path, monkeypatch
) -> None:
    """The API admitted the variant run's Chutes model (on its id or the catalog), but the TD's own
    recorded model list does not mark it TEE (no ``-TEE`` suffix, ``confidential_compute``
    false): the relay could only refuse every call, so the run stops
    ``model_attestation_unavailable`` with ``stopped_detail`` ``VariantModelNotTee`` before any
    trial; the relay never starts and nothing calls the model."""
    started: list = []

    async def spy(**kwargs):
        started.append(kwargs)
        raise AssertionError("the relay started for a model the TD's list does not mark TEE")

    monkeypatch.setattr(variant, "start_relay", spy)
    plain = "chutesai/Fixture-Model"
    chutes = make_chutes(model=plain, confidential=False)
    root, material = _relay_material()
    td = await e2ee_td(
        tmp_path,
        chutes,
        model=plain,
        spec_edit=_variant_spec,
        session_edit=_variant_runner(root),
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    try:
        await asyncio.wait_for(td.start(), 60)
        assert td.spec["model"]["model"] == plain
        _stopped(td, "model_attestation_unavailable")
        assert td.finish_body()["manifest"]["stopped_detail"] == "VariantModelNotTee"
        assert started == [] and not chutes.invoked
    finally:
        HOLDER.clear()
