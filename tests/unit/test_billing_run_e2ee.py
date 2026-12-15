"""A billed run of a Chutes TEE model whose token expires between polls. The real
``attest.ModelAttestation`` on the fake Chutes: the next call's instance listing is answered 401,
the renewal it asks brings a newer token, and the listing is made again once with it, so the call
goes on; a listing 401 with no newer token latches ``credential_expired``. Synthetic tokens only."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from chutes_sandboxes_runner import gate as gate_module

from tests.fakes.runner_td import trial_result
from tests.unit.test_billing_run import FakeRenewal
from tests.unit.test_runner_e2ee import (  # noqa: F401 (autouse fixtures)
    _fast_resends,
    _listing_rate_apart,
    e2ee_td,
    make_chutes,
    of,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (autouse)

pytestmark = pytest.mark.anyio

NEW = "synthetic-user-token-1-abcdefghij"


async def _second_call(tmp_path: Any, schedule: list[str | None]) -> tuple[list[Any], Any]:
    chutes = make_chutes(nonces_per_instance=1)
    seen: list[Any] = []

    async def runner(ctx: Any) -> dict[str, Any]:
        gate = ctx.gate
        run_gate = gate.e2ee.gate
        renewal = FakeRenewal(run_gate, schedule)
        run_gate.renewal = renewal
        gate.renewal = renewal
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        chutes.key = NEW  # the first token expired; Chutes takes the renewed one only
        try:
            await gate.chat([{"role": "user", "content": "two"}], max_tokens=64)
            seen.append(("ok", gate._key == NEW, gate.state.latch_note, renewal.asked))
        except gate_module.GateRefused as exc:
            seen.append(("refused", gate._key == NEW, gate.state.latch_note, str(exc)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    return seen, td


async def test_a_listing_401_with_a_renewal_lists_again_and_the_call_goes_on(tmp_path) -> None:
    seen, td = await _second_call(tmp_path, [NEW])
    assert seen == [("ok", True, None, 1)], seen
    calls = [r["data"] for r in td.records if r.get("op") == "model_call"]
    statuses = [d.get("http_status") for d in calls if "http_status" in d]
    assert 401 in statuses  # the expired token's listing, then the renewed one's


async def test_a_listing_401_without_a_newer_token_latches_credential_expired(tmp_path) -> None:
    seen, _ = await _second_call(tmp_path, [])
    assert seen and seen[0][0] == "refused" and seen[0][2] == gate_module.CREDENTIAL_EXPIRED
    assert "the model gate latched: credential_expired" in seen[0][3]
