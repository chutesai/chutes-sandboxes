"""The signed seed-run fixtures (``tests/fixtures/seed_runs/``, ``tools/seed_runs.py`` over the
sandbox runtime's scenario builder) are exports of a run spec id producers emit, and each verifies
in this package's reader: ``evidence.conservative`` over the shared evaluation of the export's bytes
and the statements the fake export writer (``tests/fakes/bundle``) stores beside them gives ``pass``
with no failed rule, J12 included (their specs carry the requested and resolved TEE).

The runtime does not carry a reader check over these fixtures; this package does. Function-based
tests only."""

from __future__ import annotations

import copy

import pytest

from chutes_sandboxes import evidence
from chutes_sandboxes import sandbox_session as ss
from tests.fakes import bundle

SEED_RUNS = ("SR-01", "B1-01")


def _stored(view: dict) -> tuple[dict, dict]:
    """The export's statements as the fake export writer writes them: ``run/crosscheck.json``
    and ``bundle.json``'s completeness, trials and missing."""
    report = ss.crosscheck(view)
    flags = ss.evidence_flags(view)
    document = {
        "missing": flags["missing"],
        "completeness": {
            "execution_evidence_complete": flags["execution_evidence_complete"],
            "complete": flags["execution_evidence_complete"] and not flags["missing"],
        },
        "trials": flags["trials"],
    }
    return report, document


@pytest.mark.parametrize("fixture_id", SEED_RUNS)
def test_a_seed_run_export_is_an_emitted_spec_and_verifies_in_the_reader(fixture_id) -> None:
    view = bundle.load(fixture_id)
    assert view["spec"]["schema"] in ss.RUN_SPEC_SCHEMAS_EMITTED
    assert ss.run_spec_shape(view["spec"]) == ss.RUN_SPEC_SCHEMA_V2
    assert "session_start" in view["spec"]["phase_budgets"]
    checked = ss.check_run_bundle(copy.deepcopy(view))
    stored, document = _stored(view)
    report, _flags = evidence.conservative(checked, stored, document)
    failed = sorted(
        {(rule["id"], rule["trial_id"]) for rule in report["rules"] if rule["result"] == "fail"},
        key=str,
    )
    assert (report["state"], failed) == ("pass", [])
    assert [rule["result"] for rule in report["rules"] if rule["id"] == "J12"] == ["pass"]


@pytest.mark.parametrize("fixture_id", SEED_RUNS)
def test_a_seed_run_export_reads_through_the_bundle_reader(fixture_id) -> None:
    run = evidence.verify_export(evidence.read_export(bundle.export(bundle.load(fixture_id))))
    assert run.spec["schema"] in ss.RUN_SPEC_SCHEMAS_EMITTED
    assert run.run_checks_pass()
