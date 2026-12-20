"""Installed-CLI root mode on the client's side: ``run.agent_mode`` on a run request and a batch's
run settings (``with_run_limits``, ``start_run``, ``estimate_batch``, ``create_batch``, the batch
commands' ``--agent-mode``), the API's 422 ``agent_mode_scope``, run spec v6's ``agent_mode`` and
the verify report's mark of the mode."""

from __future__ import annotations

import copy
import json
from typing import Any

import jsonschema
import pytest
from chutes_sandboxes_runner.results import validate_run_spec

from chutes_sandboxes import batch, errors, verify
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.client import (
    AGENT_MODES,
    INSTALLED_CLI_ROOT,
    KNOWN_CODES,
    SandboxClient,
    with_run_limits,
)
from tests.conftest import REPO_ROOT
from tests.fakes import root_mode_run as rm
from tests.unit.test_run_limits import _model_run, _v6


def test_the_agent_mode_names_are_the_shared_modules() -> None:
    assert INSTALLED_CLI_ROOT == ss.INSTALLED_CLI_ROOT == "installed_cli_root"
    assert AGENT_MODES == ss.AGENT_MODES
    assert ss.ROOT_MODE_AGENTS == ("claude-code",)


def test_the_client_sets_agent_mode_only_when_given() -> None:
    body = {"set_id": "s", "tasks": ["t"]}
    assert with_run_limits(body) == body
    assert with_run_limits(body, card_mode=True, agent_mode=INSTALLED_CLI_ROOT) == {
        **body,
        "card_mode": True,
        "agent_mode": "installed_cli_root",
    }
    for bad in ("installed_cli", "", "root"):
        with pytest.raises(ValueError):
            with_run_limits(body, agent_mode=bad)
    request = {"selection": {"set_id": "s"}, "run": {"agent": "claude-code"}}
    assert batch.with_run_limits(request) == request
    assert batch.with_run_limits(request, card_mode=True, agent_mode=INSTALLED_CLI_ROOT)["run"] == {
        "agent": "claude-code",
        "card_mode": True,
        "agent_mode": "installed_cli_root",
    }
    assert request == {"selection": {"set_id": "s"}, "run": {"agent": "claude-code"}}


@pytest.mark.anyio
async def test_start_run_and_the_batch_calls_send_agent_mode() -> None:
    sent: list[tuple[str, str, dict[str, Any]]] = []

    class Response:
        status_code = 200
        headers: dict[str, str] = {}

        def json(self) -> dict[str, Any]:
            return {}

    class Client:
        async def request(self, method, path, *, json=None, idempotency_key=None):
            sent.append((method, path, json))
            return Response()

    client = Client()
    await SandboxClient.start_run(
        client,  # type: ignore[arg-type]
        {"set_id": "s", "tasks": ["t"], "agent": "claude-code"},
        idempotency_key="k",
        card_mode=True,
        agent_mode=INSTALLED_CLI_ROOT,
    )
    await batch.estimate_batch(client, {"run": {}}, card_mode=True, agent_mode=INSTALLED_CLI_ROOT)
    await batch.create_batch(
        client, {"run": {}}, idempotency_key="k", card_mode=True, agent_mode=INSTALLED_CLI_ROOT
    )
    assert sent[0][2] == {
        "set_id": "s",
        "tasks": ["t"],
        "agent": "claude-code",
        "card_mode": True,
        "agent_mode": "installed_cli_root",
    }
    for _method, _path, body in sent[1:]:
        assert body["run"] == {"card_mode": True, "agent_mode": "installed_cli_root"}


def test_the_batch_commands_take_agent_mode(tmp_path, monkeypatch, capsys) -> None:
    parser = batch._parser()
    args = parser.parse_args(
        ["estimate", "b.json", "--card-mode", "--agent-mode", "installed_cli_root"]
    )
    assert (args.agent_mode, args.card_mode) == ("installed_cli_root", True)
    assert parser.parse_args(["create", "b.json"]).agent_mode is None
    with pytest.raises(SystemExit):
        parser.parse_args(["estimate", "b.json", "--agent-mode", "installed_cli"])
    capsys.readouterr()


def _published(code: str) -> dict[str, Any]:
    codes = json.loads((REPO_ROOT / "tests/fixtures/api/error-codes.json").read_text())["codes"]
    (row,) = [c for c in codes if c["error_code"] == code]
    return row


def test_the_apis_scope_refusal_is_a_known_code_with_the_apis_reasons_and_fields() -> None:
    row = _published("agent_mode_scope")
    assert (row["http_status"], row["retryable"]) == (422, False)
    assert errors.AGENT_MODE_SCOPE == "agent_mode_scope" in KNOWN_CODES
    assert errors.AGENT_MODE_SCOPE_STATUS == 422
    # Each reason the client names is the API's, with the field the API names for it.
    for reason, (field, message) in errors.AGENT_MODE_SCOPE_REASONS.items():
        assert message.startswith(("Installed-CLI root mode", "The run's agent network"))
        assert reason in row["meaning"] and f"(field {field}" in row["meaning"], reason
    assert errors.AGENT_MODE_SCOPE_REASONS["task_no_cli_image"] == (
        "set_id",
        "Installed-CLI root mode needs each task's image that holds the agent CLI",
    )
    assert errors.AGENT_MODE_SCOPE_REASONS["grading_not_relay"] == (
        "set_id",
        "Installed-CLI root mode runs sets graded in the trial's own grader VM "
        "(shared or patch transfer) only",
    )
    assert errors.agent_mode_scope_field("task_no_cli_image", batch=True) == "selection"
    assert errors.agent_mode_scope_field("grading_not_relay", batch=True) == "selection"
    assert "a batch's field is run.<field>, its set's selection" in row["meaning"]
    assert errors.agent_mode_scope_field("card_mode_required") == "card_mode"
    assert errors.agent_mode_scope_field("card_mode_required", batch=True) == "run.card_mode"
    assert errors.agent_mode_scope_field("harness_not_harbor", batch=True) == "selection"
    assert errors.agent_mode_scope_field("other") is None
    details = {"field": "card_mode", "reason": "card_mode_required"}
    assert (
        errors.agent_mode_scope_message(details) == "Installed-CLI root mode needs card_mode true"
    )
    assert errors.agent_mode_scope_message({"reason": "other"}) is None
    assert errors.is_agent_mode_scope("agent_mode_scope", details)
    assert not errors.is_agent_mode_scope("agent_mode_scope", {"reason": "other"})
    assert not errors.is_agent_mode_scope("invalid_request")
    # The create's refusals of the runner's agent create.
    meaning = _published("invalid_request")["meaning"]
    for reason in errors.AGENT_MODE_CREATE_REASONS:
        assert f"reason {reason}" in meaning, reason


# ------------------------------------------------------------------ run spec v6


def _root_spec() -> dict[str, Any]:
    """A model run's run spec v6 (``test_run_limits``' form of GT-01's) in root mode: Claude Code,
    ``agent_mode``, card mode, isolated on TDX."""
    spec, _record = _model_run()
    out = _v6(spec)
    out.update(agent="claude-code", agent_mode="installed_cli_root", tee_type="tdx")
    out["limits"].update(card_mode=True, call_deadline_seconds=1_800)
    return out


def test_run_spec_v6_takes_a_root_mode_run() -> None:
    spec = _root_spec()
    validate_run_spec(spec)
    assert ss.spec_root_mode(spec) and ss.run_spec_v5_refusal(spec) is None
    # The evidence fixture's spec is a root-mode run spec v6 the shared rules take.
    fixture = rm.root_mode_run()["spec"]
    assert ss.spec_root_mode(fixture) and ss.run_spec_v5_refusal(fixture) is None


@pytest.mark.parametrize(
    "edit",
    [
        lambda s: s.pop("agent_mode"),
        lambda s: s.update(agent_mode="installed_cli"),
        lambda s: s.update(agent="terminus-2"),
        lambda s: s.update(agent="codex"),
        lambda s: s["set"].update(grading_mode="separate_verifier"),
        lambda s: s["limits"].pop("card_mode") and s["limits"].pop("call_deadline_seconds"),
        lambda s: s.update(tee_type="sev-snp", tee_requested="sev-snp"),
        lambda s: s.update(boundary={"mode": "shared_vm"}),
    ],
    ids=[
        "claude-code-without-the-mode",
        "another-mode",
        "the-mode-with-terminus-2",
        "codex",
        "separate-verifier",
        "no-card-mode",
        "sev-snp",
        "shared-vm",
    ],
)
def test_run_spec_v6_refuses_an_installed_cli_without_root_mode_and_the_mode_without_it(
    edit,
) -> None:
    spec = _root_spec()
    edit(spec)
    with pytest.raises(jsonschema.ValidationError):
        validate_run_spec(spec)


def test_a_root_mode_run_graded_by_a_separate_verifier_is_the_shared_modules_refusal() -> None:
    spec = copy.deepcopy(rm.root_mode_run()["spec"])  # patch transfer: its tasks' graders named
    assert ss.run_spec_v5_refusal(spec) is None
    spec["set"]["grading_mode"] = "separate_verifier"
    assert ss.run_spec_v5_refusal(spec) == "agent_mode_mismatch"


def test_the_other_emitted_shapes_take_no_agent_mode() -> None:
    for name in ("run-spec.v7.json", "run-spec.v8.json", "run-spec.v9.json"):
        schema = json.loads((REPO_ROOT / "src/chutes_sandboxes/schemas" / name).read_text())
        assert "agent_mode" not in schema["properties"]
        assert schema.get("additionalProperties") is False


# ------------------------------------------------------------------ the verify report


def test_the_verify_report_marks_the_runs_agent_mode() -> None:
    spec = rm.root_mode_run()["spec"]
    assert verify.run_agent_mode(spec) == "installed_cli_root"
    plain = copy.deepcopy(spec)
    del plain["agent_mode"]
    assert verify.run_agent_mode(plain) is None
    assert verify.run_agent_mode({"schema": "chutes.sandbox-run-spec.v7"}) is None
    assert "root mode" in verify.ROOT_MODE_RUN_TEXT


def test_a_root_mode_runs_tasks_pin_their_openshell_ready_image_as_the_agents() -> None:
    """R3 holds a root-mode run's agent pins to each signed entry's ``openshell_image`` (the
    ``openshell_ready`` build holding the CLI), as for the variant; a standard run's to ``image``."""

    def build(role: str, sha: str) -> dict[str, Any]:
        return {
            "kind": "build",
            "repository": f"sandbox/tasks/terminal-bench-2/t/{role}",
            "manifest_digest": "sha256:" + sha[0] * 64,
            "build_record_sha256": sha * 32,
        }

    entry = {
        "task_id": "t",
        "image": build("agent_ready", "aa"),
        "openshell_image": build("openshell_ready", "bb"),
        "grader_image": None,
    }
    root = rm.root_mode_run()["spec"]
    standard = {k: v for k, v in root.items() if k != "agent_mode"}
    for spec, pinned, other in (
        (root, entry["openshell_image"], entry["image"]),
        (standard, entry["image"], entry["openshell_image"]),
    ):
        spec = {**spec, "tasks": [{"task_id": "t", "images": {"agent": pinned, "grader": None}}]}
        assert verify._pins_signed_images(spec, entry)
        spec["tasks"][0]["images"]["agent"] = other
        assert not verify._pins_signed_images(spec, entry)
    assert verify.cli_image_run(root) and not verify.cli_image_run(standard)
