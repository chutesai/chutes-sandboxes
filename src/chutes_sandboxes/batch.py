"""Batches of hosted runs (client 0.5.0): a whole benchmark, or any selection larger than one
run, as a queue of ordinary hosted runs on the sandbox API.

    python -m chutes_sandboxes.batch pin SET_ID                 # the catalog pin and the set's repos
    python -m chutes_sandboxes.batch resolve SELECTION.json     # the tasks a selection names (offline)
        [--task-list FILE] [--qa-pack DIR]                      # a QA set: the items, from your pack
    python -m chutes_sandboxes.batch estimate BODY.json         # what the batch would run and use
    python -m chutes_sandboxes.batch create BODY.json [--key KEY] [--confirm SHA256]
        [--agent-timeout SECONDS] [--card-mode]                 # estimate too: the run settings
    python -m chutes_sandboxes.batch status BATCH_ID
    python -m chutes_sandboxes.batch tasks BATCH_ID [--state S] [--cause C]
    python -m chutes_sandboxes.batch pause|resume BATCH_ID [--confirm SHA256]
    python -m chutes_sandboxes.batch stop BATCH_ID [--now]
    python -m chutes_sandboxes.batch fetch BATCH_ID DIR         # the manifest and every run's export
    python -m chutes_sandboxes.verify_batch DIR                 # verify what fetch wrote, offline

The API and the bearer are ``CHUTES_SANDBOX_URL`` and ``CHUTES_SANDBOX_TOKEN`` (else
``CHUTES_VMS_API_KEY``), as for every client call. A body is ``{selection, run, rerun_rule?, client_nonce?}`` (``docs/INTEGRATE.md``
section 16); the selection's ``catalog`` pin is ``pin``'s. A body that names no ``rerun_rule`` is
estimated and created under ``provider_rerun_v3`` (the API's default for
new batches; ``DEFAULT_RERUN_RULE``).
``create`` without ``--key`` makes a fresh idempotency key and prints it, so a lost reply can be
sent again under it.

``fetch`` writes ``DIR/manifest.json`` (``chutes.sandbox-batch-manifest.v1``) and
``DIR/runs/<index>-<run_id>.tar`` for every run the batch created, each run's export as ``GET
/v1/runs/{id}/evidence`` serves it. It resumes: an export already on disk whose sha256 is the
manifest's ``export_sha256`` is not fetched again; the API's ``evidence_building`` answer is waited
out by the client's retries, and so is the request rate limit, for up to 15 minutes. A download
that is not the size and sha256 the API states for the export is sent again, then fails, and
leaves no file (client 0.8.11). Each export goes to disk as it comes in, so its size takes no
memory, under a name of its own (``<index>-<run_id>.tar.<16 hex>.part``) until it is whole and the
manifest's: two fetches into one ``DIR`` never mix, and a failed one leaves the export there. For a run billed to a Chutes account (its spec's ``billing``; client
0.6.1) it also asks ``GET /v1/runs/{id}/billing-disclosure``, which answers the run's owner only,
and writes the answer beside the export, byte for byte, as ``<index>-<run_id>.tar.disclosure.json``
(``verify_batch`` and ``verify`` read it for R10); another reader's 404 writes nothing, and any other
answer is a warning that leaves the fetch going (that run then verifies as committed, not
disclosed). The export file is never altered: it always equals the manifest's ``export_sha256``.
The file names come from the manifest's ``index`` and ``run_id``: a manifest whose created run has
an index that is not a whole number from 0 to 999,999, or a run id that is not 1 to 128 letters,
digits, ``-`` and ``_`` starting with a letter or digit (``RUN_ID``), is refused before anything
is requested or written, so every name is one file inside ``DIR/runs`` (client 0.7.1).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import time
import uuid
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any

from chutes_sandboxes import batch_rules as br

ROUTE = "/v1/batches"
ACCOUNT_CLASS_HEADER = "X-Chutes-Sandbox-Account-Class"
MANIFEST_FILE = "manifest.json"
RUNS_DIR = "runs"
# The run ids and indices ``fetch`` puts in file names (client 0.7.1): the API's run ids are uuid4
# strings; no separator, dot or drive colon, so ``<index>-<run_id>.tar`` is one name in ``runs``.
RUN_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]{0,127}")
MAX_INDEX = 999_999  # verify_batch reads at most six index digits (``EXPORT_NAME``)
PROG = "python -m chutes_sandboxes.batch"
# The re-run rule of a batch body that names none (as the API's default):
# platform faults, runner losses and trials not scored for a model provider cause re-run up to 3
# times, a graded trial the provider slowed once (``batch_rules.rerun_decision``).
DEFAULT_RERUN_RULE = br.RERUN_THREE


def selection(set_id: str, pin: dict[str, Any], select: dict[str, Any]) -> dict[str, Any]:
    """A batch selection over ``pin`` (``{sequence, task_list_sha256}``, ``catalog_pin``'s),
    checked by the shared definition before any request."""
    return br.parse_selection(
        {"set_id": set_id, "catalog": dict(pin), "select": dict(select)}, require_seed=False
    )


async def catalog_pin(
    client: Any, *, environ: Mapping[str, str] | None = None, now: float | None = None
) -> tuple[dict[str, Any], bytes]:
    """The pin of the catalog the API serves (``{sequence, task_list_sha256}``) and its exact
    bytes, verified as ``catalog.served_catalog`` verifies ``GET /v1/sets``: the trust inputs
    from ``environ`` (by default the process environment), the statement over the raw bytes at
    ``now``, and the remembered sequence floor. Read afresh (never the per-process cache), so a
    selection pinned to it resolves here exactly as the API resolves it (``batch_rules.resolve``).
    Raises ``CatalogUnsigned`` as ``served_catalog`` does."""
    from chutes_sandboxes.catalog import CatalogUnsigned, remember_sequence
    from chutes_sandboxes.trust import catalog as trust_catalog

    try:
        trust = trust_catalog.catalog_trust(client.base_url, environ)
    except trust_catalog.StatementError as exc:
        raise CatalogUnsigned(str(exc)) from None
    raw = await client.sets_raw()
    envelope = await client.sets_statement()
    try:
        verified = trust_catalog.verify_statement(
            envelope,
            raw,
            key_pem=trust.key_pem,
            environment=trust.environment,
            audience=trust.audience,
            now=time.time() if now is None else now,
        )
    except trust_catalog.StatementError as exc:
        raise CatalogUnsigned(f"GET /v1/sets ({trust.key_source} key): {exc}") from None
    remember_sequence(trust.audience, verified.sequence, environ=environ)
    return {"sequence": verified.sequence, "task_list_sha256": hashlib.sha256(raw).hexdigest()}, raw


def _decoded(response: Any) -> Any:
    from chutes_sandboxes.client import _decoded as decode

    return decode(response)


def with_rerun_rule(body: Mapping[str, Any]) -> dict[str, Any]:
    """``body`` with ``rerun_rule`` set to ``DEFAULT_RERUN_RULE`` when it names none, so that
    the estimate and the create of one body name the same rule (a confirmation binds it)."""
    out = dict(body)
    out.setdefault("rerun_rule", DEFAULT_RERUN_RULE)
    return out


def with_run_limits(
    body: Mapping[str, Any],
    *,
    agent_timeout_seconds: int | None = None,
    card_mode: bool = False,
    agent_mode: str | None = None,
) -> dict[str, Any]:
    """``body`` with its ``run`` settings' ``agent_timeout_seconds``, ``card_mode`` and
    ``agent_mode`` set when given (``client.with_run_limits``: every run's agent timeout, 60 to
    14,400 s, card_mode, and installed-CLI root mode); the estimate folds the agent timeout into
    its split, ceilings and expected time. Nothing given: ``body`` as it is."""
    from chutes_sandboxes.client import with_run_limits as run_limits

    if agent_timeout_seconds is None and not card_mode and agent_mode is None:
        return dict(body)
    run = run_limits(
        body.get("run") or {},
        agent_timeout_seconds=agent_timeout_seconds,
        card_mode=card_mode,
        agent_mode=agent_mode,
    )
    return {**body, "run": run}


async def estimate_batch(
    client: Any,
    body: dict[str, Any],
    *,
    agent_timeout_seconds: int | None = None,
    card_mode: bool = False,
    agent_mode: str | None = None,
) -> dict[str, Any]:
    """``POST /v1/batches/estimate``: quantities only; nothing is created. A body that names no
    ``rerun_rule`` is estimated under ``DEFAULT_RERUN_RULE``; ``agent_timeout_seconds``,
    ``card_mode`` and ``agent_mode`` set the body's run settings (``with_run_limits``)."""
    body = with_run_limits(
        with_rerun_rule(body),
        agent_timeout_seconds=agent_timeout_seconds,
        card_mode=card_mode,
        agent_mode=agent_mode,
    )
    return _decoded(await client.request("POST", f"{ROUTE}/estimate", json=body))


async def create_batch(
    client: Any,
    body: dict[str, Any],
    *,
    idempotency_key: str,
    confirm: str | None = None,
    agent_timeout_seconds: int | None = None,
    card_mode: bool = False,
    agent_mode: str | None = None,
) -> dict[str, Any]:
    """``POST /v1/batches`` under ``idempotency_key`` (a keyed route: a lost reply is sent again
    under it and finds the same batch). ``confirm`` is the ``estimate_sha256`` of a current
    estimate of this body, needed above the confirmation threshold (409
    ``confirmation_required`` carries a fresh estimate in its details otherwise). A body that
    names no ``rerun_rule`` is created under ``DEFAULT_RERUN_RULE``; ``agent_timeout_seconds``,
    ``card_mode`` and ``agent_mode`` set the body's run settings (``with_run_limits``)."""
    body = with_run_limits(
        with_rerun_rule(body),
        agent_timeout_seconds=agent_timeout_seconds,
        card_mode=card_mode,
        agent_mode=agent_mode,
    )
    if confirm is not None:
        body = {**body, "confirm": {"estimate_sha256": confirm}}
    return _decoded(await client.request("POST", ROUTE, json=body, idempotency_key=idempotency_key))


async def batch_status(client: Any, batch_id: str) -> dict[str, Any]:
    """``GET /v1/batches/{id}``: progress, the score over the selection, metered use, why a
    paused batch starts no run."""
    return _decoded(await client.request("GET", f"{ROUTE}/{batch_id}"))


async def list_batches(client: Any, *, limit: int = 20, cursor: str | None = None) -> dict:
    params: dict[str, Any] = {"limit": limit}
    if cursor is not None:
        params["cursor"] = cursor
    return _decoded(await client.request("GET", ROUTE, params=params))


async def batch_tasks(
    client: Any,
    batch_id: str,
    *,
    state: str | None = None,
    cause: str | None = None,
    q: str | None = None,
    limit: int = 100,
) -> AsyncIterator[dict[str, Any]]:
    """Every per-task row, page by page (``GET /v1/batches/{id}/tasks``)."""
    cursor = None
    while True:
        params: dict[str, Any] = {"limit": limit}
        for name, value in (("cursor", cursor), ("state", state), ("cause", cause), ("q", q)):
            if value is not None:
                params[name] = value
        page = _decoded(await client.request("GET", f"{ROUTE}/{batch_id}/tasks", params=params))
        for row in page["tasks"]:
            yield row
        cursor = page.get("next_cursor")
        if not cursor:
            return


async def batch_manifest(client: Any, batch_id: str) -> dict[str, Any]:
    return _decoded(await client.request("GET", f"{ROUTE}/{batch_id}/manifest"))


async def pause_batch(client: Any, batch_id: str) -> dict[str, Any]:
    return _decoded(await client.request("POST", f"{ROUTE}/{batch_id}/pause"))


async def resume_batch(
    client: Any,
    batch_id: str,
    *,
    confirm: str | None = None,
    catalog: dict[str, Any] | None = None,
) -> dict:
    """Resume a paused batch. After ``over_estimate``, ``confirm`` names the guard's fresh
    estimate. After ``catalog_changed``, ``catalog`` is the catalog in force (``catalog_pin``'s
    pin), which the owner confirms the remaining runs move to (409 ``catalog_changed`` with the
    API's pin otherwise)."""
    body: dict[str, Any] = {}
    if confirm is not None:
        body["confirm"] = {"estimate_sha256": confirm}
    if catalog is not None:
        body["catalog"] = dict(catalog)
    return _decoded(await client.request("POST", f"{ROUTE}/{batch_id}/resume", json=body))


async def stop_batch(client: Any, batch_id: str, *, mode: str = "drain") -> dict[str, Any]:
    """``drain`` (no new run; running runs finish) or ``now`` (running runs cancelled)."""
    if mode not in ("drain", "now"):
        raise ValueError("mode is drain or now")
    return _decoded(await client.request("POST", f"{ROUTE}/{batch_id}/stop", json={"mode": mode}))


async def put_model_key(client: Any, batch_id: str, model_key: str) -> dict[str, Any]:
    """An OpenRouter batch's key after a sandbox-api restart (held in memory only there)."""
    return _decoded(
        await client.request("PUT", f"{ROUTE}/{batch_id}/model-key", json={"model_key": model_key})
    )


def resolve_selection(selection: Any, raw: bytes, qa_pack: Path | None = None) -> list[str]:
    """The task ids a selection names from the task list's exact bytes (``batch_rules.resolve``);
    for a QA set (shared module revision 6) its configuration's item ids, in the index order of your
    own pack (``qa_pack``, the configuration the signed catalog pins: its ``pack_sha256`` and
    ``index_sha256``), by ``batch_rules.resolve_items``. A QA set without a pack is refused."""
    from chutes_sandboxes.qa.pack import load_pack

    entry = next(
        (
            item
            for item in json.loads(raw).get("sets") or []
            if isinstance(item, dict) and item.get("set_id") == (selection or {}).get("set_id")
        ),
        None,
    )
    if entry is None or entry.get("harness") != "qa":
        return br.resolve(selection, raw)
    if qa_pack is None:
        raise ValueError("a QA set's selection names item ids: give --qa-pack DIR, your pack")
    header = json.loads((qa_pack / "pack.json").read_bytes())
    configs = {c.get("id"): c for c in (entry.get("qa") or {}).get("configs") or []}
    config = configs.get(header.get("config_id"))
    if not isinstance(config, Mapping):
        raise ValueError(f"the set has no configuration {header.get('config_id')!r}")
    if not all(isinstance(config.get(name), str) for name in ("pack_sha256", "index_sha256")):
        raise ValueError(f"the task list pins no pack and index for {header.get('config_id')!r}")
    pack = load_pack(
        qa_pack,
        expected_pack_sha256=config.get("pack_sha256"),
        expected_index_sha256=config.get("index_sha256"),
    )
    return br.resolve_items(selection, raw, pack.item_ids)


def export_name(index: int, run_id: str) -> str:
    return f"{index:04d}-{run_id}.tar"


def export_path(runs: Path, child: Mapping[str, Any]) -> Path:
    """``runs/<index>-<run_id>.tar`` for a manifest child the batch created; ``ValueError`` when
    its index or run id could not make one file name inside ``runs`` (module docstring)."""
    index, run_id = child.get("index"), child.get("run_id")
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index <= MAX_INDEX:
        raise ValueError(f"the manifest names a run at index {index!r:.40}, not 0 to {MAX_INDEX:,}")
    if not isinstance(run_id, str) or RUN_ID.fullmatch(run_id) is None:
        raise ValueError(f"the manifest's run {index} has no valid run id: {run_id!r:.80}")
    path = runs / export_name(index, run_id)
    # As Windows reads it too: ``..`` collapsed before the open.
    if Path(os.path.normpath(path)).parent != Path(os.path.normpath(runs)):
        raise ValueError(f"the manifest's run {index} names a file outside {runs}")
    return path


async def fetch_batch(client: Any, batch_id: str, directory: Path) -> dict[str, Any]:
    """The manifest and every created run's export into ``directory`` (module docstring); returns
    ``{manifest, fetched, kept, disclosed, warnings}`` (``disclosed``: the children whose billing
    disclosure was written; ``warnings``: the disclosures not fetched, ``fetch_disclosure``).
    Every created run's file name is checked (``export_path``) before anything is requested or
    written."""
    runs = directory / RUNS_DIR
    manifest = await batch_manifest(client, batch_id)
    created = [
        (child, export_path(runs, child)) for child in manifest["children"] if child.get("run_id")
    ]
    directory.mkdir(parents=True, exist_ok=True)
    runs.mkdir(exist_ok=True)
    (directory / MANIFEST_FILE).write_bytes(
        (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    )
    fetched, kept = [], []
    for child, path in created:
        run_id = child["run_id"]
        want = child.get("export_sha256")
        if want and path.is_file() and _file_sha256(path) == want:
            kept.append(child["index"])
            continue
        route = f"/v1/runs/{run_id}/evidence"
        try:
            await client.download_evidence(route, path, expect_sha256=want or None)
        except ValueError as exc:
            raise ValueError(
                f"run {run_id}'s export is not the manifest's export_sha256 ({exc})"
            ) from None
        fetched.append(child["index"])
    disclosed: list[int] = []
    warnings: list[str] = []
    for child, export in created:
        if export.is_file() and await fetch_disclosure(client, child["run_id"], export, warnings):
            disclosed.append(child["index"])
    return {
        "manifest": manifest,
        "fetched": fetched,
        "kept": kept,
        "disclosed": disclosed,
        "warnings": warnings,
    }


def _file_sha256(path: Path) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _billed(export_path: Path) -> bool:
    """Whether the export's run spec names ``billing`` (a run billed to a Chutes account)."""
    from chutes_sandboxes import evidence as ev

    try:
        data = ev.file_member(export_path, "request/spec.json")
        spec = None if data is None else json.loads(data)
    except Exception:  # noqa: BLE001 - an export the reader refuses is verify's to report
        return False
    return isinstance(spec, dict) and spec.get("billing") is not None


async def fetch_disclosure(
    client: Any, run_id: str, export_path: Path, warnings: list[str] | None = None
) -> bool:
    """A billed run's owner disclosure (``GET /v1/runs/{id}``
    ``/billing-disclosure``; the run's owner only) beside its export, byte for byte, as
    ``<export>.disclosure.json``; True when written. A sidecar already on disk is kept; a run that
    is not billed is not asked; a 404 (not the owner, or no disclosure) writes nothing. Only a 200
    is written; any other answer, error or lost connection writes nothing and adds a warning to
    ``warnings`` (the run and the status or cause, never the answer's body), and the fetch goes on:
    that run's export then verifies as committed, not disclosed."""
    from chutes_sandboxes import evidence as ev
    from chutes_sandboxes.client import ApiError, TransportFailure, new_part

    sidecar = ev.disclosure_sidecar(export_path)
    if sidecar.is_file() or not _billed(export_path):
        return False
    cause = None
    try:
        response = await client.request("GET", ev.DISCLOSURE_ROUTE.format(run_id=run_id))
    except ApiError as exc:
        if exc.status == 404:
            return False
        cause = f"HTTP {exc.status} {exc.error_code}"
    except TransportFailure as exc:
        cause = f"no answer ({exc.reason})"
    else:
        if response.status_code != 200:
            cause = f"HTTP {response.status_code}"
    if cause is not None:
        if warnings is not None:
            warnings.append(
                f"run {run_id}: its billing disclosure was not fetched ({cause}); its export "
                "verifies as committed, not disclosed"
            )
        return False
    partial, file = new_part(sidecar)
    try:
        with file:
            file.write(response.content)
        os.replace(partial, sidecar)
    finally:
        partial.unlink(missing_ok=True)
    return True


# ------------------------------------------------------------------ the command


def _parser() -> argparse.ArgumentParser:
    from chutes_sandboxes.client import AGENT_MODES

    parser = argparse.ArgumentParser(prog=PROG, description="Batches of hosted runs.")
    commands = parser.add_subparsers(dest="command", required=True)
    pin = commands.add_parser("pin", help="the catalog pin, and a set's repositories")
    pin.add_argument("set_id", nargs="?")
    resolve = commands.add_parser("resolve", help="the tasks a selection names, offline")
    resolve.add_argument("selection")
    resolve.add_argument("--task-list", help="the task list's bytes (default: GET /v1/sets)")
    resolve.add_argument("--qa-pack", help="a QA set: your own pack of the configuration")
    estimate = commands.add_parser("estimate")
    estimate.add_argument("body")
    create = commands.add_parser("create")
    create.add_argument("body")
    create.add_argument("--key", help="the idempotency key (default: a new one, printed)")
    create.add_argument("--confirm", help="a current estimate's estimate_sha256")
    for command in (estimate, create):
        command.add_argument(
            "--agent-timeout",
            type=int,
            metavar="SECONDS",
            help="every run's agent timeout, 60 to 14,400 (sets run.agent_timeout_seconds)",
        )
        command.add_argument(
            "--card-mode",
            action="store_true",
            help="every run's model calls take the longer per-call deadline (run.card_mode)",
        )
        command.add_argument(
            "--agent-mode",
            choices=AGENT_MODES,
            help=(
                "installed_cli_root: Claude Code as root in each trial's own agent sandbox, "
                "through the run's model relay (sets run.agent_mode; with --card-mode)"
            ),
        )
    for name in ("status", "manifest", "pause"):
        commands.add_parser(name).add_argument("batch_id")
    resume = commands.add_parser("resume")
    resume.add_argument("batch_id")
    resume.add_argument("--confirm")
    resume.add_argument(
        "--repin",
        action="store_true",
        help="after catalog_changed: move the remaining runs to the catalog in force",
    )
    stop = commands.add_parser("stop")
    stop.add_argument("batch_id")
    stop.add_argument("--now", action="store_true", help="cancel running runs too")
    tasks = commands.add_parser("tasks")
    tasks.add_argument("batch_id")
    tasks.add_argument("--state")
    tasks.add_argument("--cause")
    tasks.add_argument("--q")
    fetch = commands.add_parser("fetch")
    fetch.add_argument("batch_id")
    fetch.add_argument("directory")
    return parser


def _read_json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _print(value: Any) -> None:
    print(json.dumps(value, indent=1, sort_keys=True))


async def _run(args: argparse.Namespace) -> int:
    from chutes_sandboxes.client import SandboxClient

    qa_pack = Path(args.qa_pack) if getattr(args, "qa_pack", None) else None
    if args.command == "resolve" and args.task_list:
        raw = Path(args.task_list).read_bytes()
        _print(resolve_selection(_read_json(args.selection), raw, qa_pack))
        return 0
    async with SandboxClient() as client:
        if args.command == "pin":
            pin, raw = await catalog_pin(client)
            out: dict[str, Any] = {"catalog": pin}
            if args.set_id:
                out["repos"] = br.set_repos(br.set_tasks(raw, args.set_id))
                out["tasks"] = len(br.set_tasks(raw, args.set_id))
            _print(out)
        elif args.command == "resolve":
            _pin, raw = await catalog_pin(client)
            _print(resolve_selection(_read_json(args.selection), raw, qa_pack))
        elif args.command == "estimate":
            _print(
                await estimate_batch(
                    client,
                    _read_json(args.body),
                    agent_timeout_seconds=args.agent_timeout,
                    card_mode=args.card_mode,
                    agent_mode=args.agent_mode,
                )
            )
        elif args.command == "create":
            key = args.key or f"batch-{uuid.uuid4()}"
            if not args.key:
                print(f"idempotency key: {key}", file=sys.stderr)
            _print(
                await create_batch(
                    client,
                    _read_json(args.body),
                    idempotency_key=key,
                    confirm=args.confirm,
                    agent_timeout_seconds=args.agent_timeout,
                    card_mode=args.card_mode,
                    agent_mode=args.agent_mode,
                )
            )
        elif args.command == "status":
            _print(await batch_status(client, args.batch_id))
        elif args.command == "manifest":
            _print(await batch_manifest(client, args.batch_id))
        elif args.command == "pause":
            _print(await pause_batch(client, args.batch_id))
        elif args.command == "resume":
            catalog = (await catalog_pin(client))[0] if args.repin else None
            _print(await resume_batch(client, args.batch_id, confirm=args.confirm, catalog=catalog))
        elif args.command == "stop":
            _print(await stop_batch(client, args.batch_id, mode="now" if args.now else "drain"))
        elif args.command == "tasks":
            async for row in batch_tasks(
                client, args.batch_id, state=args.state, cause=args.cause, q=args.q
            ):
                print(json.dumps(row, sort_keys=True))
        elif args.command == "fetch":
            done = await fetch_batch(client, args.batch_id, Path(args.directory))
            for warning in done["warnings"]:
                print(f"{PROG}: warning: {warning}", file=sys.stderr)
            print(
                f"manifest and {len(done['fetched'])} exports fetched, "
                f"{len(done['kept'])} already present, "
                f"{len(done['disclosed'])} billing disclosures (the owner's), into {args.directory}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    from chutes_sandboxes.client import ApiError, TransportFailure

    try:
        return asyncio.run(_run(args))
    except ApiError as exc:
        print(f"{PROG}: {exc.status} {exc.error_code}: {exc.message}", file=sys.stderr)
        if exc.details:
            print(json.dumps(exc.details, indent=1, sort_keys=True), file=sys.stderr)
        return 1
    except (TransportFailure, br.SelectionError, ValueError, OSError) as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
