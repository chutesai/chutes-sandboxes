"""Builder CLI, used by the batch script on a builder VM and by the fetch-and-push
script on the API VM. Holds no credential.

    python -m chutes_sandboxes_builder.cli run-batch --batch B --set S --tasks T1,T2 \
        --variants V1,V2 --catalog C.json --catalog-sha256 SHA --out DIR --work DIR \
        --ledger DIR --vm VM --commit C --mirror HOST:PORT \
        [--generated-store DIR] [--agent-cli-store DIR]
        # the build pipeline (builder VM): every listed variant from one base build per
        # task; openshell_ready reads the pinned agent CLI tarballs <sha256>.tgz from
        # --agent-cli-store
    python -m chutes_sandboxes_builder.cli receive --out DIR < tar-stream   # the API VM
    python -m chutes_sandboxes_builder.cli verify-artifact --catalog C.json --catalog-sha256 SHA \
        --set S --task T --variant V --archive A.oci.tar --record R.json [--tests DIR]  # the API VM
    python -m chutes_sandboxes_builder.cli input --catalog C.json --catalog-sha256 SHA --set S --task T
    python -m chutes_sandboxes_builder.cli overlay --set S --variant V --base-ref R@sha256:... \
        [--swebench-config tests/config.json]   # grader_ready: the instance identity
        [--task T] [--base-user U]               # agent_ready: a drift pin; the base's User
        [--workdir W --agent-cli-store DIR]      # openshell_ready: the agent_ready image's
                                                 # WorkingDir (and --base-user: its User)
    python -m chutes_sandboxes_builder.cli leakcheck --archive A.oci.tar --tests DIR [--swebench] \
        [--leak-exceptions L.json --leak-exceptions-sha256 SHA --set S --task T --variant V --pin P]
    python -m chutes_sandboxes_builder.cli record --archive A.oci.tar --set S --task T ... \
        --mirror HOST:PORT > rec.json

``--mirror`` (the runtime's measured ``:5002`` endpoint the records name) is required wherever a
record is written: no stack's address is a default.

Every ``--catalog`` is a task list or the candidate catalog, told apart by its
``schema`` and pinned by ``--catalog-sha256``: a file whose bytes hash otherwise is refused.

``--leak-exceptions`` with ``--leak-exceptions-sha256`` (run-batch, verify-artifact, leakcheck): the
set's exact-file exception list by path and pinned sha256 (leakexceptions.py). Its listed files
pass the content match in the task's agent images only; the record lists them as
``test_file_overlap``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.catalog import CatalogError, load_catalog_file
from chutes_sandboxes.tree import tree_sha256
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder.build import BuildInputError, catalog_input
from chutes_sandboxes_builder.leakcheck import LeakFound, TaskTestsIndex, enforce
from chutes_sandboxes_builder.leakexceptions import LeakExceptions, LeakExceptionsRefused
from chutes_sandboxes_builder.recipes import agent_ready, grader_ready, openshell, openshell_ready
from chutes_sandboxes_builder.recipes.swebench_offline import identity_from_config
from chutes_sandboxes_builder.record import VARIANTS, build_record_sha256, make_record


def _catalog(args: argparse.Namespace) -> dict:
    """The catalog the command reads, pinned by sha256."""
    return load_catalog_file(Path(args.catalog), args.catalog_sha256)


def _leak_exception_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--leak-exceptions")  # the set's exact-file exception list, by path
    p.add_argument("--leak-exceptions-sha256")  # ... and its pinned sha256


def _leak_exceptions(args: argparse.Namespace) -> LeakExceptions | None:
    """The exception list the command was given (both options, or neither)."""
    if (args.leak_exceptions is None) != (args.leak_exceptions_sha256 is None):
        raise LeakExceptionsRefused("--leak-exceptions needs --leak-exceptions-sha256, and back")
    if args.leak_exceptions is None:
        return None
    return LeakExceptions.load(Path(args.leak_exceptions), args.leak_exceptions_sha256)


def _cmd_input(args: argparse.Namespace) -> int:
    catalog = _catalog(args)
    print(json.dumps(catalog_input(catalog, args.set, args.task), sort_keys=True))
    return 0


def _cmd_overlay(args: argparse.Namespace) -> int:
    if args.variant == "grader_ready":
        # The instance identity comes from the task's tests/config.json.
        if not args.swebench_config:
            raise BuildInputError("grader_ready needs --swebench-config <tests/config.json>")
        try:
            config = json.loads(Path(args.swebench_config).read_text())
            overlay = grader_ready(args.set, args.base_ref, identity=identity_from_config(config))
        except (OSError, ValueError) as exc:
            raise BuildInputError(str(exc)) from None
    elif args.variant == "openshell_ready":
        # --base-ref: the agent_ready image; --workdir and --base-user: its WorkingDir and User;
        # the pinned tarballs from --agent-cli-store, each checked against its pin
        if not args.workdir or not args.agent_cli_store:
            raise BuildInputError("openshell_ready needs --workdir and --agent-cli-store")
        try:
            files = openshell.context_files(Path(args.agent_cli_store), args.set)
            overlay = openshell_ready(args.set, args.base_ref, args.workdir, files, args.base_user)
        except ValueError as exc:
            raise BuildInputError(str(exc)) from None
    else:
        # --task: a Terminal-Bench task's upstream-drift pin (recipes.TB_DRIFT_PINS), as the batch builds it;
        # --base-user: the base image's configuration User, which the overlay restores
        try:
            overlay = agent_ready(args.set, args.base_ref, args.task, args.base_user)
        except ValueError as exc:
            raise BuildInputError(str(exc)) from None
    sys.stdout.write(overlay.dockerfile)
    return 0


def _cmd_leakcheck(args: argparse.Namespace) -> int:
    patch = None
    if args.swebench:
        config = json.loads((Path(args.tests) / "config.json").read_text())
        patch = config.get("test_patch") or None
        if not patch:
            print("leakcheck: swebench config.json has no test_patch", file=sys.stderr)
            return 2
    exceptions = _leak_exceptions(args)
    exemption = None
    if exceptions is not None:
        named = (args.set, args.task, args.variant, args.pin)
        if not all(named):
            raise LeakExceptionsRefused(
                "--leak-exceptions needs --set, --task, --variant and --pin"
            )
        exemption = exceptions.exemption(*named)
        if exemption is not None:  # the entries' tests_paths are these tests/ files
            exceptions.check_tests(args.set, args.task, Path(args.tests))
    try:
        overlap = enforce(
            Path(args.archive), TaskTestsIndex.from_dir(Path(args.tests), patch), exemption
        )
    except LeakFound as exc:
        print("LEAK: " + "\n".join(exc.findings), file=sys.stderr)
        return 1
    for item in overlap:
        print(f"listed test-file overlap: {item['image_path']} {item['sha256']}")
    print("leakcheck: clean")
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    image = oci.read_image(Path(args.archive))
    record = make_record(
        set_id=args.set,
        task_id=args.task,
        variant=args.variant,
        source={
            "repository": args.repository,
            "commit": args.commit,
            "path": args.path,
            "tree_sha256": tree_sha256(Path(args.source_dir)),
        },
        recipe_sha256=args.recipe_sha256,
        manifest_digest=image.manifest_digest,
        config_digest=image.config_digest,
        uncompressed_bytes=oci.uncompressed_bytes(Path(args.archive)),
        vm=args.vm,
        started_at=args.started_at,
        ended_at=args.ended_at,
        commit=args.chutes_sandboxes_commit,
        mirror=args.mirror,
    )
    sys.stdout.write(canonical_bytes(record).decode() + "\n")
    print(build_record_sha256(record), file=sys.stderr)
    return 0


def _cmd_run_batch(args: argparse.Namespace) -> int:
    from chutes_sandboxes_builder.batch import (
        BatchSpec,
        SubprocessExecutor,
        batch_exit_code,
        run_batch,
        summary,
    )
    from chutes_sandboxes_builder.registry import https_fetch

    spec = BatchSpec(
        batch=args.batch,
        set_id=args.set,
        tasks=[t for t in args.tasks.split(",") if t],
        variants=args.variants.split(","),
        catalog=_catalog(args),
        out_dir=Path(args.out),
        work_dir=Path(args.work),
        ledger_dir=Path(args.ledger),
        vm=args.vm,
        chutes_sandboxes_commit=args.commit,
        leak_exceptions=_leak_exceptions(args),
        registry=https_fetch,
        mirror=args.mirror,
        generated_store=Path(args.generated_store) if args.generated_store else None,
        agent_cli_store=Path(args.agent_cli_store) if args.agent_cli_store else None,
    )
    outcomes = run_batch(spec, SubprocessExecutor())
    print(summary(outcomes))
    return batch_exit_code(outcomes)


def _cmd_receive(args: argparse.Namespace) -> int:
    from chutes_sandboxes_builder.trusted import ArtifactRefused, receive

    try:
        names = receive(sys.stdin.buffer, Path(args.out))
    except ArtifactRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 4
    print("\n".join(sorted(names)))
    return 0


def _cmd_verify_artifact(args: argparse.Namespace) -> int:
    from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

    try:
        result = verify_artifact(
            catalog=_catalog(args),
            set_id=args.set,
            task_id=args.task,
            variant=args.variant,
            archive=Path(args.archive),
            record_path=Path(args.record),
            tests_dir=Path(args.tests) if args.tests else None,
            leak_exceptions=Path(args.leak_exceptions) if args.leak_exceptions else None,
            leak_exceptions_sha256=args.leak_exceptions_sha256,
        )
    except ArtifactRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 4
    print(json.dumps(result, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chutes_sandboxes_builder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run-batch")
    _leak_exception_args(p)
    for name in (
        "batch",
        "set",
        "tasks",
        "variants",
        "catalog",
        "catalog-sha256",
        "out",
        "work",
        "ledger",
        "vm",
        "commit",
        "mirror",
    ):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--generated-store")  # a generated set's <sha256>.tar
    p.add_argument("--agent-cli-store")  # openshell_ready: the pinned agent CLI <sha256>.tgz
    p = sub.add_parser("receive")
    p.add_argument("--out", required=True)
    p = sub.add_parser("verify-artifact")
    for name in ("catalog", "catalog-sha256", "set", "task", "archive", "record"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--variant", required=True, choices=list(VARIANTS))
    p.add_argument("--tests")
    _leak_exception_args(p)
    p = sub.add_parser("input")
    p.add_argument("--catalog", required=True)
    p.add_argument("--catalog-sha256", required=True)
    p.add_argument("--set", required=True)
    p.add_argument("--task", required=True)
    p = sub.add_parser("overlay")
    p.add_argument("--set", required=True)
    p.add_argument(
        "--variant", required=True, choices=["agent_ready", "grader_ready", "openshell_ready"]
    )
    p.add_argument("--base-ref", required=True)
    p.add_argument("--swebench-config")  # grader_ready: the task's tests/config.json
    p.add_argument("--task")  # agent_ready: the task id (a Terminal-Bench drift pin)
    # agent_ready: the base image's configuration User; openshell_ready: the agent_ready image's
    p.add_argument("--base-user")
    p.add_argument("--workdir")  # openshell_ready: the agent_ready image's WorkingDir
    p.add_argument("--agent-cli-store")  # openshell_ready: the pinned agent CLI <sha256>.tgz
    p = sub.add_parser("leakcheck")
    p.add_argument("--archive", required=True)
    p.add_argument("--tests", required=True)
    p.add_argument("--swebench", action="store_true")
    _leak_exception_args(p)
    p.add_argument("--set")  # with --leak-exceptions: the image's set, task, variant and the
    p.add_argument("--task")  # catalog pin it was built from
    p.add_argument("--variant", choices=list(VARIANTS))
    p.add_argument("--pin")
    p = sub.add_parser("record")
    for name in (
        "archive",
        "set",
        "task",
        "variant",
        "repository",
        "commit",
        "path",
        "source-dir",
        "recipe-sha256",
        "vm",
        "started-at",
        "ended-at",
        "chutes-sandboxes-commit",
        "mirror",
    ):
        p.add_argument(f"--{name}", required=True)
    args = ap.parse_args(argv)
    try:
        return {
            "run-batch": _cmd_run_batch,
            "receive": _cmd_receive,
            "verify-artifact": _cmd_verify_artifact,
            "input": _cmd_input,
            "overlay": _cmd_overlay,
            "leakcheck": _cmd_leakcheck,
            "record": _cmd_record,
        }[args.cmd](args)
    except (BuildInputError, CatalogError, LeakExceptionsRefused) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
