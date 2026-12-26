"""The catalog statement tool: sign the task list ``catalog/sets.json`` that
sandbox-api serves as ``GET /v1/sets``.

The statement, its envelope and the checks are ``chutes_sandboxes.trust.catalog``'s; this tool
writes them and never prints key material. Every output is create-only.

**Before anything is signed** (``check``, and inside ``payload`` and ``sign``): a list in which a
listed task has no passing reference run under its own plan is refused, naming the tasks
(``reference_run_problems``). A task with a ``grading_network``, a ``grading_unanswered``, a
``storage_class`` or a ``security_profile`` needs its run's export for that: ``--exports <dir>`` with ``<sha256>.tar`` in it.
The export's key is derived again with the repository's runner package (``runners/``, or installed).

    python catalog/statement.py check --file catalog/sets.json [--exports <dir>]

    python catalog/statement.py keygen --private-out <path> --public-out <path>

An ECDSA P-256 key pair: the private half PKCS#8 PEM, mode 0600, refused inside a git work tree
(it never enters a repository); the public half PEM. Prints the public key's SPKI sha256.

    python catalog/statement.py payload --file catalog/sets.json --environment vms \\
        --audience https://vms.chutes.ai --sequence <n> --lifetime-days 90 [--issued-at <unix>] \\
        --out sets.statement.payload.json --request-out sets.statement.request.txt

A signing request for a publisher who signs by path (the vms stack's catalog key is the site's,
signed by the site operation): the exact payload bytes, and the request text with the payload
sha256, the file sha256, the sequence, and the intended ``issued_at`` and ``expires_at``.

    python catalog/statement.py assemble --payload sets.statement.payload.json \\
        --signature <file> --key <publisher public PEM> --file catalog/sets.json \\
        --environment vms --audience https://vms.chutes.ai --out sets.statement.json [--now <unix>]

The envelope from the payload and the returned signature (base64 text, as ``cosign sign-blob
--output-signature`` writes it), written only after the envelope verifies.

    python catalog/statement.py sign --key <private PEM> --file catalog/sets.json \\
        --environment vms --audience https://vms.chutes.ai --sequence <n> \\
        --lifetime-days 90 --out sets.statement.json [--public-key <PEM>] [--issued-at <unix>]

A statement in one step, with a key held by path (ECDSA P-256, Ed25519 or RSA, unencrypted PEM).
``--public-key`` (for the vms stack, the committed ``vms.pem``) must be the key's public half. The envelope is verified before it is written.

    python catalog/statement.py verify --statement sets.statement.json --file catalog/sets.json \\
        --key <publisher public PEM> --environment <env> --audience <origin> [--now <unix>]

Prints ``ok <file sha256> <statement sha256> <sequence>``, the API's check command's line. Like
the client, and unlike the API's start and check command, it refuses an expired statement.

The sequence is per environment: each new statement takes the previous one's plus one, a
re-sign without a set change included. The tool takes it as given; the custody record keeps the
last one issued. Exit 0 on success, 1 when refused, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "runners"))

try:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    from chutes_sandboxes import catalog
    from chutes_sandboxes.trust import catalog as tc
except ModuleNotFoundError as _missing:
    if (_missing.name or "").partition(".")[0] != "cryptography":
        raise
    print("statement.py needs the cryptography package, which is not installed", file=sys.stderr)
    raise SystemExit(2) from None

# The API's own rule for an audience: an https origin, lower-case host, optional port.
_ORIGIN = re.compile(r"^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[1-9][0-9]{0,4})?$")
DAY = 86400
MAX_SIGNATURE_FILE = 64 * 1024


class Refused(Exception):
    pass


def _create(path: str | os.PathLike[str], data: bytes, mode: int = 0o644) -> None:
    """Write ``data`` to a new file (never over an existing one) with ``mode``."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _new_paths(*paths: str | os.PathLike[str]) -> None:
    """Refuse, before anything is written, outputs that exist or that name one file twice."""
    seen: set[Path] = set()
    for path in map(Path, paths):
        if path.exists() or path.is_symlink():
            raise Refused(f"{path} exists (create-only)")
        if path.resolve() in seen:
            raise Refused(f"{path} is named twice; each output is its own file")
        seen.add(path.resolve())


def _create_all(*outputs: tuple[str | os.PathLike[str], bytes, int]) -> None:
    """Create every output, or none: one that cannot be created removes those already written."""
    _new_paths(*(path for path, _, _ in outputs))
    written: list[Path] = []
    try:
        for path, data, mode in outputs:
            _create(path, data, mode)
            written.append(Path(path))
    except OSError:
        for path in written:
            path.unlink(missing_ok=True)
        raise


def _in_git_work_tree(path: Path) -> Path | None:
    for parent in path.resolve().parents:
        if (parent / ".git").exists():
            return parent
    return None


def _origin(value: str) -> str:
    if not _ORIGIN.fullmatch(value) or ".." in value:
        raise Refused(f"--audience must be an origin https://<host>[:<port>], not {value!r}")
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window(args: argparse.Namespace) -> tuple[int, int]:
    issued_at = int(time.time()) if args.issued_at is None else args.issued_at
    if args.expires_at is not None:
        return issued_at, args.expires_at
    if not 1 <= args.lifetime_days <= 90:
        raise Refused("--lifetime-days must be from 1 to 90")
    return issued_at, issued_at + args.lifetime_days * DAY


def _payload(args: argparse.Namespace, issued_at: int, expires_at: int) -> tuple[bytes, bytes]:
    """The task list bytes and the payload bytes for ``args``; refuses a list that may not be
    signed (``_check_listed``)."""
    task_list = _check_listed(args)
    payload = tc.build_payload(
        task_list,
        environment=args.environment,
        audience=_origin(args.audience),
        sequence=args.sequence,
        issued_at=issued_at,
        expires_at=expires_at,
    )
    return task_list, tc.payload_bytes(payload)


# ------------------------------------------------------------------ before a list is signed

REFERENCE_PASS_MICROS = 1_000_000


def reference_run_problems(doc: Mapping[str, Any], exports: str | Path | None = None) -> list[str]:
    """Why listed tasks of a task list may not be signed as listed, one line per task; ``[]`` when
    every one has a passing reference run under its own plan. For each listed task of a Harbor set
    (``SETS_WITHOUT_REFERENCES`` aside): oracle evidence at the full reward, for its own images
    (``_check_evidence``), whose key names the plans this list gives the task now (``expected_plans``
    over the set's hosts and the entry's ``grading_network``). That is the list's own word, so a task
    with a ``grading_network``, a ``grading_unanswered``, a ``storage_class`` or a
    ``security_profile`` also needs its export,
    ``<exports>/<sha256>.tar`` by the key's ``bundle_sha256``: verified, an oracle run of the set
    that holds the passing trial, its key derived from the export (the runner's ``oracle_key``, as
    the generator derives it) equal to the list's, and its spec naming the task's storage class and
    security profile. An export given for any other task is held to the same."""
    problems: list[str] = []
    runs: dict[str, Any] = {}
    for item in doc["sets"]:
        if item["harness"] != "harbor" or item["set_id"] in catalog.SETS_WITHOUT_REFERENCES:
            continue
        for task in item["tasks"]:
            why = _reference_problem(item, task, None if exports is None else Path(exports), runs)
            if why is not None:
                problems.append(f"{item['set_id']}/{task['task_id']}: {why}")
    return problems


def _reference_problem(
    item: Mapping[str, Any], task: dict[str, Any], exports: Path | None, runs: dict[str, Any]
) -> str | None:
    evidence = task.get("evidence")
    if not isinstance(evidence, dict) or evidence.get("kind") != "oracle":
        return "listed without a reference run"
    if evidence.get("reward_micros") != REFERENCE_PASS_MICROS:
        return f"its reference run did not pass (reward {evidence.get('reward_micros')})"
    try:
        catalog._check_evidence(item["set_id"], task)
    except catalog.CatalogError as exc:
        return str(exc)
    key = evidence["key"]
    allow = item["recommended_allow"]
    if key["plans"] != catalog.expected_plans(
        item["harness"], item["grading"]["mode"], allow, task
    ):
        return "its reference run had other network plans than the ones this list gives the task"
    values = (
        "grading_network",
        "grading_unanswered",
        catalog.STORAGE_CLASS,
        catalog.SECURITY_PROFILE,
    )
    named = [name for name in values if name in task]
    digest = key.get("bundle_sha256")
    path = None if exports is None or digest is None else exports / f"{digest}.tar"
    if path is None or not path.is_file():
        if not named:
            return None
        if digest is None:  # a console sandbox: no export speaks for it
            return f"{' and '.join(named)}: its reference run is no hosted run with an export"
        return f"{' and '.join(named)}: its reference run's export is needed ({digest}.tar)"
    return _export_problem(path, item["set_id"], task, runs)


def _export_problem(
    path: Path, set_id: str, task: Mapping[str, Any], runs: dict[str, Any]
) -> str | None:
    from chutes_sandboxes import evidence as ev
    from chutes_sandboxes import sandbox_session as ss

    try:  # the repository's runner package, which the generator reads too
        from chutes_sandboxes_runner.evidence import oracle_key, task_tree
    except ImportError:
        return "its reference run's export cannot be read here (no chutes_sandboxes_runner)"
    task_id, wanted = task["task_id"], task.get(catalog.STORAGE_CLASS)
    profile = (task.get(catalog.SECURITY_PROFILE) or {}).get("name")
    key, ref = task["evidence"]["key"], str(task["evidence"]["ref"])
    digest = str(key["bundle_sha256"])
    if digest not in runs:
        try:
            runs[digest] = ev.verify_export(ev.read_export(path.read_bytes()))
        except ev.EvidenceError as exc:
            runs[digest] = exc
    run = runs[digest]
    if isinstance(run, Exception) or run.sha256 != digest:
        return f"its reference run's export {digest} does not verify"
    trials = run.trials()
    trial = trials.get(ref.removeprefix("trial:"))
    if (
        run.spec.get("agent") != "oracle"
        or (run.spec.get("set") or {}).get("set_id") != set_id
        or not run.run_checks_pass()
        or trial is None
        or trial.task_id != task_id
        or trial.deadline_cut
        or not trial.complete
        or not trial.scored_completed
        or (
            trial.attempt == 2
            and (
                trial.j10 != "pass"
                or any(
                    t.task_id == task_id and t.attempt == 1 and t.flags.get("allocation_unverified")
                    for t in trials.values()
                )
            )
        )
    ):
        return f"the export {digest} holds no passing reference trial {ref} of the task"
    try:
        derived = oracle_key(
            run,
            trial,
            tree_sha256=task_tree(run, trial),
            runner_record_sha256=str(run.runner_record_sha256),
        )
    except ev.EvidenceError as exc:
        return f"the export {digest} gives no key ({exc})"
    if derived != key:
        differs = sorted(name for name in {*derived, *key} if derived.get(name) != key.get(name))
        return f"its evidence key is not the one its export gives ({', '.join(differs)})"
    try:
        ran = {
            ss.task_storage_class(entry)
            for entry in run.spec.get("tasks") or []
            if isinstance(entry, dict) and entry.get("task_id") == task_id
        }
    except ss.SessionError:
        return "its reference run's spec names an unknown storage class"
    if ran != {wanted}:
        named = ", ".join(sorted(str(value) for value in ran)) or "no"
        return f"its reference run used storage class {named}, not the listed {wanted}"
    try:
        profiles = {
            ss.task_security_profile(entry)
            for entry in run.spec.get("tasks") or []
            if isinstance(entry, dict) and entry.get("task_id") == task_id
        }
    except ss.SessionError:
        return "its reference run's spec names an unknown security profile"
    if profiles != {profile}:
        named = ", ".join(sorted(str(value) for value in profiles)) or "no"
        return f"its reference run used security profile {named}, not the listed {profile}"
    return None


MAX_SHOWN = 10


def _check_listed(args: argparse.Namespace) -> bytes:
    """The task list's bytes; ``Refused`` when a listed task lacks a passing reference run under
    its own plan (module docstring)."""
    task_list = Path(args.file).read_bytes()
    try:
        problems = reference_run_problems(json.loads(task_list), args.exports)
    except (ValueError, KeyError, TypeError) as exc:
        raise Refused(f"{args.file} is not a task list ({type(exc).__name__}: {exc})") from None
    if problems:
        shown = "".join(f"\n  {line}" for line in problems[:MAX_SHOWN])
        more = f"\n  and {len(problems) - MAX_SHOWN} more" if len(problems) > MAX_SHOWN else ""
        raise Refused(
            f"{len(problems)} listed tasks without a passing reference run under their own plan:"
            f"{shown}{more}"
        )
    return task_list


def cmd_check(args: argparse.Namespace) -> int:
    print(f"ok {_sha256(_check_listed(args))}: every listed task has its passing reference run")
    return 0


def _now(args: argparse.Namespace) -> float:
    return time.time() if args.now is None else float(args.now)


def _checked(
    envelope: bytes, task_list: bytes, key_pem: bytes, args: argparse.Namespace, now: float
) -> tc.VerifiedStatement:
    return tc.verify_statement(
        envelope,
        task_list,
        key_pem=key_pem,
        environment=args.environment,
        audience=_origin(args.audience),
        now=now,
    )


def _sign(key: Any, payload: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        return key.sign(payload, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(payload)
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    raise Refused("the signing key is not ECDSA P-256, Ed25519 or RSA")


def _public_pem(key: Any) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def cmd_keygen(args: argparse.Namespace) -> int:
    private, public = Path(args.private_out), Path(args.public_out)
    if private.resolve() == public.resolve():
        raise Refused("--private-out and --public-out must differ")
    repo = _in_git_work_tree(private)
    if repo is not None:
        raise Refused(f"--private-out is inside the git work tree {repo}; keep it in custody")
    key = ec.generate_private_key(ec.SECP256R1())
    secret = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = _public_pem(key)
    _create_all((private, secret, 0o600), (public, public_pem, 0o644))
    print(f"public key {public} spki sha256 {tc.spki_sha256(public_pem)}")
    print(f"private key {private} (mode 0600; never commit it)")
    return 0


def cmd_payload(args: argparse.Namespace) -> int:
    issued_at, expires_at = _window(args)
    task_list, payload = _payload(args, issued_at, expires_at)
    request = "".join(
        f"{name} {value}\n"
        for name, value in (
            ("schema", tc.STATEMENT_SCHEMA),
            ("payload_sha256", _sha256(payload)),
            ("payload_bytes", len(payload)),
            ("file_sha256", _sha256(task_list)),
            ("file_bytes", len(task_list)),
            ("environment", args.environment),
            ("audience", args.audience),
            ("sequence", args.sequence),
            ("issued_at", f"{issued_at} ({_utc(issued_at)})"),
            ("expires_at", f"{expires_at} ({_utc(expires_at)})"),
        )
    )
    _create_all((args.out, payload, 0o644), (args.request_out, request.encode("ascii"), 0o644))
    print(f"payload {args.out} sha256 {_sha256(payload)}; request {args.request_out}")
    return 0


def cmd_assemble(args: argparse.Namespace) -> int:
    payload = Path(args.payload).read_bytes()
    with open(args.signature, "rb") as handle:
        text = handle.read(MAX_SIGNATURE_FILE + 1)
    try:
        signature = base64.b64decode(b"".join(text.split()), validate=True)
    except ValueError:
        raise Refused("--signature is not base64 text") from None
    if len(text) > MAX_SIGNATURE_FILE or not signature:
        raise Refused("--signature is not a signature file")
    envelope = tc.envelope_bytes(payload, signature)
    task_list = Path(args.file).read_bytes()
    verified = _checked(envelope, task_list, Path(args.key).read_bytes(), args, _now(args))
    _create(args.out, envelope)
    print(f"statement {args.out} sha256 {verified.sha256} sequence {verified.sequence}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    with open(args.key, "rb") as handle:
        try:
            key = serialization.load_pem_private_key(handle.read(), password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise Refused(
                "--key is not an unencrypted PEM private key of a supported algorithm"
            ) from None
    public_pem = _public_pem(key)
    if args.public_key is not None:
        expected = Path(args.public_key).read_bytes()
        if tc.spki_sha256(expected) != tc.spki_sha256(public_pem):
            raise Refused("--key is not the private half of --public-key")
    task_list, payload = _payload(args, *_window(args))
    envelope = tc.envelope_bytes(payload, _sign(key, payload))
    verified = _checked(envelope, task_list, public_pem, args, time.time())
    _create(args.out, envelope)
    print(
        f"statement {args.out} sha256 {verified.sha256} sequence {verified.sequence} "
        f"publisher spki sha256 {tc.spki_sha256(public_pem)}"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    with open(args.statement, "rb") as handle:
        envelope = handle.read(tc.MAX_ENVELOPE + 1)
    task_list = Path(args.file).read_bytes()
    verified = _checked(envelope, task_list, Path(args.key).read_bytes(), args, _now(args))
    print(f"ok {verified.task_list_sha256} {verified.sha256} {verified.sequence}")
    return 0


def _statement_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--file", required=True, help="the task list (catalog/sets.json)")
    p.add_argument("--environment", required=True, choices=sorted(tc.ENVIRONMENTS))
    p.add_argument("--audience", required=True, help="the stack's origin, https://<host>")


def _exports_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--exports", help="reference runs' exports, <sha256>.tar, for tasks with hosts or a class"
    )


def _window_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--sequence", required=True, type=int)
    p.add_argument("--issued-at", type=int, help="Unix seconds (default: now)")
    window = p.add_mutually_exclusive_group(required=True)
    window.add_argument("--lifetime-days", type=int)
    window.add_argument("--expires-at", type=int, help="Unix seconds")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="statement.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keygen", help="a publisher key pair (ECDSA P-256)")
    p.add_argument("--private-out", required=True)
    p.add_argument("--public-out", required=True)
    p = sub.add_parser("check", help="whether the list may be signed")
    p.add_argument("--file", required=True, help="the task list (catalog/sets.json)")
    _exports_arg(p)
    p = sub.add_parser("payload", help="the payload bytes and signing request")
    _statement_args(p)
    _exports_arg(p)
    _window_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--request-out", required=True)
    p = sub.add_parser("assemble", help="the envelope from a payload and its signature")
    _statement_args(p)
    p.add_argument("--payload", required=True)
    p.add_argument("--signature", required=True, help="base64 signature text")
    p.add_argument("--key", required=True, help="the publisher's public key (PEM)")
    p.add_argument("--now", type=int)
    p.add_argument("--out", required=True)
    p = sub.add_parser("sign", help="payload, signature and envelope with a key held by path")
    _statement_args(p)
    _exports_arg(p)
    _window_args(p)
    p.add_argument("--key", required=True, help="the private key's path (PEM)")
    p.add_argument("--public-key", help="the public key the private key must match (PEM)")
    p.add_argument("--out", required=True)
    p = sub.add_parser("verify", help="check a statement against a task list and key")
    _statement_args(p)
    p.add_argument("--statement", required=True)
    p.add_argument("--key", required=True, help="the publisher's public key (PEM)")
    p.add_argument("--now", type=int)
    args = ap.parse_args(argv)
    commands = {
        "keygen": cmd_keygen,
        "check": cmd_check,
        "payload": cmd_payload,
        "assemble": cmd_assemble,
        "sign": cmd_sign,
        "verify": cmd_verify,
    }
    try:
        return commands[args.cmd](args)
    except (Refused, tc.StatementError, OSError) as exc:
        detail = str(exc) if not isinstance(exc, OSError) else f"{type(exc).__name__}: {exc}"
        print(f"refused: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
