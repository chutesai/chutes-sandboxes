"""Exact-file exception lists (``chutes.sandbox-leak-exceptions.v1``, the builder's
``leakexceptions``) for named tasks whose environment build ships inputs the task's own tests keep a
byte-identical copy of (a reviewed exact-file exception list for the leak-check refusals):

    python3 catalog/leak_lists.py tree --set <set_id>=<pin>=<tasks dir> \\
        --task <set_id>/<task_id> ... --basis <text> --out <list>
    python3 catalog/leak_lists.py archive --set <set_id>=<pin>=<generated archive> \\
        --work <private dir> --task <set_id>/<task_id> ... --basis <text> --out <list>
    python3 catalog/leak_lists.py check --list <list> --list-sha256 <sha> \\
        --set <set_id>=<pin>=<tasks dir or generated archive> [--work <private dir>] [--quiet]

**The rule.** For each named task, the files its ``environment/Dockerfile`` copies into the final
image from the build context (``COPY``/``ADD`` of a file, or every regular file under a directory,
after the last ``FROM``), each of at least 256 bytes (the leak check's floor) whose sha256 equals a
regular file of the task's ``tests/``: one ``environment_path`` entry per file, naming every
``tests/`` file with those bytes, its reason naming the image path the Dockerfile puts it at. An
entry may be an upstream input or a test file upstream ships to the agent on purpose (Terminal-Bench
2's break-filter-js-from-html ships its ``tests/test_outputs.py``); its reason says only that the
build ships it.
Unlike Terminal-Bench 3/4's rule (every ``environment/`` file equal to a ``tests/`` file), a file
the Dockerfile does not ship is never listed: Terminal-Bench 2's schemelike task keeps its hidden
``tests/shadow_test`` files in ``environment/tests/`` and ships only ``tests/test``. A Dockerfile
line the rule cannot read exactly (a wildcard, a variable, a URL, a heredoc, a local archive that
``ADD`` would unpack, a flag other than ``--chown``, ``--chmod``, ``--link`` and ``--from``, a
``.dockerignore``) refuses the task, and so does a named task with no entry:
the list then needs a review, not a guess. ``COPY --from`` copies another image's or stage's files,
none of the final stage's build context, and is passed over: a context file a multi-stage build
carries through an earlier stage is not listed, so its build is refused as before (never the other
way).

``tree`` reads task directories at ``<tasks dir>/<task_id>``. ``archive`` reads them from a
generated set's archive (``<sha256>.tar``, the generated tree's form), extracting only the named tasks' regular
files into a private directory under ``--work`` (mode 700, removed afterwards). Both write the list
(indent 2, sorted keys, final newline; mode 600, never over an existing file) and print
``ok <sha256> <path>`` and counts. ``archive``, and ``check --quiet``, print nothing that names a
task file, refusals included (a gated set's list stays private: its paths name task files).
``check`` loads a list as the builder does (pinned sha256, schema, no repeated key) and runs the
builder's own ``check_tree`` for every listed task against its tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "builder"))

from chutes_sandboxes_builder.leakexceptions import (  # noqa: E402
    SCHEMA_ID,
    LeakExceptions,
    LeakExceptionsRefused,
)

MIN_BYTES = 256  # the leak check's MIN_CONTENT_MATCH_BYTES (the list's min_bytes)
RULE = (
    "An exception skips the leak check's content match for exactly these (task, sha256) pairs in "
    "the task's agent image; the /tests path rule and every other file stay checked. Each entry is "
    "a file the task's environment/Dockerfile ships (named in its reason), byte-identical to a "
    "tests/ file."
)
REASON = (
    "a file the task's environment build ships at {paths}; the task's tests/ keeps a "
    "byte-identical copy"
)
# The COPY/ADD flags that change only ownership, mode or layering, never what is copied (``--from``
# is passed over); any other flag refuses the task. ``--chown`` and ``--chmod`` take ``=<value>``.
COPY_FLAGS = ("--chown", "--chmod", "--link")
VALUE_FLAGS = ("--chown", "--chmod")
_ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst")
_WILDCARD = re.compile(r"[*?\[]")
_SET_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_PIN = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")


class ListRefused(ValueError):
    """A task or input the rule cannot read exactly."""


def _logical_lines(text: str) -> list[str]:
    """The Dockerfile's instructions: comments dropped, continuation lines joined."""
    out: list[str] = []
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not current and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        current += line
        out.append(current.strip())
        current = ""
    if current.strip():
        out.append(current.strip())
    return out


def _context_path(task_id: str, source: str) -> str:
    """A COPY source as a normalised path inside the build context (``environment/``; a leading
    ``/`` is the context's root, as Docker reads it)."""
    if "://" in source or "$" in source or _WILDCARD.search(source):
        raise ListRefused(f"{task_id}: a COPY source the rule cannot read exactly")
    norm = posixpath.normpath(source.lstrip("/") or ".")
    if norm == ".." or norm.startswith("../"):
        raise ListRefused(f"{task_id}: a COPY source outside the build context")
    return "" if norm == "." else norm


def shipped_files(task_id: str, environment: Path) -> dict[str, list[str]]:
    """``environment/``-relative path -> the image paths the final stage of the task's Dockerfile
    copies it to (``COPY``/``ADD`` from the build context; a directory's regular files)."""
    dockerfile = environment / "Dockerfile"
    if not dockerfile.is_file():
        raise ListRefused(f"{task_id}: the task has no environment/Dockerfile")
    if (environment / ".dockerignore").exists():
        raise ListRefused(f"{task_id}: a .dockerignore (the rule does not read one)")
    lines = _logical_lines(dockerfile.read_text())
    last_from = max(
        (i for i, line in enumerate(lines) if line.split()[0].upper() == "FROM"), default=-1
    )
    if last_from < 0:
        raise ListRefused(f"{task_id}: the Dockerfile has no FROM")
    workdir = "/"
    workdirs = {"/"}
    shipped: dict[str, list[str]] = {}
    for line in lines[last_from + 1 :]:
        word, _, rest = line.partition(" ")
        word = word.upper()
        if word == "WORKDIR":
            target = rest.strip().strip('"')
            if "$" in target:
                raise ListRefused(f"{task_id}: a WORKDIR the rule cannot read exactly")
            workdir = posixpath.normpath(posixpath.join(workdir, target))
            workdirs.add(workdir)
            continue
        if word not in ("COPY", "ADD"):
            continue
        rest = rest.strip()
        if "<<" in rest:
            raise ListRefused(f"{task_id}: a heredoc COPY the rule cannot read exactly")
        try:
            tokens = json.loads(rest) if rest.startswith("[") else shlex.split(rest)
        except ValueError:
            raise ListRefused(f"{task_id}: a COPY line the rule cannot read exactly") from None
        if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
            raise ListRefused(f"{task_id}: a COPY line the rule cannot read exactly")
        flags = [t for t in tokens if t.startswith("--")]
        args = [t for t in tokens if not t.startswith("--")]
        if any(f.partition("=")[0] == "--from" for f in flags):
            continue  # another image's or stage's files: none of this stage's build context
        for flag in flags:
            name, equals, _value = flag.partition("=")
            if name not in COPY_FLAGS or (name in VALUE_FLAGS and not equals):
                # a flag that may change what is copied (--exclude, --parents, ...): not read
                raise ListRefused(f"{task_id}: a COPY flag the rule does not read ({name})")
        if len(args) < 2:
            raise ListRefused(f"{task_id}: a COPY line without source and destination")
        sources, dest = args[:-1], args[-1]
        if "$" in dest:
            raise ListRefused(f"{task_id}: a COPY destination the rule cannot read exactly")
        dest_abs = posixpath.normpath(posixpath.join(workdir, dest))
        expanded: list[tuple[str, str]] = []  # (environment-relative file, its relative image name)
        for source in sources:
            rel = _context_path(task_id, source)
            if word == "ADD" and rel.endswith(_ARCHIVE_SUFFIXES):
                raise ListRefused(f"{task_id}: ADD of a local archive (unpacked into the image)")
            path = environment / rel if rel else environment
            if path.is_symlink():
                raise ListRefused(f"{task_id}: a COPY source that is a link")
            if path.is_dir():
                for dirpath, _dirs, names in os.walk(path):
                    for name in sorted(names):
                        file = Path(dirpath) / name
                        if file.is_file() and not file.is_symlink():
                            inner = file.relative_to(path).as_posix()
                            expanded.append((file.relative_to(environment).as_posix(), inner))
            elif path.is_file():
                expanded.append((rel, PurePosixPath(rel).name))
            else:
                raise ListRefused(f"{task_id}: a COPY source not in the build context")
        into_dir = (
            dest.endswith("/")
            or len(sources) > 1
            or dest_abs in workdirs
            or any((environment / _context_path(task_id, s)).is_dir() for s in sources)
        )
        for rel, name in expanded:
            image_path = posixpath.join(dest_abs, name) if into_dir else dest_abs
            shipped.setdefault(rel, [])
            if image_path not in shipped[rel]:
                shipped[rel].append(image_path)
    return shipped


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _digest(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def task_entries(set_id: str, task_id: str, task_dir: Path) -> list[dict[str, Any]]:
    """The rule's entries for one task (see the module docstring)."""
    tests: dict[str, list[str]] = {}
    tests_dir = task_dir / "tests"
    for dirpath, _dirs, names in os.walk(tests_dir):
        for name in sorted(names):
            file = Path(dirpath) / name
            if file.is_file() and not file.is_symlink():
                digest, size = _digest(file)
                if size >= MIN_BYTES:
                    tests.setdefault(digest, []).append(file.relative_to(task_dir).as_posix())
    entries = []
    environment = task_dir / "environment"
    for rel, image_paths in sorted(shipped_files(task_id, environment).items()):
        digest, size = _digest(environment / rel)
        if size < MIN_BYTES or digest not in tests:
            continue
        entries.append(
            {
                "set_id": set_id,
                "task_id": task_id,
                "sha256": digest,
                "size": size,
                "environment_path": f"environment/{rel}",
                "tests_paths": sorted(tests[digest]),
                "reason": REASON.format(paths=", ".join(sorted(image_paths))),
            }
        )
    if not entries:
        raise ListRefused(f"{task_id}: no shipped file equals a tests/ file (nothing to list)")
    return entries


def dump(doc: Any) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_list(
    sets: list[tuple[str, str, Path, list[str]]], basis: str
) -> tuple[bytes, dict[str, int]]:
    """The list's bytes for ``[(set_id, pin, tasks root, [task_id, ...])]`` and its entries per
    task (``<set_id>/<task_id>`` -> count)."""
    out, counts = [], {}
    for set_id, pin, root, tasks in sets:
        entries = []
        for task_id in sorted(set(tasks)):
            found = task_entries(set_id, task_id, root / task_id)
            counts[f"{set_id}/{task_id}"] = len(found)
            entries += found
        entries.sort(key=lambda e: (e["task_id"], e["environment_path"]))
        out.append({"set_id": set_id, "pin": pin, "entries": entries})
    doc = {"schema": SCHEMA_ID, "basis": basis, "rule": RULE, "min_bytes": MIN_BYTES, "sets": out}
    data = dump(doc)
    LeakExceptions.parse(data, hashlib.sha256(data).hexdigest())  # the builder's own reading
    return data, counts


def extract_tasks(archive: Path, tasks: list[str], into: Path) -> Path:
    """The named tasks' regular files of a generated archive (``tasks/<task_id>/...``) under
    ``into/tasks``; links and anything else are left out, a path outside its task is refused."""
    wanted = set(tasks)
    root = into / "tasks"
    found: set[str] = set()
    with tarfile.open(archive, "r:") as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if len(parts) < 3 or parts[0] != "tasks" or parts[1] not in wanted:
                continue
            if any(p in ("..", "") for p in parts) or member.name.startswith("/"):
                raise ListRefused(f"{parts[1]}: an archive path outside its task")
            if not member.isreg():
                continue
            found.add(parts[1])
            target = root.joinpath(*parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            handle = tar.extractfile(member)
            if handle is None:
                continue
            with handle, open(target, "xb") as out:
                shutil.copyfileobj(handle, out)
    missing = sorted(wanted - found)
    if missing:
        raise ListRefused(f"tasks not in the archive: {missing}")
    return root


def _set_arg(value: str) -> tuple[str, str, Path]:
    set_id, _, rest = value.partition("=")
    pin, _, path = rest.partition("=")
    if not _SET_ID.fullmatch(set_id) or not _PIN.fullmatch(pin) or not path:
        raise ListRefused("--set is <set_id>=<pin (40 or 64 hex)>=<path>")
    return set_id, pin, Path(path)


def _tasks_arg(values: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for value in values:
        set_id, _, task_id = value.partition("/")
        if not _SET_ID.fullmatch(set_id) or not _TASK_ID.fullmatch(task_id):
            raise ListRefused("--task is <set_id>/<task_id>")
        out.setdefault(set_id, []).append(task_id)
    return out


def _write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _report(data: bytes, counts: dict[str, int], out: Path) -> None:
    print(f"ok {hashlib.sha256(data).hexdigest()} {out}")
    print(f"tasks {len(counts)} entries {sum(counts.values())}")


def _cmd_tree(args: argparse.Namespace) -> int:
    tasks = _tasks_arg(args.task)
    sets = []
    for value in args.set:
        set_id, pin, root = _set_arg(value)
        sets.append((set_id, pin, root, tasks.pop(set_id, [])))
    if tasks:
        raise ListRefused(f"--task names a set without --set: {sorted(tasks)}")
    data, counts = build_list(sets, args.basis)
    _write(Path(args.out), data)
    _report(data, counts, Path(args.out))
    if not args.quiet:
        for key, count in sorted(counts.items()):
            print(f"  {key} {count}")
    return 0


def _cmd_archive(args: argparse.Namespace) -> int:
    tasks = _tasks_arg(args.task)
    set_id, pin, archive = _set_arg(args.set)
    if set(tasks) != {set_id}:
        raise ListRefused("archive: --task names the --set's tasks only")
    if _file_sha256(archive) != pin:
        raise ListRefused("the archive is not the pinned bytes")
    work = Path(tempfile.mkdtemp(prefix="leak-lists.", dir=args.work))
    try:
        os.chmod(work, 0o700)
        root = extract_tasks(archive, tasks[set_id], work)
        data, counts = build_list([(set_id, pin, root, tasks[set_id])], args.basis)
    finally:
        shutil.rmtree(work)
    _write(Path(args.out), data)
    _report(data, counts, Path(args.out))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    listing = LeakExceptions.load(Path(args.list), args.list_sha256)
    checked = 0
    for value in args.set:
        set_id, pin, source = _set_arg(value)
        if listing.pins.get(set_id) != pin:
            raise ListRefused(f"the list's {set_id} entries are not for pin {pin[:12]}")
        names = sorted(task for s, task in listing.entries if s == set_id)
        work = None
        try:
            if source.is_file():
                if _file_sha256(source) != pin:
                    raise ListRefused("the archive is not the pinned bytes")
                work = Path(tempfile.mkdtemp(prefix="leak-lists.", dir=args.work))
                os.chmod(work, 0o700)
                root = extract_tasks(source, names, work)
            else:
                root = source
            for task_id in names:
                try:
                    listing.check_tree(set_id, task_id, root / task_id)
                except LeakExceptionsRefused as exc:
                    # --quiet: the refusal names a task file; only the task is printed.
                    raise ListRefused(f"{task_id}: check_tree refused" if args.quiet else str(exc))
                checked += 1
        finally:
            if work is not None:
                shutil.rmtree(work)
    print(
        f"ok {listing.sha256} tasks checked {checked} entries {sum(map(len, listing.entries.values()))}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leak_lists.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("tree", help="a list from task directories")
    p.add_argument("--set", action="append", required=True, help="<set_id>=<pin>=<tasks dir>")
    p.add_argument("--task", action="append", required=True, help="<set_id>/<task_id>")
    p.add_argument("--basis", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("archive", help="a list from a generated set's archive (private)")
    p.add_argument("--set", required=True, help="<set_id>=<archive sha256>=<archive>")
    p.add_argument("--task", action="append", required=True, help="<set_id>/<task_id>")
    p.add_argument("--work", required=True, help="a private directory for the extraction")
    p.add_argument("--basis", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("check", help="the builder's check_tree for every listed task")
    p.add_argument("--list", required=True)
    p.add_argument("--list-sha256", required=True)
    p.add_argument("--set", action="append", required=True, help="<set_id>=<pin>=<dir|archive>")
    p.add_argument("--work", help="a private directory (an archive's extraction)")
    p.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    private = args.cmd == "archive" or args.quiet
    try:
        return {"tree": _cmd_tree, "archive": _cmd_archive, "check": _cmd_check}[args.cmd](args)
    except (ListRefused, LeakExceptionsRefused, OSError, ValueError, tarfile.TarError) as exc:
        # A private list's refusal names no task file: ListRefused texts name tasks only, any
        # other refusal is reported by its kind.
        shown = exc if not private or type(exc) is ListRefused else type(exc).__name__
        print(f"leak_lists.py: refused: {shown}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
