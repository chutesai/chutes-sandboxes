"""CWE-bench v2 (set ``cwe-bench-2``): the generated task source's generator (the
``generated`` source kind's archive form).

Upstream is the Hugging Face dataset ``collinear-ai/cwe-bench`` at revision ``UPSTREAM_REVISION``
(version 2.0.1; Apache-2.0, gated: the terms forbid republishing the solutions and training on the
tasks). Its 100 tasks are Harbor task directories already (a shared verifier: no ``tests/Dockerfile``,
no ``[verifier.environment]``). The dataset is never in git, and neither are its file paths (the
paths of the tests and reference solutions describe them). The generator reads a
private mirror of the revision and builds the map ``{path: {bytes, sha256}}`` of every ``tasks/``
file, LICENSE and NOTICE from it (regular files only, any link refused); that map's canonical-JSON
digest and its file count must equal ``files_sha256`` and ``files_count`` in
``catalog/bench/cwe-bench-2/pins.json`` (which also holds LICENSE's and NOTICE's digests, the image
digests and the reviewed compose template's digest). Task ids and each task's files come from the
verified map; every file read for writing is checked against the map again. The generator never
fetches and never reads anything else in the mirror (``access/`` above all). Its errors name a task
id at most, never a path inside a task.

Each task directory is written byte for byte, with two reviewed transformations only:

* ``environment/docker-compose.yaml`` is left out. All 100 are one template (its digest with the task
  id replaced by ``{task_id}`` is ``compose_template_sha256``; any other compose file is refused): a
  single service ``main`` built from ``environment/`` (Harbor's own build context), ``pull_policy:
  build`` and ``command: ["sh", "-c", "sleep infinity"]`` (both Harbor's docker-compose-build.yaml), a
  local image tag ``cwe-<task>:local`` (a name only) and ``working_dir: /app`` (every task's
  Dockerfile ends with ``WORKDIR /app``). Harbor's Dockerfile path is the same environment, and the
  platform's runner refuses compose files.
* In ``environment/Dockerfile`` every external image reference, ``FROM <ref>`` and
  ``COPY --from=<ref>``, is pinned to the reviewed digest in ``pins.json`` (``<repository>@<digest>``,
  the form the builder's own FROM pins take); a reference the pins do not hold is refused. The
  builder pins FROM lines at build time, but not ``COPY --from`` images.

File modes: the mirror (a Hugging Face download) carries none, so every file is written 0o644, as a
Harbor run from the dataset sees them (Harbor makes test.sh and solve.sh executable itself).

The archive is created mode 0600 (its partial file is removed on any failure), and the scratch tree
lives beside ``--out`` unless ``--work`` names another parent (never the system temp directory).

    python3 catalog/bench_cwebench.py generate --inputs <mirror> --out <archive.tar> [--manifest-out <f>]
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from chutes_sandboxes.tree import tree_sha256

SET_ID = "cwe-bench-2"
GENERATOR_MODULE = "catalog/bench_cwebench.py"
GENERATOR_VERSION = 1
SCHEMA = "chutes.sandbox-generated-tree.v1"
PINS_SCHEMA = "chutes.cwebench-pins.v1"
DATA_DIR = Path(__file__).resolve().parent / "bench" / SET_ID
PINS_FILE = DATA_DIR / "pins.json"
MANIFEST_FILE = DATA_DIR / "generated.json"

UPSTREAM_REPOSITORY = "https://huggingface.co/datasets/collinear-ai/cwe-bench"
UPSTREAM_REPO_ID = "collinear-ai/cwe-bench"
UPSTREAM_REVISION = "d80ebe1014b49a147e77a09d67fd0a4101333ad6"
UPSTREAM_VERSION = "2.0.1"
# Mirror files the generator reads besides tasks/: only their digests go into GENERATED.json.
UPSTREAM_NOTICES = ("LICENSE", "NOTICE")
COMPOSE = "environment/docker-compose.yaml"
DOCKERFILE = "environment/Dockerfile"
# Every task must hold these (paths of the Harbor task layout, not of the dataset).
REQUIRED_TASK_FILES = ("task.toml", "instruction.md", DOCKERFILE, COMPOSE, "tests/test.sh")
TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REVISION = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# A reference as the Dockerfiles write it: <registry>/<repository>:<tag>, no digest, no variable.
IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9.-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)+:[A-Za-z0-9._-]+$")
_FROM = re.compile(r"^(\s*FROM\s+)((?:--[A-Za-z-]+=\S+\s+)*)(\S+)(.*)$", re.IGNORECASE)
_COPY_FROM = re.compile(
    r"^(\s*(?:COPY|ADD)\s+(?:--[A-Za-z-]+(?:=\S+)?\s+)*?--from=)(\S+)", re.IGNORECASE
)
_ALIAS = re.compile(r"\s+AS\s+(\S+)", re.IGNORECASE)
_CHUNK = 1 << 20


class GenerateError(ValueError):
    pass


# ----------------------------------------------------------------------------------- inputs


def canonical_json(obj: Any) -> bytes:
    """The generated tree's canonical JSON: sorted keys, compact, UTF-8, one final newline."""
    return (
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def pretty_json(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def file_sha256(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _where(rel: str) -> str:
    """How an error names a mirror path: LICENSE, NOTICE or the task id only (a path inside a task
    names the dataset's tests and solutions)."""
    if rel in UPSTREAM_NOTICES:
        return rel
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] == "tasks" and TASK_ID.match(parts[1]):
        return f"tasks/{parts[1]}/…" if len(parts) > 2 else f"tasks/{parts[1]}"
    return "an entry under tasks/"


def _nofollow(path: str, flags: int) -> int:
    # No link as the last component; a FIFO opens without blocking (and is then refused).
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _open_regular(mirror: Path, rel: str) -> BinaryIO:
    """Open a mirror file for reading, refusing a link or anything but a regular file."""
    try:
        handle = open(mirror / rel, "rb", opener=_nofollow)
    except OSError as exc:
        raise GenerateError(f"{_where(rel)}: cannot be opened as a regular file (a link?)") from exc
    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        handle.close()
        raise GenerateError(f"{_where(rel)}: not a regular file")
    return handle


def _sha256_of(mirror: Path, rel: str) -> dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with _open_regular(mirror, rel) as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"bytes": size, "sha256": digest.hexdigest()}


def files_sha256(files: dict[str, dict[str, Any]]) -> str:
    """The digest of the file map's canonical JSON (``files_sha256`` in the pins and GENERATED.json)."""
    return hashlib.sha256(canonical_json(files)).hexdigest()


def load_pins(path: Path = PINS_FILE) -> dict[str, Any]:
    """The pinned inputs, each checked strictly: the upstream revision (the generator's own), the
    file map's digest and count, LICENSE's and NOTICE's digests, the image digests by reference, and
    the reviewed compose template's digest. A list of the dataset's paths is refused."""
    pins = json.loads(path.read_text())
    if pins.get("schema") != PINS_SCHEMA:
        raise GenerateError("pins.json: unknown schema")
    upstream = pins.get("upstream") or {}
    if (
        upstream.get("revision") != UPSTREAM_REVISION
        or upstream.get("repo_id") != UPSTREAM_REPO_ID
        or upstream.get("repository") != UPSTREAM_REPOSITORY
        or upstream.get("version") != UPSTREAM_VERSION
        or not REVISION.match(str(upstream.get("revision")))
    ):
        raise GenerateError("pins.json: the upstream pin differs from the generator's")
    if not SHA256.match(str(pins.get("compose_template_sha256", ""))):
        raise GenerateError("pins.json: compose_template_sha256")
    images = pins.get("images")
    if not isinstance(images, dict) or not images:
        raise GenerateError("pins.json: images")
    for ref, digest in images.items():
        if not IMAGE_REF.match(str(ref)) or not DIGEST.match(str(digest)):
            raise GenerateError(
                f"pins.json: image {ref!r} is not <repository>:<tag> -> sha256:<hex>"
            )
    if "files" in pins:
        raise GenerateError(
            "pins.json: files would put the gated dataset's paths in git; pin files_sha256 and "
            "files_count"
        )
    for key in ("files_sha256", "license_sha256", "notice_sha256"):
        if not SHA256.fullmatch(str(pins.get(key, ""))):
            raise GenerateError(f"pins.json: {key}")
    count = pins.get("files_count")
    if type(count) is not int or count < len(UPSTREAM_NOTICES) + len(REQUIRED_TASK_FILES):
        raise GenerateError("pins.json: files_count")
    return pins


def mirror_files(mirror: Path) -> dict[str, dict[str, Any]]:
    """The mirror's generator inputs as ``{path: {"bytes": n, "sha256": hex}}``: every file under
    ``tasks/`` plus LICENSE and NOTICE. Regular files only: a link anywhere (``tasks`` itself, a
    directory or a file) or any other kind of entry is refused. Nothing else in the mirror is
    listed or read (``access/`` above all)."""
    tasks_root = mirror / "tasks"
    if tasks_root.is_symlink() or not tasks_root.is_dir():
        raise GenerateError("the mirror has no tasks/ directory")
    files: dict[str, dict[str, Any]] = {}

    def unreadable(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(tasks_root, onerror=unreadable):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(mirror).as_posix()
            try:
                rel.encode("utf-8")
            except UnicodeEncodeError:
                raise GenerateError("a file name under tasks/ is not UTF-8") from None
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise GenerateError(f"{_where(rel)}: a link")
            if name in filenames:
                if not stat.S_ISREG(mode):
                    raise GenerateError(f"{_where(rel)}: not a regular file")
                files[rel] = _sha256_of(mirror, rel)
    for rel in UPSTREAM_NOTICES:
        mode = (mirror / rel).lstat().st_mode if os.path.lexists(mirror / rel) else 0
        if not stat.S_ISREG(mode):
            raise GenerateError(f"{rel} is not a regular file in the mirror")
        files[rel] = _sha256_of(mirror, rel)
    return dict(sorted(files.items()))


def check_layout(files: dict[str, dict[str, Any]]) -> None:
    """Every ``tasks/`` path is ``tasks/<task_id>/<path>`` and every task holds the files the
    generator needs."""
    for rel in files:
        if rel in UPSTREAM_NOTICES:
            continue
        parts = rel.split("/")
        if len(parts) < 3 or parts[0] != "tasks" or not TASK_ID.match(parts[1]):
            raise GenerateError(f"{_where(rel)}: not tasks/<task_id>/<path>")
    ids = task_ids(files)
    if not ids:
        raise GenerateError("the mirror has no task")
    for task_id in ids:
        for rel in REQUIRED_TASK_FILES:
            if f"tasks/{task_id}/{rel}" not in files:
                raise GenerateError(f"{task_id} has no {rel}")


def task_ids(files: dict[str, dict[str, Any]]) -> list[str]:
    return sorted({rel.split("/")[1] for rel in files if rel.startswith("tasks/")})


def verify_inputs(mirror: Path, pins: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Build the mirror's file map (``mirror_files``) and check it against the pins: its
    canonical-JSON digest and count, LICENSE's and NOTICE's digests; then its layout. Returns the
    verified map (the generator's only source of paths)."""
    files = mirror_files(mirror)
    digest = files_sha256(files)
    if digest != pins["files_sha256"] or len(files) != pins["files_count"]:
        raise GenerateError(
            f"the mirror's tasks/, LICENSE and NOTICE are not the pinned files: {len(files)} "
            f"files, files_sha256 {digest} (pinned: {pins['files_count']}, {pins['files_sha256']})"
        )
    for rel, key in (("LICENSE", "license_sha256"), ("NOTICE", "notice_sha256")):
        if files[rel]["sha256"] != pins[key]:
            raise GenerateError(f"{rel} is not the file pins.json's {key} names")
    check_layout(files)
    return files


# ------------------------------------------------------------------------------ per task


def compose_template_sha256(task_id: str, data: bytes) -> str:
    """A compose file's digest with its task id replaced by ``{task_id}``."""
    return hashlib.sha256(data.replace(task_id.encode("utf-8"), b"{task_id}")).hexdigest()


def pinned_reference(ref: str, images: dict[str, str]) -> str:
    if ref not in images:
        raise GenerateError(f"image {ref!r} has no reviewed digest in pins.json")
    repository = ref.rsplit(":", 1)[0]
    return f"{repository}@{images[ref]}"


def pin_dockerfile(text: str, images: dict[str, str]) -> tuple[str, list[str]]:
    """Rewrite every external image reference (``FROM`` and ``COPY``/``ADD --from=``) to
    ``<repository>@<digest>`` from ``images``. A stage alias, a stage index and ``scratch`` stay;
    a line continuation inside an instruction keeps its bytes. Returns (text, references used)."""
    stages: set[str] = set()
    used: list[str] = []
    out: list[str] = []
    continued = False
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        if continued:
            # Inside an instruction's continuation (a blank or comment line does not end it).
            out.append(line)
            stripped = body.strip()
            continued = not stripped or stripped.startswith("#") or stripped.endswith("\\")
            continue
        continued = body.rstrip().endswith("\\") and not body.lstrip().startswith("#")
        match = _FROM.match(body)
        if match:
            prefix, flags, ref, rest = match.groups()
            alias = _ALIAS.search(rest)
            if ref.lower() != "scratch" and ref not in stages:
                if "$" in ref or "@" in ref:
                    raise GenerateError(f"FROM {ref!r} is not a plain reference")
                used.append(ref)
                ref = pinned_reference(ref, images)
            if alias:
                stages.add(alias.group(1))
            out.append(f"{prefix}{flags}{ref}{rest}{ending}")
            continue
        match = _COPY_FROM.match(body)
        if match:
            prefix, ref = match.groups()
            if ref not in stages and not ref.isdigit():
                if "$" in ref or "@" in ref:
                    raise GenerateError(f"--from={ref!r} is not a plain reference")
                used.append(ref)
                body = prefix + pinned_reference(ref, images) + body[match.end() :]
            out.append(body + ending)
            continue
        out.append(line)
    return "".join(out), used


def read_verified(mirror: Path, rel: str, files: dict[str, dict[str, Any]]) -> bytes:
    """A mirror file's bytes, read once and checked against the verified map."""
    with _open_regular(mirror, rel) as handle:
        data = handle.read()
    entry = files[rel]
    if len(data) != entry["bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise GenerateError(f"{_where(rel)}: a file changed since the mirror was verified")
    return data


def write_task(
    mirror: Path,
    stage: Path,
    task_id: str,
    files: dict[str, dict[str, Any]],
    pins: dict[str, Any],
) -> dict[str, Any]:
    """Write one task directory from the verified map; return its facts (no content)."""
    prefix = f"tasks/{task_id}/"
    rels = sorted(rel[len(prefix) :] for rel in files if rel.startswith(prefix))
    compose = read_verified(mirror, prefix + COMPOSE, files)
    if compose_template_sha256(task_id, compose) != pins["compose_template_sha256"]:
        raise GenerateError(f"{task_id}: its compose file is not the reviewed template")
    task = stage / "tasks" / task_id
    used: list[str] = []
    written = 0
    for rel in rels:
        if rel == COMPOSE:
            continue
        data = read_verified(mirror, prefix + rel, files)
        if rel == DOCKERFILE:
            text, used = pin_dockerfile(data.decode("utf-8"), pins["images"])
            data = text.encode("utf-8")
        target = task.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chmod(target, 0o644)
        written += 1
    if not used:
        raise GenerateError(f"{task_id}: its Dockerfile names no image")
    return {"files": written, "dropped": [COMPOSE], "images": sorted(set(used))}


# ------------------------------------------------------------------------------ archive


def _entries(root: Path) -> Iterator[tuple[str, Path]]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = Path(dirpath) / name
            yield path.relative_to(root).as_posix(), path


def write_archive(stage: Path, out: Path) -> tuple[str, int]:
    """The deterministic archive (the generated tree's form): PAX, entries sorted by path, mtime 0,
    owner 0/0 with empty names, directories 0o755, files 0o644 or 0o755, no other entry type. The
    file is created 0600 as ``<out>.partial``, renamed to ``out`` when complete and removed on any
    failure (it holds the gated tree)."""
    entries = sorted(_entries(stage), key=lambda item: item[0])
    tmp = out.with_name(out.name + ".partial")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        with (
            open(fd, "wb") as handle,
            tarfile.open(fileobj=handle, mode="w", format=tarfile.PAX_FORMAT) as archive,
        ):
            for rel, path in entries:
                st = path.lstat()
                info = tarfile.TarInfo(rel)
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if stat.S_ISDIR(st.st_mode):
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    archive.addfile(info)
                elif stat.S_ISREG(st.st_mode):
                    info.type = tarfile.REGTYPE
                    info.mode = 0o755 if st.st_mode & 0o111 else 0o644
                    info.size = st.st_size
                    with open(path, "rb") as data:
                        archive.addfile(info, data)
                else:
                    raise GenerateError(f"not a file or directory: {_where(rel)}")
        os.replace(tmp, out)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return file_sha256(out)


def upstream_block(pins: dict[str, Any]) -> dict[str, Any]:
    """GENERATED.json's ``upstream``: the dataset pin, the file map's digest (``files_sha256``, the
    canonical JSON of ``{path: {bytes, sha256}}``, checked against the mirror by ``verify_inputs``),
    LICENSE's and NOTICE's digests, the image pins and the reviewed transformations."""
    return {
        "repository": UPSTREAM_REPOSITORY,
        "repo_id": UPSTREAM_REPO_ID,
        "revision": UPSTREAM_REVISION,
        "version": UPSTREAM_VERSION,
        "license": "Apache-2.0",
        "license_sha256": pins["license_sha256"],
        "notice_sha256": pins["notice_sha256"],
        "files_sha256": pins["files_sha256"],
        "images": dict(sorted(pins["images"].items())),
        "transformations": {
            "compose_dropped": pins["compose_template_sha256"],
            "dockerfile_images_pinned": True,
        },
    }


def generate(
    inputs: Path, out: Path, work: Path | None = None, pins_file: Path = PINS_FILE
) -> dict[str, Any]:
    """Generate the set's archive at ``out`` from the verified mirror at ``inputs`` (module
    docstring); return the manifest (``archive_sha256``, ``archive_bytes``, ``generated``) and
    per-task facts. The scratch tree is made in ``work``, by default beside ``out`` (never the
    system temp directory), and removed at the end."""
    pins = load_pins(pins_file)
    files = verify_inputs(inputs, pins)
    parent = work if work is not None else out.parent
    scratch = Path(tempfile.mkdtemp(prefix="cwebench-gen-", dir=parent))
    try:
        os.chmod(scratch, 0o700)
        stage = scratch / "stage"
        facts: dict[str, Any] = {}
        listing = []
        for task_id in task_ids(files):
            facts[task_id] = write_task(inputs, stage, task_id, files, pins)
            listing.append(
                {"task_id": task_id, "tree_sha256": tree_sha256(stage / "tasks" / task_id)}
            )
        generated = {
            "schema": SCHEMA,
            "set_id": SET_ID,
            "generator": {"module": GENERATOR_MODULE, "version": GENERATOR_VERSION},
            "upstream": upstream_block(pins),
            "tasks": listing,
        }
        manifest = stage / "GENERATED.json"
        manifest.write_bytes(canonical_json(generated))
        os.chmod(manifest, 0o644)
        digest, size = write_archive(stage, out)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {"archive_sha256": digest, "archive_bytes": size, "generated": generated, "facts": facts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="write the set's archive from the verified mirror")
    gen.add_argument("--inputs", type=Path, required=True, help="the private mirror's root")
    gen.add_argument("--out", type=Path, required=True)
    gen.add_argument(
        "--work", type=Path, default=None, help="scratch parent (default: --out's directory)"
    )
    gen.add_argument("--pins", type=Path, default=PINS_FILE)
    gen.add_argument("--manifest-out", type=Path, default=None)
    gen.add_argument("--facts-out", type=Path, default=None)
    args = parser.parse_args(argv)
    result = generate(args.inputs, args.out, args.work, args.pins)
    manifest = {k: result[k] for k in ("archive_sha256", "archive_bytes", "generated")}
    if args.manifest_out:
        args.manifest_out.write_bytes(pretty_json(manifest))
    if args.facts_out:
        args.facts_out.write_bytes(pretty_json(result["facts"]))
    print(
        f"{result['archive_sha256']} {result['archive_bytes']} {len(result['generated']['tasks'])} tasks"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
