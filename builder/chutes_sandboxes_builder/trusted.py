"""The trusted side of a build batch, run on the API VM by the fetch-and-push script.

A builder is assumed compromisable, so nothing it returns names a push
target or is trusted before checking:

- ``receive`` reads the copied-off tar stream as an unprivileged process and writes only flat,
  regular ``<task>.<variant>.oci.tar`` / ``.record.json`` files; links, directories, devices,
  odd names, oversized extension headers, a transfer over ``MAX_RECEIVED`` or one that would
  leave less than ``MIN_FREE_AFTER`` free refuse the whole transfer, and what was written is
  removed.
- ``verify_artifact`` takes the expected ``(set, task, variant)`` from the operator's command
  line, requires a catalog task at its pin (a listed task, or a task of the candidate catalog,
  whose tree the record must then carry), validates the SL-14 record against it and
  ``repository_for(...)``, checks the archive's whole artifact graph locally (manifest,
  configuration blob and platform, every layer's size and digest; ``oci.verify_image``),
  compares its digests and uncompressed size with the record, and reruns the
  leak check against the materialized task's tests. With the set's exact-file exception list
  (by path and pinned sha256; leakexceptions.py), an agent image's listed overlaps pass and must
  equal the record's ``test_file_overlap``. An openshell_ready record's ``openshell`` must be what
  the archive holds (its WorkingDir, each agent CLI executable's bytes and the pinned tarballs;
  ``recipes.openshell.verify_statement``).
  The push destination it returns is derived from the expected names, never from the record.
  Every archive parse is streamed and capped (``chutes_sandboxes_builder.oci``), because it runs
  on the API host; the fetch-and-push script also bounds the process.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tarfile
from pathlib import Path
from typing import IO, Any

import jsonschema

from chutes_sandboxes.archives import ArchiveRefused, CappedTarInfo
from chutes_sandboxes.catalog import CatalogError
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder.build import BuildInputError, catalog_input
from chutes_sandboxes_builder.leakcheck import LeakFound, TaskTestsIndex, enforce
from chutes_sandboxes_builder.leakexceptions import LeakExceptions, LeakExceptionsRefused
from chutes_sandboxes_builder.recipes import openshell
from chutes_sandboxes_builder.record import repository_for, validate_record

ARTIFACT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}\.(oci\.tar|record\.json)$")
MAX_ARTIFACTS = 1000
# The API VM has a 200 GB disk shared with the API, its database and the registry: one
# transfer stays well under it, and never leaves less than MIN_FREE_AFTER free.
MAX_RECEIVED = 64 * 1024**3
MIN_FREE_AFTER = 8 * 1024**3
MAX_RECORD = 64 * 1024
_CHUNK = 1 << 20


class ArtifactRefused(Exception):
    """An artifact from the builder fails a trusted-side check; nothing is pushed."""


def receive(stream: IO[bytes], out_dir: Path) -> list[str]:
    """Write the builder's tar stream into ``out_dir`` as flat regular files only."""
    out_dir = Path(out_dir)
    if not out_dir.is_dir() or out_dir.is_symlink():
        raise ArtifactRefused("the receiving directory must exist and be a directory")
    written: list[str] = []
    try:
        _receive_into(stream, out_dir, written)
    except BaseException:
        for name in written:
            (out_dir / name).unlink(missing_ok=True)
        raise
    return written


def _receive_into(stream: IO[bytes], out_dir: Path, written: list[str]) -> None:
    total = 0
    try:
        with tarfile.open(fileobj=stream, mode="r|", tarinfo=CappedTarInfo) as tf:
            for count, member in enumerate(tf):
                if count >= MAX_ARTIFACTS:
                    raise ArtifactRefused("too many members")
                name = member.name[2:] if member.name.startswith("./") else member.name
                if member.isdir() and name in ("", "."):
                    continue
                if not member.isreg():
                    raise ArtifactRefused(f"not a regular file: {member.name!r}")
                if "/" in name or not ARTIFACT_NAME.match(name):
                    raise ArtifactRefused(f"unexpected artifact name: {member.name!r}")
                if name.endswith(".record.json") and member.size > MAX_RECORD:
                    raise ArtifactRefused(f"record too large: {name}")
                total += member.size
                if total > MAX_RECEIVED:
                    raise ArtifactRefused("transfer over the size cap")
                if shutil.disk_usage(out_dir).free - member.size < MIN_FREE_AFTER:
                    raise ArtifactRefused("the transfer would leave too little free space")
                source = tf.extractfile(member)
                if source is None:
                    raise ArtifactRefused(f"unreadable member: {name}")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                fd = os.open(out_dir / name, flags, 0o600)
                written.append(name)  # ours from here: removed if the transfer is refused
                with os.fdopen(fd, "wb") as out:
                    while chunk := source.read(_CHUNK):
                        out.write(chunk)
    except ArchiveRefused as exc:
        raise ArtifactRefused(f"bad transfer: {exc}") from None
    except (tarfile.TarError, FileExistsError) as exc:
        raise ArtifactRefused(f"bad transfer: {type(exc).__name__}") from None


def _regular(path: Path) -> None:
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        raise ArtifactRefused(f"missing artifact: {path.name}") from None
    if not stat.S_ISREG(mode):
        raise ArtifactRefused(f"not a regular file: {path.name}")


def _tests_index(set_id: str, harness: str, tests_dir: Path | None) -> TaskTestsIndex:
    if harness != "harbor":
        return TaskTestsIndex()
    try:
        return _harbor_tests_index(set_id, tests_dir)
    except OSError as exc:
        # The verifier runs as nobody: a tasks root it cannot traverse or read (one under
        # /root, or written with umask 077) is a clear refusal, never a traceback.
        raise ArtifactRefused(
            f"the materialized task's tests/ is not readable by the verifier "
            f"({type(exc).__name__}): make <tasks-root> readable by nobody"
        ) from None


def _harbor_tests_index(set_id: str, tests_dir: Path | None) -> TaskTestsIndex:
    # Path.is_dir says no to a root this process cannot reach, from Python 3.14 on.
    try:
        found = tests_dir is not None and stat.S_ISDIR(os.stat(tests_dir).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        found = False
    if tests_dir is None or not found:
        raise ArtifactRefused("the materialized task's tests/ is required for the leak check")
    patch: str | bytes | None = None
    if set_id == "swebench-pro-v2":
        # Pro V2's test patch is a file of tests/ (recipes/swebench_pro.py); its text is
        # searched in every layer as Verified's config.json test_patch is.
        test_patch = tests_dir / "test_patch.patch"
        patch = test_patch.read_bytes() if test_patch.is_file() else None
        if not patch or not patch.strip():
            raise ArtifactRefused("swebench-pro-v2 tests/test_patch.patch is missing or empty")
    if set_id == "deepswe-1-1":
        # DeepSWE v1.1: as the builder (batch.tests_index), tests/test.patch.
        test_patch = tests_dir / "test.patch"
        patch = test_patch.read_bytes() if test_patch.is_file() else None
        if not patch or not patch.strip():
            raise ArtifactRefused("deepswe-1-1 tests/test.patch is missing or empty")
    if set_id in ("swebench-verified", "swebench-multilingual"):
        # SWE-bench Multilingual as the builder (batch.tests_index):
        # config.json's test_patch text is searched in every layer.
        config = tests_dir / "config.json"
        patch = json.loads(config.read_text()).get("test_patch") if config.is_file() else None
        if not patch:
            raise ArtifactRefused(f"{set_id} tests/config.json has no test_patch")
    return TaskTestsIndex.from_dir(tests_dir, patch)


def verify_artifact(
    *,
    catalog: dict[str, Any],
    set_id: str,
    task_id: str,
    variant: str,
    archive: Path,
    record_path: Path,
    tests_dir: Path | None,
    leak_exceptions: Path | None = None,
    leak_exceptions_sha256: str | None = None,
) -> dict[str, str]:
    """Check one builder artifact on the trusted side; return its push destination.
    ``leak_exceptions`` (with its pinned sha256): the set's exact-file exception list
    (leakexceptions.py); the record's ``test_file_overlap`` must be what the check lets through."""
    try:
        inp = catalog_input(catalog, set_id, task_id)
    except (BuildInputError, CatalogError) as exc:
        raise ArtifactRefused(f"not a catalog task: {exc}") from None
    exceptions: LeakExceptions | None = None
    if (leak_exceptions is None) != (leak_exceptions_sha256 is None):
        raise ArtifactRefused("the exception list needs both its path and its sha256")
    try:
        if leak_exceptions is not None and leak_exceptions_sha256 is not None:
            exceptions = LeakExceptions.load(leak_exceptions, leak_exceptions_sha256)
        exemption = (
            exceptions.exemption(set_id, task_id, variant, inp["commit"]) if exceptions else None
        )
    except LeakExceptionsRefused as exc:
        raise ArtifactRefused(str(exc)) from None
    _regular(archive)
    _regular(record_path)
    if record_path.stat().st_size > MAX_RECORD:
        raise ArtifactRefused("record too large")
    try:
        record = json.loads(record_path.read_bytes())
        validate_record(record)
    except (ValueError, jsonschema.ValidationError) as exc:
        raise ArtifactRefused(f"invalid build record: {str(exc)[:200]}") from None
    expected = repository_for(set_id, task_id, variant)
    named = (record["set_id"], record["task_id"], record["variant"])
    if named != (set_id, task_id, variant) or record["image"]["repository"] != expected:
        raise ArtifactRefused("the record names another set, task, variant or repository")
    source = record["source"]
    if (source["repository"], source["commit"], source["path"]) != (
        inp["repository"],
        inp["commit"],
        inp["path"],
    ):
        raise ArtifactRefused("the record's source is not the catalog pin")
    if inp.get("tree_sha256") is not None and source["tree_sha256"] != inp["tree_sha256"]:
        # Against a candidate catalog the record's tree is the candidate's.
        raise ArtifactRefused("the record's source tree differs from the candidate catalog's")
    try:
        image, uncompressed = oci.verify_image(archive, platform=record["image"]["platform"])
    except (oci.OciError, tarfile.TarError, OSError, ValueError, KeyError) as exc:
        raise ArtifactRefused(f"unreadable archive: {type(exc).__name__}") from None
    if (image.manifest_digest, image.config_digest, uncompressed) != (
        record["image"]["manifest_digest"],
        record["image"]["config_digest"],
        record["image"]["uncompressed_bytes"],
    ):
        raise ArtifactRefused("the archive's digests or size differ from the record")
    if record["tests_included"]:
        # A separate verifier's grader_ready (validate_record admits it nowhere else): the
        # verifier image holds the tests by design and never runs as an agent image.
        return {
            "destination": f"{expected}:r-{record['recipe_sha256'][:12]}",
            "repository": expected,
            "manifest_digest": image.manifest_digest,
        }
    index = _tests_index(set_id, inp["harness"], tests_dir)
    if exemption is not None and exceptions is not None:
        try:  # the entries' tests_paths are the materialized task's files, by sha256 and size
            exceptions.check_tests(set_id, task_id, tests_dir)
        except LeakExceptionsRefused as exc:
            raise ArtifactRefused(str(exc)) from None
    try:
        overlap = enforce(archive, index, exemption)
    except LeakFound as exc:
        raise ArtifactRefused(f"leak check: {'; '.join(exc.findings[:3])}") from None
    except (oci.OciError, tarfile.TarError, OSError, ValueError, KeyError) as exc:
        raise ArtifactRefused(f"unreadable archive: {type(exc).__name__}") from None
    if record.get("test_file_overlap", []) != overlap:
        # The builder's statement of the listed overlaps is checked, never taken.
        raise ArtifactRefused(
            "the record's test_file_overlap is not what the leak check let through"
        )
    if record["variant"] == "openshell_ready":
        # The builder's openshell statement is checked against the archive, never taken.
        try:
            openshell.verify_statement(record, archive, oci.image_config(archive))
        except (oci.OciError, tarfile.TarError, OSError, ValueError, KeyError) as exc:
            raise ArtifactRefused(f"openshell_ready: {str(exc)[:200]}") from None
    return {
        "destination": f"{expected}:r-{record['recipe_sha256'][:12]}",
        "repository": expected,
        "manifest_digest": image.manifest_digest,
    }
