"""The runner image recipe.

``build_runner_image`` builds one runner image on a builder VM (live) and writes its
OCI archive and its runner build record; every external command goes through the batch's
``CommandExecutor`` (``SubprocessExecutor`` on the VM, a fake in the tests):

1. **Context.** ``src/`` is ``git archive`` of the source commit; ``tasks/`` the baked task trees
   (every candidate task at its pin, ``catalog/materialize.py harbor``), with
   ``task-images.json``: the task images' build records and import rows the plan supplies, each
   verified against an identity the candidate names and together covering every such identity,
   from which the runner TD's pre-use check derives every sandbox's runtime block;
   ``chutes-runner-td`` the isolated entry.
2. **Stage image.** ``deploy/runner-image/Containerfile`` (base and uv by digest), pushed to an
   OCI archive; ``/opt/runner`` and the entry are read back out of its layers (whiteouts
   applied) into a local root.
   The environment's lock installs the e2ee extra's chutes-attest from the reviewed wheel the
   source tree carries (``wheels/``): ``stage_context`` checks every wheel the lock names by path
   is in ``src/`` with the sha256 the lock records (``staged_wheels``), and ``uv sync --frozen``
   refuses other bytes.
3. **Closure checks** (``tools/check_runner_closure.py``), the **cache probe**
   (``tools/runner_cache_probe.py``, run in a container of the stage image with networking
   disabled) and the **in-TD verifiers** (``tools/check_runner_verifiers.py``, the same way: the
   runner's own loader of chutes-attest, dcap-qvl, PyJWT with the pinned nv-attest policy, and
   pqcrypto). Any failed check stops the build.
4. **Record.** ``tasks[]`` from the baked trees (``runner_record.task_entries``), the closure
   manifest over ``/opt/runner`` and the entry, the payloads and exceptions the closure check
   reports, the CA bundle digest (certifi's, which the gate reads), the lock digest and the
   inputs. The baked view (no ``image``, ``checks``, ``builder``) becomes the image's last
   layer (``RECORD_LAYER``); the final archive gives ``image``; the full record is validated
   and written beside the archive.

**The QA image** (``harness`` ``qa``, ``sandbox/runner/qa``) is the same recipe over
``envs/qa`` (the runner's own package and its in-TD verifiers, no agent harness): it bakes no task,
set or task image (a QA run's items come from the API's pack store), so its plan's tasks root is
an empty directory and its task images are empty; the record's ``tasks`` and ``inputs`` are empty,
and the image's ``task-images.json`` names no build or import. Its closure check refuses any baked
task, and its cache probe imports the QA run's modules offline in the stage image.

The rootless ``buildah run`` of the probe has no read-only root flag, so the probe's read-only
posture is the runner TD's, not reproduced here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from chutes_sandboxes.canonical import NonCanonicalValue, canonical_sha256
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder import runner_record as rr
from chutes_sandboxes_builder.batch import PLATFORM, CommandExecutor, CommandFailed

ROOT = Path(__file__).resolve().parents[3]
CONTAINERFILE = ROOT / "deploy/runner-image/Containerfile"
ENTRY_FILE = ROOT / "deploy/runner-image/chutes-runner-td"
CLOSURE_TOOL = ROOT / "tools/check_runner_closure.py"
PROBE_TOOL = ROOT / "tools/runner_cache_probe.py"
PROBE_SCHEMA = "chutes.sandbox-runner-cache-probe.v1"
VERIFIER_TOOL = ROOT / "tools/check_runner_verifiers.py"
VERIFIER_SCHEMA = "chutes.sandbox-runner-verifiers.v1"
# The e2ee extra's in-TD verifier that is not on PyPI: the lock must install it from a wheel the
# staged source tree carries.
STAGED_WHEEL_PACKAGES = ("chutes-attest",)
ENTRY = "/usr/local/bin/chutes-runner-td"
CLOSURE_ROOTS = (rr.IMAGE_ROOT, ENTRY)
CA_BUNDLE_SUFFIX = "/site-packages/certifi/cacert.pem"
# The record layer: the baked view at td_main's RECORD_PATH, read-only, over the stage image.
RECORD_LAYER = "FROM {stage}\nCOPY --chmod=0444 runner-build-record.json {path}\n"
_PINNED = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_VM = re.compile(r"^sbx-tb-[0-9]{1,4}$")

# Redistributed inputs named in the record besides the candidate catalog's sets, each with its
# redistribution status.
PACKAGE_INPUTS: dict[str, list[dict[str, Any]]] = {
    "harbor": [
        {
            "name": "Harbor 0.25.0, including the Terminus-2 agent",
            "repository": "https://pypi.org/project/harbor/0.25.0/",
            "commit": None,
            "tree_sha256": None,
            "redistribution": "permitted",
        },
    ],
    # The QA image installs no agent harness and bakes no set.
    "qa": [],
}


class RunnerBuildFailed(RuntimeError):
    """The runner image was not built, or a check refused it; nothing is written."""


@dataclass
class RunnerPlan:
    harness: str
    base: str  # python:3.12-slim-bookworm@sha256:<pinned>
    uv_image: str  # ghcr.io/astral-sh/uv:<version>@sha256:<pinned>
    source_repository: str
    source_commit: str
    repo: Path  # the source checkout ``git archive`` reads
    candidate: dict[str, Any]  # the private candidate catalog, pinned by the caller (QA: unread)
    # {builds: {record sha256: build record}, imports: {import id: the API's import row}}: the
    # candidate's task images' metadata (SL-14 records, SL-18 rows), baked for the TD's
    # pre-use runtime check
    task_images: Mapping[str, Any]
    tasks_root: Path  # the baked task trees
    mirror: str  # the runtime's measured :5002 endpoint (required; no stack default)
    vm: str
    work_dir: Path
    out_dir: Path
    python: str = "python3"  # the builder's interpreter for the closure check
    image_tasks_root: str = rr.IMAGE_TASKS_ROOT
    clock: Callable[[], str] = field(
        default=lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def check(self) -> None:
        problems = []
        if self.harness not in rr.HARNESSES:
            problems.append(f"harness {self.harness!r}")
        for name in ("base", "uv_image"):
            if not _PINNED.match(getattr(self, name)):
                problems.append(f"{name} must be pinned by digest")
        if not _COMMIT.match(self.source_commit):
            problems.append("source_commit must be a full commit id")
        if not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]{1,5}", self.mirror or ""):
            problems.append("mirror must be host:port")
        if not _VM.match(self.vm):
            problems.append("vm must be sbx-tb-<n>")
        if self.harness == rr.QA_HARNESS:
            if not self.tasks_root.is_dir() or any(self.tasks_root.iterdir()):
                problems.append("a QA image bakes no task: its tasks root is an empty directory")
            if set(self.task_images) - {"builds", "imports"} or any(self.task_images.values()):
                problems.append("a QA image bakes no task image")
        if problems:
            raise RunnerBuildFailed("runner plan refused: " + "; ".join(problems))

    @property
    def repository(self) -> str:
        return rr.RUNNER_REPOSITORY_PREFIX + self.harness

    @property
    def stage_name(self) -> str:
        return f"localhost/{self.repository}-stage"


def record_inputs(plan: RunnerPlan) -> list[dict[str, Any]]:
    """The record's ``inputs``: each candidate set of the harness (unresolved) and the named
    packages. A QA image bakes no set and names no package: none."""
    if plan.harness == rr.QA_HARNESS:
        return [dict(item) for item in PACKAGE_INPUTS[plan.harness]]
    inputs = []
    for item in plan.candidate["sets"]:
        if item["harness"] != plan.harness:
            continue
        source = item["source"]
        inputs.append(
            {
                "name": item["set_id"],
                "repository": source["repository"],
                "commit": source["commit"],
                "tree_sha256": None,
                "redistribution": "unresolved",
            }
        )
    return inputs + [dict(item) for item in PACKAGE_INPUTS[plan.harness]]


# ------------------------------------------------------------------------- the context

TASK_IMAGES_FILE = "task-images.json"  # td_main.TASK_IMAGES_FILE, under the tasks root


def task_images_doc(plan: RunnerPlan) -> dict[str, Any]:
    """The baked ``{builds, imports}``: every build record keyed by its canonical sha256, which
    an identity of the candidate names; every import row keyed by its import id and equal to a
    candidate import identity's repository, digest and source reference (and its id, when the
    identity names one). Anything else refuses the build, and so does a plan lacking the record
    of any candidate build identity or a row for any candidate import identity, matched the same
    way: the TD refuses every identity it has no metadata for.
    A QA image bakes none (``RunnerPlan.check``
    refuses a QA plan that brings any): the TD creates no sandbox for a QA run."""
    if plan.harness == rr.QA_HARNESS:
        return {"builds": {}, "imports": {}}

    def is_row_of(import_id: str, row: Any, identity: Mapping[str, Any]) -> bool:
        return (
            isinstance(row, dict)
            and all(
                row.get(k) == identity.get(k)
                for k in ("repository", "manifest_digest", "source_reference")
            )
            and str(identity.get("import_id", import_id)) == import_id
        )

    names: set[str] = set()
    imported: list[Mapping[str, Any]] = []
    for item in plan.candidate["sets"]:
        for task in item.get("tasks") or []:
            for identity in (task.get("images") or {}).values():
                if not isinstance(identity, Mapping):
                    continue
                if identity.get("kind") == "build":
                    names.add(str(identity.get("build_record_sha256")))
                elif identity.get("kind") == "import":
                    imported.append(identity)
    problems = []
    if set(plan.task_images) - {"builds", "imports"}:
        problems.append("task_images holds only builds and imports")
    builds = dict(plan.task_images.get("builds") or {})
    imports = {str(k): v for k, v in (plan.task_images.get("imports") or {}).items()}
    for sha, record in builds.items():
        try:
            named = sha in names and isinstance(record, dict) and canonical_sha256(record) == sha
        except NonCanonicalValue:
            named = False
        if not named:
            problems.append(f"build record {sha[:12]} is not a candidate's, by its digest")
    for import_id, row in imports.items():
        if not any(is_row_of(import_id, row, i) for i in imported):
            problems.append(f"import row {import_id} is not a candidate import")
    for sha in sorted(names - set(builds)):
        problems.append(f"the plan lacks the build record of candidate build {sha[:12]}")
    for identity in imported:
        if not any(is_row_of(import_id, row, identity) for import_id, row in imports.items()):
            problems.append(
                "the plan lacks an import row for candidate import "
                f"{identity.get('repository')}@{identity.get('manifest_digest')}"
            )
    if problems:
        raise RunnerBuildFailed("task images refused: " + "; ".join(problems[:8]))
    return {"builds": dict(sorted(builds.items())), "imports": dict(sorted(imports.items()))}


def staged_wheels(src: Path, harness: str) -> list[dict[str, str]]:
    """Every wheel ``envs/<harness>/uv.lock`` installs from a path, checked in the staged source
    tree ``src`` (the build context's ``src/``): inside it, a file whose sha256 is the one the lock
    records. ``STAGED_WHEEL_PACKAGES`` (the e2ee extra's chutes-attest, which no index serves)
    must be among them. Returns ``[{name, path, sha256}]``; anything else refuses the build."""
    env = src / "envs" / harness
    try:
        lock = tomllib.loads((env / "uv.lock").read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RunnerBuildFailed(
            f"envs/{harness}/uv.lock unreadable ({type(exc).__name__})"
        ) from None
    root = src.resolve()
    found: list[dict[str, str]] = []
    problems: list[str] = []
    for package in lock.get("package") or []:
        path = (package.get("source") or {}).get("path")
        if not isinstance(path, str) or not path.endswith(".whl"):
            continue
        name = str(package.get("name"))
        hashes = [w.get("hash") for w in package.get("wheels") or [] if isinstance(w, dict)]
        target = (env / path).resolve()
        if root not in target.parents:
            problems.append(f"{name}: {path} is outside the source tree")
        elif len(hashes) != 1 or not str(hashes[0]).startswith("sha256:"):
            problems.append(f"{name}: the lock records no one sha256 for {path}")
        elif not target.is_file():
            problems.append(f"{name}: {path} is not in the source tree")
        elif "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest() != hashes[0]:
            problems.append(f"{name}: {path} is not the wheel the lock records")
        else:
            rel = target.relative_to(root).as_posix()
            found.append({"name": name, "path": rel, "sha256": str(hashes[0])[7:]})
    for name in STAGED_WHEEL_PACKAGES:
        if not any(item["name"] == name for item in found):
            problems.append(f"envs/{harness}/uv.lock installs no {name} from the source tree")
    if problems:
        raise RunnerBuildFailed("staged wheels refused: " + "; ".join(sorted(set(problems))))
    return found


def stage_context(plan: RunnerPlan, ex: CommandExecutor) -> Path:
    context = plan.work_dir / "context"
    if context.exists():
        shutil.rmtree(context)
    (context / "src").mkdir(parents=True)
    archive = plan.work_dir / "source.tar"
    ex.run(
        [
            "git",
            "-C",
            str(plan.repo),
            "archive",
            "--format=tar",
            "-o",
            str(archive),
            plan.source_commit,
        ]
    )
    with tarfile.open(archive) as tf:
        tf.extractall(context / "src", filter="data")
    archive.unlink()
    staged_wheels(context / "src", plan.harness)
    shutil.copytree(plan.tasks_root, context / "tasks", symlinks=True)
    (context / "tasks" / TASK_IMAGES_FILE).write_bytes(
        json.dumps(task_images_doc(plan), sort_keys=True, indent=1).encode() + b"\n"
    )
    shutil.copy2(ENTRY_FILE, context / "chutes-runner-td")
    return context


# ------------------------------------------------------------------ reading the stage image


def _member_path(name: str) -> PurePosixPath | None:
    path = PurePosixPath(name.removeprefix("./").lstrip("/"))
    if not path.parts or ".." in path.parts:
        return None
    return path


def _inside(rootfs: Path, path: PurePosixPath) -> Path:
    """``rootfs/path`` with no symbolic link among its parents (nothing is written through a
    link, so nothing lands outside ``rootfs``)."""
    target = rootfs
    for part in path.parts[:-1]:
        target = target / part
        if target.is_symlink():
            raise RunnerBuildFailed(f"a layer writes through the link {target}")
    return target / path.parts[-1]


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def extract_rootfs(archive: Path, rootfs: Path, prefixes: Sequence[str] = CLOSURE_ROOTS) -> None:
    """The members of every layer at or under ``prefixes`` (image paths), in layer order with
    OCI whiteouts applied, into ``rootfs``: regular files with their permission bits,
    directories, symbolic links and hard links (copied). Any other member type is refused."""
    wanted = [PurePosixPath(p.lstrip("/")) for p in prefixes]

    def selected(path: PurePosixPath) -> bool:
        return any(path == w or w in path.parents for w in wanted)

    rootfs.mkdir(parents=True, exist_ok=True)
    for layer in oci.iter_layers(archive):
        for member in layer:
            if member.name in (".", "./") and member.isdir():
                continue  # the layer's own root directory (Debian bases begin with it); not selected
            path = _member_path(member.name)
            if path is None:
                raise RunnerBuildFailed(f"unsafe member name {member.name!r}")
            name = path.name
            if name.startswith(".wh."):
                parent = path.parent
                if not selected(parent) and not selected(parent / name[4:]):
                    continue
                if name == ".wh..wh..opq":
                    directory = _inside(rootfs, parent / "x").parent
                    if directory.is_dir() and not directory.is_symlink():
                        for child in directory.iterdir():
                            _remove(child)
                else:
                    _remove(_inside(rootfs, parent / name[4:]))
                continue
            if not selected(path):
                continue
            target = _inside(rootfs, path)
            if member.isdir():
                if target.is_symlink() or target.is_file():
                    target.unlink()
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, (member.mode & 0o777) | 0o700)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            _remove(target)
            if member.issym():
                os.symlink(member.linkname, target)
            elif member.islnk():
                source = _member_path(member.linkname)
                if source is None or not selected(source):
                    raise RunnerBuildFailed(f"hard link {member.name} leaves the closure")
                source_path = _inside(rootfs, source)
                if not source_path.is_file() or source_path.is_symlink():
                    raise RunnerBuildFailed(f"hard link {member.name} names no extracted file")
                shutil.copyfile(source_path, target)
                os.chmod(target, stat.S_IMODE(source_path.stat().st_mode))
            elif member.isfile():
                handle = layer.extractfile(member)
                assert handle is not None
                with open(target, "wb") as out:
                    shutil.copyfileobj(handle, out, 1 << 20)
                os.chmod(target, member.mode & 0o7777)
            else:
                raise RunnerBuildFailed(f"special member {member.name} in the runner image")


def interpreter_version(config: Mapping[str, Any]) -> str:
    """The base image's CPython version from its configuration (``PYTHON_VERSION``)."""
    for item in ((config.get("config") or {}).get("Env")) or []:
        key, _, value = str(item).partition("=")
        if key == "PYTHON_VERSION" and value:
            return value
    raise RunnerBuildFailed("the image configuration names no PYTHON_VERSION")


# ------------------------------------------------------------------------------ the build


def _build(
    ex: CommandExecutor, argv_tail: Sequence[str], file: Path, tag: str, context: Path
) -> None:
    ex.run(
        [
            "buildah",
            "build",
            "--timestamp",
            "0",
            "--platform",
            PLATFORM,
            *argv_tail,
            "--file",
            str(file),
            "--tag",
            tag,
            str(context),
        ]
    )


def _push(ex: CommandExecutor, tag: str, archive: Path) -> None:
    if archive.exists():
        archive.unlink()
    ex.run(["buildah", "push", tag, f"oci-archive:{archive}"])
    if not archive.is_file():
        raise RunnerBuildFailed(f"no OCI archive was written for {tag}")


def run_closure_check(plan: RunnerPlan, ex: CommandExecutor, rootfs: Path) -> dict[str, Any]:
    argv = [
        plan.python,
        "-I",
        "-B",
        str(CLOSURE_TOOL),
        "--harness",
        plan.harness,
        "--rootfs",
        str(rootfs),
        "--tasks-root",
        str(plan.tasks_root),
    ]
    try:
        out = ex.run(argv)
    except CommandFailed as exc:
        raise RunnerBuildFailed(f"closure check failed: {exc}") from None
    report = json.loads(out)
    if not all(report["checks"].values()) or report["problems"]:
        raise RunnerBuildFailed(f"closure check failed: {report['problems'][:8]}")
    return report


def run_cache_probe(plan: RunnerPlan, ex: CommandExecutor) -> dict[str, Any]:
    """The cache probe in a container of the stage image, networking disabled, the probe tool
    mounted read-only."""
    container = (
        ex.run(["buildah", "from", "--pull=never", plan.stage_name]).strip().splitlines()[-1]
    )
    try:
        out = ex.run(
            [
                "buildah",
                "run",
                "--network=none",
                "--volume",
                f"{PROBE_TOOL}:/probe/runner_cache_probe.py:ro",
                container,
                "--",
                "/opt/runner/.venv/bin/python",
                "-I",
                "-B",
                "/probe/runner_cache_probe.py",
                "--harness",
                plan.harness,
            ]
        )
    except CommandFailed as exc:
        # The probe exits 1 when it fails, its report on stdout: keep that report.
        failed = _failed_probe_report(exc.stdout)
        if failed is None:
            raise RunnerBuildFailed(f"the cache probe did not run: {exc}") from None
        return failed
    finally:
        ex.run(["buildah", "rm", container])
    report = json.loads(out.strip().splitlines()[-1])
    if report.get("schema") != PROBE_SCHEMA:
        raise RunnerBuildFailed("the cache probe printed no report")
    return report


def run_verifier_check(plan: RunnerPlan, ex: CommandExecutor) -> dict[str, Any]:
    """The in-TD verifiers in a container of the stage image, networking disabled, the check
    mounted read-only, run by the runner's interpreter as the TD runs it:
    without chutes-attest, dcap-qvl, PyJWT with the pinned nv-attest policy, or pqcrypto every
    Chutes TEE run would stop ``model_attestation_unavailable``, so the build stops."""
    container = (
        ex.run(["buildah", "from", "--pull=never", plan.stage_name]).strip().splitlines()[-1]
    )
    try:
        out = ex.run(
            [
                "buildah",
                "run",
                "--network=none",
                "--volume",
                f"{VERIFIER_TOOL}:/probe/check_runner_verifiers.py:ro",
                container,
                "--",
                "/opt/runner/.venv/bin/python",
                "-I",
                "-B",
                "/probe/check_runner_verifiers.py",
            ]
        )
    except CommandFailed as exc:
        raise RunnerBuildFailed(
            f"the runner's in-TD verifiers are missing: {exc.stdout.strip()[-2000:] or exc}"
        ) from None
    finally:
        ex.run(["buildah", "rm", container])
    lines = out.strip().splitlines()
    try:
        report = json.loads(lines[-1]) if lines else None
    except ValueError:
        report = None
    if not isinstance(report, dict) or report.get("schema") != VERIFIER_SCHEMA:
        raise RunnerBuildFailed("the in-TD verifier check printed no report")
    if report.get("passed") is not True:
        raise RunnerBuildFailed(f"the runner's in-TD verifiers are missing: {report}")
    return report


def _failed_probe_report(stdout: str) -> dict[str, Any] | None:
    """The report a failed probe printed last (``passed`` false), or None."""
    lines = stdout.strip().splitlines()
    try:
        report = json.loads(lines[-1]) if lines else None
    except ValueError:
        return None
    if isinstance(report, dict) and report.get("schema") == PROBE_SCHEMA:
        return report if report.get("passed") is False else None
    return None


def ca_bundle_sha256(closure: Mapping[str, Any]) -> str:
    """certifi's bundle in the runner's environment (the gate's CA, ``gate._default_ssl``)."""
    found = [
        item
        for item in closure["files"]
        if item["path"].startswith(rr.IMAGE_ROOT + "/.venv/")
        and item["path"].endswith(CA_BUNDLE_SUFFIX)
    ]
    if len(found) != 1:
        raise RunnerBuildFailed(f"expected one certifi bundle in the image, found {len(found)}")
    return str(found[0]["sha256"])


def build_runner_image(plan: RunnerPlan, ex: CommandExecutor) -> tuple[dict[str, Any], Path]:
    """Build, check, record. Returns the validated record and the final OCI archive; writes
    ``<out>/runner-<harness>.oci.tar`` and ``<out>/runner-<harness>.record.json``."""
    plan.check()
    started_at = plan.clock()
    plan.work_dir.mkdir(parents=True, exist_ok=True)
    plan.out_dir.mkdir(parents=True, exist_ok=True)
    try:
        tasks = rr.task_entries(
            plan.candidate, plan.harness, plan.tasks_root, image_tasks_root=plan.image_tasks_root
        )
    except rr.RunnerRecordError as exc:
        raise RunnerBuildFailed(str(exc)) from None
    context = stage_context(plan, ex)
    build_args = [
        "--build-arg",
        f"BASE={plan.base}",
        "--build-arg",
        f"UV_IMAGE={plan.uv_image}",
        "--build-arg",
        f"HARNESS={plan.harness}",
    ]
    _build(ex, build_args, CONTAINERFILE, plan.stage_name, context)
    stage_archive = plan.work_dir / "stage.oci.tar"
    _push(ex, plan.stage_name, stage_archive)
    rootfs = plan.work_dir / "rootfs"
    if rootfs.exists():
        shutil.rmtree(rootfs)
    extract_rootfs(stage_archive, rootfs)
    version = interpreter_version(oci.image_config(stage_archive))
    stage_archive.unlink()
    report = run_closure_check(plan, ex, rootfs)
    probe = run_cache_probe(plan, ex)
    if not probe.get("passed"):
        # r3's baked caches would apply; this recipe builds only the cache-free image,
        # so a failed probe stops the build for the operator's decision. The whole report stays
        # in the failure, the build log the step's cache_probe evidence comes from.
        raise RunnerBuildFailed(f"the cache probe failed: {json.dumps(probe, sort_keys=True)}")
    run_verifier_check(plan, ex)
    closure = rr.closure_manifest(rootfs, CLOSURE_ROOTS)
    lock = context / "src" / "envs" / plan.harness / "uv.lock"
    record_body = {
        "source": {"repository": plan.source_repository, "commit": plan.source_commit},
        "base": {"reference": plan.base, "manifest_digest": plan.base.split("@", 1)[1]},
        "interpreter_version": version,
        "locks": [
            {
                "path": f"envs/{plan.harness}/uv.lock",
                "sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            }
        ],
        "inputs": record_inputs(plan),
        "tasks": tasks,
        "payloads": report["payloads"],
        "guard_exceptions": report["guard_exceptions"],
        "caches": "none",
        "ca_bundle_sha256": ca_bundle_sha256(closure),
        "closure": closure,
    }
    checks = dict(report["checks"], cache_probe=True)
    placeholder_image = {
        "mirror": plan.mirror,
        "repository": plan.repository,
        "manifest_digest": "sha256:" + "0" * 64,
        "config_digest": "sha256:" + "0" * 64,
        "platform": PLATFORM,
        "uncompressed_bytes": 1,
    }
    builder = {
        "vm": plan.vm,
        "started_at": started_at,
        "ended_at": started_at,
        "chutes_sandboxes_commit": plan.source_commit,
    }
    draft = _record(plan, record_body, placeholder_image, checks, builder)
    layer_dir = plan.work_dir / "record-layer"
    if layer_dir.exists():
        shutil.rmtree(layer_dir)
    layer_dir.mkdir()
    (layer_dir / "runner-build-record.json").write_bytes(rr.record_file_bytes(rr.baked_view(draft)))
    containerfile = layer_dir.parent / "record-layer.Containerfile"
    containerfile.write_text(RECORD_LAYER.format(stage=plan.stage_name, path=rr.BAKED_RECORD_PATH))
    final = f"localhost/{plan.repository}"
    _build(ex, [], containerfile, final, layer_dir)
    archive = plan.out_dir / f"runner-{plan.harness}.oci.tar"
    _push(ex, final, archive)
    try:
        image, size = oci.verify_image(archive, platform=PLATFORM)
    except oci.OciError as exc:
        raise RunnerBuildFailed(f"the runner image archive: {exc}") from None
    builder["ended_at"] = plan.clock()
    record = _record(
        plan,
        record_body,
        dict(
            placeholder_image,
            manifest_digest=image.manifest_digest,
            config_digest=image.config_digest,
            uncompressed_bytes=size,
        ),
        checks,
        builder,
    )
    rr.check_baked(record, json.loads((layer_dir / "runner-build-record.json").read_bytes()))
    (plan.out_dir / f"runner-{plan.harness}.record.json").write_bytes(rr.record_file_bytes(record))
    shutil.rmtree(rootfs)
    return record, archive


def _record(
    plan: RunnerPlan,
    body: Mapping[str, Any],
    image: Mapping[str, Any],
    checks: Mapping[str, bool],
    builder: Mapping[str, str],
) -> dict[str, Any]:
    try:
        return rr.make_runner_record(
            harness=plan.harness,
            image=image,
            source=body["source"],
            base=body["base"],
            interpreter_version=body["interpreter_version"],
            locks=body["locks"],
            inputs=body["inputs"],
            tasks=body["tasks"],
            payloads=body["payloads"],
            guard_exceptions=body["guard_exceptions"],
            caches=body["caches"],
            ca_bundle_sha256=body["ca_bundle_sha256"],
            closure=body["closure"],
            checks=checks,
            builder=builder,
        )
    except rr.RunnerRecordError as exc:
        raise RunnerBuildFailed(f"the runner build record: {exc}") from None
