"""The catalog-pinned build batch (runs on a builder VM).

For each catalog task of one set, with the batch's listed variants:

1. **Input.** ``catalog_input`` refuses anything that is not a listed task at a pinned commit.
2. **Fetch.** Harbor sets: one fetch per batch of the set's repository at exactly that commit
   (git, sparse over every task path of the batch, by commit; ``HEAD`` must equal the pin);
   each task's directory is copied out of it. The tree may hold no link that
   leaves it.
   Generated sets (``source.kind`` ``generated``): nothing is fetched
   either; the batch spec's ``generated_store`` holds the set's archive ``<sha256>.tar`` (the
   batch driver copies it beside the repository bundle), read only by
   ``catalog.extract_generated`` (the bytes against the pin, the entries, ``GENERATED.json`` and
   each task's tree), the same function
   ``materialize.py`` and ``generate.py candidate`` use.
3. **Base definition.** A task that declares ``[environment] docker_image`` builds
   ``FROM <docker_image>@<digest>`` with no build context, as Harbor uses a declared image
   (TB2 tasks build from their prebuilt ``alexgshaw/<task>`` image); otherwise the task's
   ``environment/Dockerfile`` with every ``FROM`` pinned to a digest. Digests come from one
   registry ``HEAD`` per reference and batch (``registry.DigestResolver``); nothing
   is resolved by ``skopeo inspect``.
4. **Variant overlays.** A batch builds a list of variants (``BatchSpec.variants``; for
   SWE-bench Verified ``agent_ready`` and ``grader_ready``) from **one base build per task**:
   the base is built once (an output only when ``base`` is listed), loaded into local storage
   under its ``sandbox/tasks/<set>/<task>/base`` name, and each overlay is built
   ``FROM <that name>@<base digest>``, one archive and one record per variant. The task's own
   Dockerfile is never edited beyond the FROM pins, except by a reviewed drift pin's exact edits
   (``TB3_SOURCE_EDITS``, one task), which the recipe covers. A FROM is an instruction as the
   builders' buildah reads the file (``build.dockerfile_instructions``: not a line of a RUN's
   continuation). An agent_ready overlay over a base whose image runs as a user other than root (its
   configuration ``User``, read from the base's archive) runs its steps as root and restores that
   user last (``recipes.agent_ready``); its recipe covers both USER lines. The user is read after
   the base is built, so such a variant's build key is planned again then (a re-run builds the
   base before it finds its ledger hit). A verifier recovers the user from the registered agent
   image's configuration (the overlay restores it) and recomputes the recipe from it. A Dockerfile
   written with a heredoc is refused: the builders' buildah 1.33.7 reads none.
5. **Build once.** Per variant, the key ``(set, task, variant, tree_sha256, recipe_sha256)``
   already in the ledger skips that variant only when the ledger's archive is still on the VM
   and is the recorded image; it is then published into this batch's output with its record.
   Otherwise the hit is a cache miss and the variant is built. A task whose
   variants are all hits builds nothing.
6. **Archive.** ``buildah push <image> oci-archive:<out>/<task>.<variant>.oci.tar``; the
   manifest digest is read from the archive itself, and ``skopeo copy --preserve-digests``
   later keeps it (digest-preserving).
7. **Leak check** (mandatory, on every variant's archive): a finding deletes the archive and
   refuses that variant. With the set's exact-file exception list (``BatchSpec.leak_exceptions``;
   leakexceptions.py), a listed file passes the content match in the task's agent images only,
   and the record lists it as ``test_file_overlap``.
8. **Record.** The SL-14 build record ``<out>/<task>.<variant>.record.json``, also kept in
   the ledger.
9. **Prune**. Once the task's archives and records are written (after its last
   variant), every local container and image is removed (``buildah rm --all``,
   ``buildah rmi --all --force``), so a batch's disk holds one task's build at a time; a
   ledger hit is served from its archive.

Every external command goes through a ``CommandExecutor`` (``SubprocessExecutor`` on the VM; a
local fake in the tests), and every registry request through the batch's ``Fetch``
(``registry.https_fetch`` on the VM; a fake registry in the tests). No registry credential is
ever used here. Outcomes are per task and variant; the batch reports failure unless every
listed variant of every task produced (or had already produced) an image: it never claims a
batch that built nothing.

The variant path of each listed set (``SET_VARIANTS``): Harbor ``terminal-bench-2`` base,
agent_ready and openshell_ready; ``terminal-bench-2-1`` base and agent_ready; ``swebench-verified``
and ``swebench-pro-v2`` base, agent_ready and grader_ready; any other set base only. A variant
outside a set's path is refused before anything runs.

openshell_ready (``recipes/openshell.py``; Terminal-Bench 2.0 only): the task's agent_ready image
made fit for a hosted OpenShell agent sandbox, built ``FROM <agent_ready name>@<agent_ready digest>``
(the agent_ready archive of this batch, built now or served from the ledger, loaded into local
storage as the base is), so a batch that lists it lists agent_ready too. The pinned agent CLI
tarballs come from ``BatchSpec.agent_cli_store`` (``<sha256>.tgz``), each checked against its pin
before anything is built; a store without them refuses openshell_ready only (``build_failed``). The
overlay names the agent_ready image's WorkingDir and User, read from its archive, so the variant is
planned once that archive is there and its recipe covers the agent_ready overlay's bytes and its
own, with the rules it is built and checked under (``recipes.openshell.rules_bytes``; a re-run
reads the agent_ready archive before it finds its ledger hit). After the build, the fit check
(``openshell_fit``: the supervisor's walk of the WorkingDir and its write probe, as 1000:1000,
networking disabled, in a container of the written archive) and the CLI executables' bytes read
from the archive
(``recipes.openshell.statement``) refuse the variant on any failure; the record carries the
statement as ``openshell``.

SWE-bench Pro V2 (``recipes/swebench_pro.py``): its grader_ready carries
the task's build-time prefetch (npm, Go modules, apt), whose fetch lines are read from the task's
own run_script.sh and test.sh (a form the recipe does not know refuses grader_ready,
``build_failed``); when the prefetch needs the reference and test patches, they reach the build
as a read-only bind-mounted context, in no layer. Its leak check reads ``tests/test_patch.patch``
as SWE-bench Verified's reads config.json's ``test_patch``.

SWE-bench Verified's grader_ready version 4 (``recipes.grader_ready``): when
the reference patch in ``solution/solve.sh`` changes a packaging file and test.sh has an install
line, that patch reaches the build the same way (a read-only bind-mounted context, in no layer),
and the wheelhouse is also filled from a patched throwaway copy of /testbed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import jsonschema

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256
from chutes_sandboxes.catalog import GENERATED, CatalogError, extract_generated
from chutes_sandboxes.harbor_install import (
    InstallRefused,
    InstallStep,
    install_script,
    install_step,
)
from chutes_sandboxes.tree import TreeError, tree_sha256
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder.build import (
    BuildInputError,
    BuildKey,
    BuildLedger,
    catalog_input,
    dockerfile_instructions,
    pin_from_lines,
    pinned_reference,
    recipe_sha256,
    strip_reference,
)
from chutes_sandboxes_builder.leakcheck import LeakFound, TaskTestsIndex, enforce
from chutes_sandboxes_builder.leakexceptions import (
    Exemption,
    LeakExceptions,
    LeakExceptionsRefused,
)
from chutes_sandboxes_builder.recipes import (
    WHEELHOUSE_2_TASKS,
    Grade41Parser,
    Overlay,
    agent_ready,
    base_drift_pin,
    grader_ready,
    nl2repo,
    openshell,
    openshell_ready,
    reference_prefetch_context,
    runs_as_root,
    swebench_multilingual,
    swebench_pro,
    swebench_sanitize,
    uncommitted_setup_base,
)
from chutes_sandboxes_builder.recipes.swebench_offline import identity_from_config
from chutes_sandboxes_builder.record import (
    TESTS_INCLUDED_SETS,
    VARIANTS,
    make_record,
    repository_for,
    validate_record,
)
from chutes_sandboxes_builder.registry import DigestResolver, Fetch, RegistryError

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_VM = re.compile(r"^sbx-tb-[0-9]{1,4}$")
PLATFORM = "linux/amd64"
# Each listed set's variant path; any other set builds ``base`` only.
SET_VARIANTS: dict[str, tuple[str, ...]] = {
    # openshell_ready: Terminal-Bench 2.0 and 2.1 (recipes.openshell.SETS).
    "terminal-bench-2": ("base", "agent_ready", "openshell_ready"),
    "terminal-bench-2-1": ("base", "agent_ready", "openshell_ready"),
    "swebench-verified": ("base", "agent_ready", "grader_ready"),
    "swebench-pro-v2": ("base", "agent_ready", "grader_ready"),
    "terminal-bench-3": ("base", "agent_ready", "grader_ready"),
    "terminal-bench-4": ("base", "agent_ready", "grader_ready"),
    "terminal-bench-4-1": ("base", "agent_ready", "grader_ready"),
    # SWE-bench Multilingual and NL2Repo-Bench (patch transfer) and AutomationBench
    # (shared; a generated source).
    swebench_multilingual.SET_ID: ("base", "agent_ready", "grader_ready"),
    nl2repo.SET_ID: ("base", "agent_ready", "grader_ready"),
    "automationbench-public": ("base", "agent_ready"),
    "cwe-bench-2": ("base", "agent_ready"),
    # DeepSWE v1.1 (a separate verifier; see DEEPSWE_SET_ID).
    "deepswe-1-1": ("base", "agent_ready", "grader_ready"),
    # Terminal-Bench-Science 0.1 (a separate verifier on every task, from its
    # sources as Terminal-Bench 3.0; nested task directories, NESTED_TASK_SETS).
    "terminal-bench-science": ("base", "agent_ready", "grader_ready"),
}
# Patch-transfer sets whose grader_ready has its own build-time plan (no SWE-bench Verified
# install step or instance identity): Pro V2's prefetch, Multilingual's warm-up, NL2Repo's wheelhouse.
OWN_GRADER_SETS = (swebench_pro.SET_ID, swebench_multilingual.SET_ID, nl2repo.SET_ID)
# SWE-bench Multilingual's bases: each task's environment/Dockerfile FROM
# ``swebench/sweb.eval.x86_64.<id>:latest`` is pinned to the linux/amd64 digest recorded in
# catalog/bench/swebench-multilingual/images.json (the images the set was graded on), never
# resolved at build time: a tag pushed again since is refused, not silently taken.
SWML_IMAGES_PATH = (
    Path(__file__).resolve().parents[2]
    / "catalog"
    / "bench"
    / "swebench-multilingual"
    / "images.json"
)
# Terminal-Bench 3.0, 4.0 and 4.1: every task has Harbor's separate
# verifier. Its grader_ready is the task's own verifier image (recipe ``grader_ready.harbor_separate``
# version 1, no overlay): tests/Dockerfile with every FROM pinned and tests/ as its context (3.0),
# or upstream's published verifier image by digest (4.0, 4.1). It holds the tests by design, so the
# leak check does not run on it and its record says ``tests_included`` true; the agent images keep
# the full leak check. 4.0's and 4.1's base is upstream's published environment image by digest
# (catalog/tb34/upstream-images.json, from each release's prebuilt-images.json); 3.0's is its
# environment/Dockerfile.
SEPARATE_VERIFIER_RECIPE = ("grader_ready.harbor_separate", 1)
# A drift-pinned verifier definition (below): version 2, so its build key and record name the pin.
SEPARATE_VERIFIER_PINNED_RECIPE = ("grader_ready.harbor_separate", 2)
# Terminal-Bench 3.0 drift pins (each proved locally; the agent-visible statement is
# recipes.TB34_DRIFT_PINS'). 3.0 builds from source otherwise.
# - The three freecad tasks' verifier build now fails (pip cannot upgrade the apt-installed vtk
#   9.2.6 for gnucleus-freecad-validator[render] 0.1.3). Their 3.0 tests/ tree is git-equal to
#   4.0's, so their grader_ready is Terminal-Bench 4.0's published verifier image by digest.
TB3_VERIFIER_FROM_TB4 = ("freecad-impeller", "freecad-platform-drawing", "freecad-spring-clip")
# - layout-config-recreation2's fonts dataset moved: the 3.0 address answers 404. Its environment
#   and tests Dockerfiles take 4.0's address for the same google/fonts@de88e79a snapshot (the
#   extracted fonts' tree hash equals the one in 4.0's published image). Each edit replaces text
#   that occurs exactly once in each Dockerfile, else the task is refused; nothing else is edited.
TB3_SOURCE_EDITS: dict[str, tuple[tuple[str, str], ...]] = {
    "layout-config-recreation2": (
        (
            "harborframework/terminal-bench-3.0-lfs/resolve/${FONT_REV}",
            "harborframework/terminal-bench-lfs/resolve/${FONT_REV}",
        ),
        (
            "ARG FONT_REV=527de472741cabc95291aff416337569c5d91d6e",
            "ARG FONT_REV=f01fff049773b5a3141538a1f3cb3dd1beadae82",
        ),
    ),
}
UPSTREAM_IMAGE_SETS = ("terminal-bench-4", "terminal-bench-4-1")
UPSTREAM_IMAGES_PATH = (
    Path(__file__).resolve().parents[2] / "catalog" / "tb34" / "upstream-images.json"
)
# DeepSWE v1.1: Harbor's separate verifier
# on every task, with a ``[[verifier.collect]]`` hook writing the graded artifact. Its base is the
# task's prebuilt image (task.toml ``docker_image``, a tag) at the digest recorded in
# catalog/bench/deepswe-1-1/upstream-images.json, never resolved at build time (environment/Dockerfile
# no longer reproduces it: its FROM ``mars-base:latest`` has moved). agent_ready is SWE-bench
# Verified's plain tmux overlay. grader_ready is the task's verifier image (recipe
# ``grader_ready.harbor_separate`` version 1, no overlay): tests/Dockerfile, built from tests/, with
# its one FROM, the same tag, pinned to that same digest; any other FROM refuses it.
DEEPSWE_SET_ID = "deepswe-1-1"
DEEPSWE_IMAGES_PATH = (
    Path(__file__).resolve().parents[2]
    / "catalog"
    / "bench"
    / DEEPSWE_SET_ID
    / "upstream-images.json"
)
# Harbor sets whose tasks sit below intermediate directories of the set
# path, set id -> the depth of a task directory (catalog/materialize.py's NESTED_TASK_SETS; the
# tests check they agree). Terminal-Bench-Science 0.1: ``tasks/<domain>/<field>/<slug>``. The
# catalog path stays ``<set path>/<task_id>``; SetCheckout fetches the sparse pattern
# ``<set path>/*/.../<task_id>`` and reads the one directory it matched. Any other set is flat.
NESTED_TASK_SETS: dict[str, int] = {"terminal-bench-science": 3}


class CommandFailed(RuntimeError):
    def __init__(
        self, argv: Sequence[str], returncode: int, stderr: str, *, stdout: str = ""
    ) -> None:
        super().__init__(f"{argv[0]} exited {returncode}: {stderr.strip()[-400:]}")
        self.argv = list(argv)
        self.returncode = returncode
        self.stdout = stdout  # e.g. the cache probe's report when it fails


class CommandExecutor(Protocol):
    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> str:
        """Run ``argv``; return its stdout, or raise ``CommandFailed``."""


class SubprocessExecutor:
    """The VM's executor: plain subprocesses, no shell."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> str:
        proc = subprocess.run(
            list(argv),
            cwd=cwd,
            env={**os.environ, **(env or {})},
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise CommandFailed(argv, proc.returncode, proc.stderr, stdout=proc.stdout)
        return proc.stdout


@dataclass
class BatchSpec:
    batch: str
    set_id: str
    tasks: list[str]
    # Built from one base build per task, one archive and record each.
    variants: list[str]
    catalog: dict[str, Any]
    out_dir: Path
    work_dir: Path
    ledger_dir: Path
    vm: str
    chutes_sandboxes_commit: str
    # The registry transport for digest HEADs (``registry.https_fetch`` on the VM).
    registry: Fetch
    # The runtime's measured :5002 endpoint string for the records (required: no stack default).
    mirror: str
    # The set's exact-file exception list, loaded by path and pinned sha256 (leakexceptions.py):
    # its listed files pass the leak check's content match in the task's agent images only.
    leak_exceptions: LeakExceptions | None = None
    # A generated set's local archive store, ``<sha256>.tar``.
    generated_store: Path | None = None
    # openshell_ready: the pinned agent CLI tarballs, ``<sha256>.tgz`` (recipes.openshell).
    agent_cli_store: Path | None = None
    clock: Callable[[], str] = field(
        default=lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )


@dataclass
class TaskOutcome:
    task_id: str
    variant: str
    status: str  # built | skipped | refused | failed
    message: str = ""
    archive: str | None = None
    record: str | None = None
    manifest_digest: str | None = None
    # grader_ready: the install preflight's record, in the batch log.
    preflight: dict[str, Any] | None = None


class BuildRefused(Exception):
    """The task cannot be built from its pinned catalog input (refused, nothing produced)."""


# ------------------------------------------------------------------------------- the steps


def fetch_set(
    ex: CommandExecutor,
    inp: dict[str, Any],
    paths: list[str],
    dest: Path,
    *,
    store: Path | None = None,
) -> Path:
    """One fetch per batch: the set's repository at exactly the pinned commit,
    sparse over every task path of the batch (the whole tree when a path is ``""``). A generated
    set: its archive ``<store>/<pin>.tar``, extracted over the same paths by
    ``catalog.extract_generated``; nothing is fetched and no command runs."""
    if inp.get("kind") == GENERATED:
        try:
            return extract_generated(
                store, inp["commit"], paths, dest, set_id=inp["set_id"], name=inp["repository"]
            )
        except CatalogError as exc:
            raise BuildRefused(f"generated source: {exc}") from None
    commit = inp["commit"]
    if not _COMMIT.match(commit):
        raise BuildRefused("the catalog pin must be a full commit id to fetch by commit")
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    ex.run(["git", "init", "-q", str(dest)])
    ex.run([*git, "remote", "add", "origin", inp["repository"]])
    if all(paths):
        ex.run([*git, "sparse-checkout", "set", "--no-cone", *paths])
    ex.run([*git, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit])
    ex.run([*git, "checkout", "-q", "FETCH_HEAD"])
    head = ex.run([*git, "rev-parse", "HEAD"]).strip()
    if head != commit:
        raise BuildRefused("the fetched commit differs from the catalog pin")
    return dest


def fetch_pattern(set_id: str, path: str) -> str:
    """What the batch's fetch reads for a task's catalog path: the path itself for a flat set;
    for a set of ``NESTED_TASK_SETS`` the sparse pattern ``<set path>/*/.../<task_id>`` at its
    depth (git's non-cone patterns: a ``*`` never crosses a ``/``)."""
    depth = NESTED_TASK_SETS.get(set_id, 1)
    if depth == 1:
        return path
    parent, _, task_id = path.rpartition("/")
    return f"{parent}/{'*/' * (depth - 1)}{task_id}".lstrip("/")


def _subdirs(directory: Path) -> list[Path]:
    return sorted(
        (c for c in directory.iterdir() if c.is_dir() and not c.is_symlink()),
        key=lambda c: c.name,
    )


def task_source(root: Path, set_id: str, path: str) -> Path:
    """A fetched task's directory: ``<root>/<path>`` for a flat set (the root for ``""``); for a
    nested set the one directory at its depth named as the task with a ``task.toml``, reached
    without following a link (none, or more than one, is refused)."""
    depth = NESTED_TASK_SETS.get(set_id, 1)
    if depth == 1:
        return root / path if path else root
    parent, _, task_id = path.rpartition("/")
    base = root / parent if parent else root
    level = [base] if base.is_dir() and not base.is_symlink() else []
    for _ in range(depth - 1):
        level = [child for directory in level for child in _subdirs(directory)]
    hits = [
        directory / task_id
        for directory in level
        if (directory / task_id).is_dir()
        and not (directory / task_id).is_symlink()
        and (directory / task_id / "task.toml").is_file()
    ]
    if len(hits) != 1:
        raise BuildRefused(f"the pinned commit has {len(hits)} task directories for {path!r}")
    return hits[0]


class SetCheckout:
    """The batch's one checkout of its set, fetched at the first task that needs
    it; each task's directory is copied out of it (links stay links) and its ``tree_sha256``
    is computed on the copy, as for a per-task fetch. A failed fetch fails every task. A
    generated set's checkout is its archive's extraction from ``store``. A nested set's tasks
    (``NESTED_TASK_SETS``) are fetched by ``fetch_pattern`` and read by ``task_source``."""

    def __init__(
        self, ex: CommandExecutor, paths: list[str], dest: Path, store: Path | None = None
    ) -> None:
        self.ex = ex
        self.paths = sorted(set(paths))
        self.dest = dest
        self.store = store
        self.fetches = 0
        self._root: Path | None = None
        self._error: Exception | None = None

    def task_dir(self, inp: dict[str, Any], dest: Path) -> Path:
        if self._error is not None:
            raise self._error
        if self._root is None:
            try:
                self.fetches += 1
                paths = [fetch_pattern(inp["set_id"], path) for path in self.paths]
                self._root = fetch_set(self.ex, inp, paths, self.dest, store=self.store)
            except (BuildRefused, CommandFailed) as exc:
                self._error = exc
                raise
        if inp["path"] not in self.paths:
            raise BuildRefused(f"the pinned commit has no {inp['path']!r}")
        source = task_source(self._root, inp["set_id"], inp["path"])
        if not source.is_dir() or source.is_symlink():
            raise BuildRefused(f"the pinned commit has no {inp['path']!r}")
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        return dest


Resolve = Callable[[str], str]


def _resolved(resolve: Resolve, reference: str) -> str:
    try:
        return resolve(reference)
    except RegistryError as exc:
        raise BuildRefused(f"no digest for {reference!r}: {exc}") from None


def _pinned_reference(resolve: Resolve, reference: str) -> str:
    if "@" in reference:
        digest = reference.split("@", 1)[1]
        if not _DIGEST.match(digest):
            raise BuildRefused(f"malformed digest in {reference!r}")
        return pinned_reference(reference, digest)
    return pinned_reference(reference, _resolved(resolve, reference))


def base_definition(
    resolve: Resolve, task_dir: Path, edits: tuple[tuple[str, str], ...] = ()
) -> tuple[str, Path | None]:
    """A Harbor task's base definition and its build context, if any. A declared
    ``docker_image`` wins, as in Harbor: ``FROM <image>@<digest>``, no context. Otherwise
    the task's Dockerfile, after a reviewed drift pin's ``edits`` (``TB3_SOURCE_EDITS``), with
    every FROM pinned."""
    config = tomllib.loads((task_dir / "task.toml").read_text())
    image = (config.get("environment") or {}).get("docker_image")
    if image:
        if not isinstance(image, str):
            raise BuildRefused("the task's docker_image is not a reference")
        return f"FROM {_pinned_reference(resolve, image)}\n", None
    dockerfile = task_dir / "environment" / "Dockerfile"
    if not dockerfile.is_file():
        raise BuildRefused("the task has neither a docker_image nor a Dockerfile")
    source = apply_edits(dockerfile.read_text(), edits, "environment/Dockerfile")
    text = pin_from_lines(source, lambda ref: _resolved(resolve, ref))
    return text, task_dir / "environment"


def swml_base_definition(
    task_dir: Path, task_id: str, path: Path | None = None
) -> tuple[str, Path]:
    """A SWE-bench Multilingual task's base: its environment/Dockerfile with its one FROM pinned to
    the digest ``images.json`` records for the task (``SWML_IMAGES_PATH``); any other FROM, or a
    task the table does not hold, is refused."""
    try:
        entry = json.loads((path or SWML_IMAGES_PATH).read_text())["tasks"][task_id]
        source, reference, digest = entry["dockerfile_from"], entry["reference"], entry["digest"]
    except (OSError, ValueError, KeyError, TypeError):
        raise BuildRefused(
            f"no pinned base image for {swebench_multilingual.SET_ID}/{task_id}"
        ) from None
    if not _DIGEST.match(digest) or not reference.endswith("@" + digest):
        raise BuildRefused(f"{task_id}: the base image is not pinned by digest")
    dockerfile = task_dir / "environment" / "Dockerfile"
    if not dockerfile.is_file():
        raise BuildRefused("the task has no environment/Dockerfile")

    def pin(ref: str) -> str:
        if ref != source or strip_reference(ref) != strip_reference(reference):
            raise BuildRefused(f"{task_id}: FROM {ref!r} is not the recorded {source!r}")
        return str(digest)

    try:
        return pin_from_lines(dockerfile.read_text(), pin), task_dir / "environment"
    except BuildInputError as exc:
        raise BuildRefused(str(exc)) from None


def upstream_images(set_id: str, task_id: str, path: Path | None = None) -> dict[str, str]:
    """A 4.0/4.1 task's published environment and verifier images, ``<repo>@<digest>``."""
    try:
        doc = json.loads((path or UPSTREAM_IMAGES_PATH).read_text())
        entry = doc["sets"][set_id]["tasks"][task_id]
    except (OSError, ValueError, KeyError):
        raise BuildRefused(f"no published images for {set_id}/{task_id}") from None
    out = {}
    for kind in ("environment", "verifier"):
        reference, digest = entry[kind]["reference"], entry[kind]["digest"]
        if not _DIGEST.match(digest) or not reference.endswith("@" + digest):
            raise BuildRefused(f"{set_id}/{task_id}: the {kind} image is not pinned by digest")
        out[kind] = pinned_reference(reference, digest)
    return out


def source_edits(set_id: str, task_id: str) -> tuple[tuple[str, str], ...]:
    """A task's reviewed Dockerfile edits (``TB3_SOURCE_EDITS``), none for any other task."""
    return TB3_SOURCE_EDITS.get(task_id, ()) if set_id == "terminal-bench-3" else ()


def apply_edits(text: str, edits: tuple[tuple[str, str], ...], where: str) -> str:
    for old, new in edits:
        if text.count(old) != 1:
            raise BuildRefused(f"{where}: a drift-pin edit's text is not there exactly once")
        text = text.replace(old, new)
    return text


def deepswe_image(task_id: str, path: Path | None = None) -> tuple[str, str]:
    """A DeepSWE task's recorded image: (its task.toml tag reference, ``<repo>@<digest>``)."""
    try:
        doc = json.loads((path or DEEPSWE_IMAGES_PATH).read_text())
        entry = doc["sets"][DEEPSWE_SET_ID]["tasks"][task_id]["environment"]
        tag, reference, digest = entry["docker_image"], entry["reference"], entry["digest"]
    except (OSError, ValueError, KeyError, TypeError):
        raise BuildRefused(f"no pinned image for {DEEPSWE_SET_ID}/{task_id}") from None
    if not all(isinstance(value, str) for value in (tag, reference, digest)):
        raise BuildRefused(f"{task_id}: malformed image entry")
    if not _DIGEST.match(digest) or "@" in tag or reference != f"{tag}@{digest}":
        raise BuildRefused(f"{task_id}: the image is not pinned by digest")
    return tag, pinned_reference(tag, digest)


def deepswe_base_definition(task_dir: Path, task_id: str, path: Path | None = None) -> str:
    """A DeepSWE task's base, ``FROM <repo>@<recorded digest>``; refused unless the task's own
    ``[environment] docker_image`` is the recorded tag."""
    tag, pinned = deepswe_image(task_id, path)
    try:
        config = tomllib.loads((task_dir / "task.toml").read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise BuildRefused("the task has no readable task.toml") from None
    image = (config.get("environment") or {}).get("docker_image")
    if image != tag:
        raise BuildRefused(f"{task_id}: docker_image {image!r} is not the recorded {tag!r}")
    return f"FROM {pinned}\n"


def deepswe_verifier_definition(task_dir: Path, task_id: str, path: Path | None = None) -> str:
    """A DeepSWE task's verifier image: tests/Dockerfile with its one FROM, which must be the task's
    recorded tag, pinned to the recorded digest. Another reference, a FROM already pinned to
    another digest, or a second FROM is refused."""
    tag, pinned = deepswe_image(task_id, path)
    dockerfile = task_dir / "tests" / "Dockerfile"
    if not dockerfile.is_file():
        raise BuildRefused("a separate verifier's task has no tests/Dockerfile")
    digest = pinned.split("@", 1)[1]

    def pin(ref: str) -> str:
        if ref != tag:
            raise BuildRefused(
                f"{task_id}: tests/Dockerfile FROM {ref!r} is not the task's {tag!r}"
            )
        return digest

    try:
        text = pin_from_lines(dockerfile.read_text(), pin)
        froms = [i.text.strip() for i in dockerfile_instructions(text) if i.keyword == "FROM"]
    except (BuildInputError, UnicodeDecodeError) as exc:
        raise BuildRefused(f"{task_id}: tests/Dockerfile: {exc}") from None
    if froms != [f"FROM {pinned}"]:
        raise BuildRefused(f"{task_id}: tests/Dockerfile must have one FROM, the task's image")
    return text


def verifier_definition(
    resolve: Resolve, set_id: str, task_id: str, task_dir: Path
) -> tuple[str, Path | None, bool]:
    """A separate verifier's image definition, its build context (if any) and whether a drift
    pin made it (``TB3_VERIFIER_FROM_TB4``, ``TB3_SOURCE_EDITS``)."""
    if set_id in UPSTREAM_IMAGE_SETS:
        return f"FROM {upstream_images(set_id, task_id)['verifier']}\n", None, False
    if set_id == "terminal-bench-3" and task_id in TB3_VERIFIER_FROM_TB4:
        return f"FROM {upstream_images('terminal-bench-4', task_id)['verifier']}\n", None, True
    if set_id == DEEPSWE_SET_ID:
        return deepswe_verifier_definition(task_dir, task_id), task_dir / "tests", False
    dockerfile = task_dir / "tests" / "Dockerfile"
    if not dockerfile.is_file():
        raise BuildRefused("a separate verifier's task has no tests/Dockerfile")
    edits = source_edits(set_id, task_id)
    source = apply_edits(dockerfile.read_text(), edits, "tests/Dockerfile")
    text = pin_from_lines(source, lambda ref: _resolved(resolve, ref))
    return text, task_dir / "tests", bool(edits)


def tests_index(set_id: str, task_dir: Path) -> TaskTestsIndex:
    """The leak check's reference: the task's tests/ and, for SWE-bench, its test patch
    (Verified: config.json's ``test_patch``; Pro V2: ``tests/test_patch.patch``)."""
    tests = task_dir / "tests"
    patch: str | bytes | None = None
    if set_id == swebench_pro.SET_ID:
        try:
            patch = (task_dir / swebench_pro.TEST_PATCH).read_bytes()
        except OSError:
            raise BuildRefused("swebench-pro-v2 task without tests/test_patch.patch") from None
        if not patch.strip():
            raise BuildRefused("swebench-pro-v2 tests/test_patch.patch is empty")
    if set_id == DEEPSWE_SET_ID:
        # DeepSWE: the hidden tests' patch is tests/test.patch; its text is searched in every layer.
        try:
            patch = (tests / "test.patch").read_bytes()
        except OSError:
            raise BuildRefused(f"{DEEPSWE_SET_ID} task without tests/test.patch") from None
        if not patch.strip():
            raise BuildRefused(f"{DEEPSWE_SET_ID} tests/test.patch is empty")
    if set_id in ("swebench-verified", swebench_multilingual.SET_ID):
        config = tests / "config.json"
        if not config.is_file():
            raise BuildRefused(f"{set_id} task without tests/config.json")
        patch = json.loads(config.read_text()).get("test_patch")
        if not patch:
            raise BuildRefused(f"{set_id} config.json has no test_patch")
    if not tests.is_dir():
        return TaskTestsIndex()
    return TaskTestsIndex.from_dir(tests, patch)


def _local_name(set_id: str, task_id: str, variant: str) -> str:
    return repository_for(set_id, task_id, variant)


def build_archive(
    ex: CommandExecutor,
    *,
    dockerfile: str,
    context: Path | None,
    image_name: str,
    archive: Path,
    scratch: Path,
    files: tuple[tuple[str, bytes], ...] = (),
    build_log: list[str] | None = None,
) -> oci.OciImage:
    """Build ``dockerfile`` with rootless buildah and write a digest-preserving OCI archive.
    ``files`` (an overlay's bind-mounted context) are written into a fresh context directory of
    their own; they reach the build only through ``RUN --mount``. ``build_log``, when given,
    receives the build's standard output (its steps' own output included)."""
    scratch.mkdir(parents=True, exist_ok=True)
    file = scratch / f"{archive.stem}.Containerfile"
    file.write_text(dockerfile)
    if files:
        if context is not None:
            raise ValueError("an overlay's context files need no other build context")
        context = scratch / f"{archive.stem}.context"
        if context.exists():
            shutil.rmtree(context)
        context.mkdir(parents=True)
        for name, data in files:
            if "/" in name or name.startswith("."):
                raise BuildRefused(f"bad context file name {name!r}")
            (context / name).write_bytes(data)
    build_context = context if context is not None else scratch / "empty-context"
    build_context.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        archive.unlink()
    output = ex.run(
        [
            "buildah",
            "build",
            "--platform",
            PLATFORM,
            "--file",
            str(file),
            "--tag",
            image_name,
            str(build_context),
        ]
    )
    if build_log is not None:
        build_log.append(output)
    ex.run(["buildah", "push", image_name, f"oci-archive:{archive}"])
    if not archive.is_file():
        raise CommandFailed(["buildah", "push"], 0, "no OCI archive was written")
    return oci.read_image(archive)


def load_base(ex: CommandExecutor, archive: Path, name: str) -> None:
    """Load the base archive into local storage under ``name`` so an overlay can build
    ``FROM <name>@<digest>`` without any registry."""
    image_id = ex.run(["buildah", "pull", "--quiet", f"oci-archive:{archive}"]).strip()
    ex.run(["buildah", "tag", image_id.splitlines()[-1], name])


def base_user_of(archive: Path) -> str:
    """The user the base image runs as: its configuration's ``User`` (``""`` when it names
    none), read from the base's archive (``oci.image_config``, capped and digest-checked). For a
    base built from a task's Dockerfile it is that Dockerfile's last USER, or else its base
    image's; for an upstream image by digest (Terminal-Bench 4.0/4.1) the image's own."""
    config = oci.image_config(archive).get("config")
    user = config.get("User", "") if isinstance(config, dict) else ""
    if not isinstance(user, str):
        raise oci.OciError("the base image's configuration User is not a string")
    return user


def _overlay(
    set_id: str,
    variant: str,
    base_ref: str,
    install: InstallStep | None = None,
    identity: dict[str, str] | None = None,
    prefetch: Any = None,
    context: tuple[tuple[str, bytes], ...] = (),
    wheelhouse_2: bool = False,
    task_id: str | None = None,
    base_user: str | None = None,
    workdir: str | None = None,
) -> Overlay:
    try:
        if variant == "agent_ready":
            # task_id: a Terminal-Bench task's upstream-drift pin (recipes.TB_DRIFT_PINS);
            # base_user: the base image's User, restored after steps that run as root
            # context: swebench-verified's sanitize step (recipes.swebench_sanitize)
            if context:
                return agent_ready(set_id, base_ref, task_id, base_user, context=context)
            return agent_ready(set_id, base_ref, task_id, base_user)
        if variant == "openshell_ready":
            # base_ref: the agent_ready image; base_user and workdir: its User and WorkingDir;
            # context: the pinned agent CLI tarballs
            if workdir is None:
                raise ValueError("openshell_ready needs its agent_ready image's WorkingDir")
            return openshell_ready(set_id, base_ref, workdir, context, base_user)
        if variant == "grader_ready":
            return grader_ready(
                set_id,
                base_ref,
                install.pip_target if install else None,
                identity,
                prefetch=prefetch,
                context=context,
                wheelhouse_2=wheelhouse_2,
            )
    except ValueError as exc:
        raise BuildRefused(str(exc)) from None
    raise BuildRefused(f"no overlay for {variant!r}")


def install_preflight(ex: CommandExecutor, image_name: str, step: InstallStep) -> dict[str, Any]:
    """Test.sh's prefix (``bash -c <prefix>``) in a container of the built
    grader_ready image, networking disabled. The shell's status is its last command's, the
    install line's; a non-zero status refuses the variant (``build_failed``)."""
    argv = step.argv()
    container = ex.run(["buildah", "from", image_name]).strip().splitlines()[-1]
    try:
        try:
            ex.run(["buildah", "run", "--network=none", container, "--", *argv])
            status = 0
        except CommandFailed as exc:
            status = exc.returncode
    finally:
        ex.run(["buildah", "rm", container])
    return {
        "prefix_sha256": step.prefix_sha256,
        "argv_sha256": canonical_sha256(argv),
        "network": "none",
        "exit_code": status,
    }


def openshell_fit(ex: CommandExecutor, archive: Path, workdir: str, set_id: str) -> None:
    """The openshell_ready fit check (``recipes.openshell.FIT_SCRIPT``) as 1000:1000, networking
    disabled, in a container made from the OCI archive itself (``buildah from oci-archive:``), the
    archive whose manifest digest the record names, never a local tag; ``BuildRefused`` unless it
    reports ``fit-ok``."""
    argv = openshell.fit_argv(workdir, set_id)
    container = ex.run(["buildah", "from", f"oci-archive:{archive}"]).strip().splitlines()[-1]
    try:
        try:
            out = ex.run(
                [
                    "buildah",
                    "run",
                    "--network=none",
                    f"--user={openshell.IDENTITY}",
                    container,
                    "--",
                    *argv,
                ]
            )
        except CommandFailed as exc:
            raise BuildRefused(
                f"build_failed: the openshell_ready fit check exited {exc.returncode}: "
                f"{str(exc).split(': ', 1)[-1][-300:]}"
            ) from None
    finally:
        ex.run(["buildah", "rm", container])
    if out.strip().splitlines()[-1:] != ["fit-ok"]:
        raise BuildRefused("build_failed: the openshell_ready fit check did not report fit-ok")


@dataclass(frozen=True)
class _AgentReadyImage:
    """The agent_ready image an openshell_ready overlay is built over: its local name, archive and
    manifest digest, and its configuration's WorkingDir and User."""

    name: str
    archive: Path
    digest: str
    workdir: str
    user: str


def _agent_ready_image(
    spec: BatchSpec, task_id: str, outcomes: dict[str, TaskOutcome]
) -> _AgentReadyImage:
    """This batch's agent_ready archive and record of the task (built now, or served from the
    ledger into the output), checked against each other; ``BuildRefused`` when there is none or the
    image's WorkingDir cannot be the workspace (``recipes.openshell.check_workdir``)."""
    done = outcomes.get("agent_ready")
    if done is not None and done.status not in ("built", "skipped"):
        raise BuildRefused("build_failed: openshell_ready needs the task's agent_ready image")
    archive = spec.out_dir / f"{task_id}.agent_ready.oci.tar"
    record_path = spec.out_dir / f"{task_id}.agent_ready.record.json"
    try:
        record = json.loads(record_path.read_bytes())
        validate_record(record)
    except (OSError, ValueError, jsonschema.ValidationError):
        raise BuildRefused(
            "build_failed: openshell_ready needs the task's agent_ready record"
        ) from None
    named = (record["set_id"], record["task_id"], record["variant"])
    if named != (spec.set_id, task_id, "agent_ready"):
        raise BuildRefused("build_failed: the agent_ready record names another image")
    image = oci.read_image(archive)
    if image.manifest_digest != record["image"]["manifest_digest"]:
        raise BuildRefused("build_failed: the agent_ready archive is not its record's image")
    config = oci.image_config(archive).get("config")
    config = config if isinstance(config, dict) else {}
    user = config.get("User", "")
    if not isinstance(user, str):
        raise oci.OciError("the agent_ready image's configuration User is not a string")
    try:
        workdir = openshell.check_workdir(config.get("WorkingDir", ""))
        openshell.check_volumes(workdir, config.get("Volumes"))
    except ValueError as exc:
        raise BuildRefused(f"build_failed: {exc}") from None
    return _AgentReadyImage(
        _local_name(spec.set_id, task_id, "agent_ready"),
        archive,
        image.manifest_digest,
        workdir,
        user,
    )


def _openshell_checks(
    ex: CommandExecutor, archive: Path, agent: _AgentReadyImage, set_id: str
) -> dict[str, Any]:
    """The built openshell_ready image's fit check and its CLI executables' bytes; the record's
    ``openshell``. Any failure removes the archive and refuses the variant."""
    try:
        openshell_fit(ex, archive, agent.workdir, set_id)
        found = openshell.image_files(archive, openshell.binaries(set_id))
        return openshell.statement(agent.digest, agent.workdir, found, set_id)
    except ValueError as exc:  # oci.OciError included
        archive.unlink(missing_ok=True)
        raise BuildRefused(f"build_failed: {exc}") from None
    except BaseException:
        archive.unlink(missing_ok=True)
        raise


def prune(ex: CommandExecutor) -> None:
    """Remove every local container and image. Called only after a task's archive
    and record are written: what leaves the builder is the archive, never local storage."""
    ex.run(["buildah", "rm", "--all"])
    ex.run(["buildah", "rmi", "--all", "--force"])


def publish_cached(
    ledger: BuildLedger, key: BuildKey, archive: Path, record_path: Path
) -> str | None:
    """A build-once hit counts only when the ledger's archive is still on the VM and is the
    recorded image; it is then published into this batch's output (a hard link, else a copy)
    with its record, and its manifest digest is returned. ``None`` is a cache miss:
    a ledger file alone is no deliverable image. "The recorded image" is the whole
    artifact graph, checked as the trusted side will (``oci.verify_image``: configuration,
    every layer's size and digest), with the record's digests and size."""
    try:
        data = ledger.path_for(key).read_bytes()
        record = json.loads(data)
        validate_record(record)
        source = ledger.archive_for(key)
        if source is None or not source.is_file() or source.is_symlink():
            return None
        digest = record["image"]["manifest_digest"]
        image, uncompressed = oci.verify_image(source, platform=record["image"]["platform"])
        if (image.manifest_digest, image.config_digest, uncompressed) != (
            digest,
            record["image"]["config_digest"],
            record["image"]["uncompressed_bytes"],
        ):
            return None
        if source.resolve() != archive.resolve():
            archive.unlink(missing_ok=True)
            try:
                os.link(source, archive)
            except OSError:
                shutil.copyfile(source, archive)
        record_path.write_bytes(data)
    except Exception:  # noqa: BLE001 - anything unusable is a cache miss: build again
        return None
    return str(digest)


BASE_DIGEST_PLACEHOLDER = "sha256:" + "0" * 64


@dataclass
class _Variant:
    """One variant of a task: its build key, its output paths and, for an overlay, its recipe
    template (``None`` for ``base``)."""

    name: str
    key: BuildKey
    recipe: str
    archive: Path
    record_path: Path
    overlay: Overlay | None
    install: InstallStep | None = None  # grader_ready: test.sh's install step, if any
    identity: dict[str, str] | None = None  # grader_ready: the instance identity
    prefetch: Any = None  # Pro V2's grader_ready: the build fetches
    # grader_ready (Pro V2, SWE-V v4): bind-mounted files
    context: tuple[tuple[str, bytes], ...] = ()
    wheelhouse_2: bool = False  # SWE-V grader_ready version 5 (recipes.WHEELHOUSE_2_TASKS)
    # A separate verifier's grader_ready: its own definition and context, built on its own, and
    # whether a drift pin made the definition
    own: tuple[str, Path | None, bool] | None = None
    # agent_ready: the base image's User the overlay restores (``None``: planned before the base
    # was built, as for a base that runs as root; ``base_user_of``); openshell_ready: its
    # agent_ready image's User
    base_user: str | None = None
    # openshell_ready: the agent_ready image's WorkingDir (``None``: not planned yet, its key
    # matches no ledger entry; ``_build_variants`` plans it once the agent_ready archive is there)
    workdir: str | None = None


def _plan_variant(
    spec: BatchSpec,
    task_id: str,
    variant: str,
    tree: str,
    base_text: str,
    install: InstallStep | None = None,
    identity: dict[str, str] | None = None,
    prefetch: Any = None,
    context: tuple[tuple[str, bytes], ...] = (),
    wheelhouse_2: bool = False,
    own: tuple[str, Path | None, bool] | None = None,
    base_user: str | None = None,
    workdir: str | None = None,
) -> _Variant:
    # The recipe covers what determines the image: the pinned base definition and, for an
    # overlay, the overlay's bytes with the base digest left as a placeholder (the base is
    # rebuilt from the same pinned definition, so its digest is not an input). A separate
    # verifier's grader_ready covers its own pinned definition instead. An agent_ready over a
    # base whose user is not root is planned again once the base is built (``_build_variants``),
    # so its recipe covers the overlay's USER lines. openshell_ready is planned once its
    # agent_ready archive is there (its WorkingDir and User): its recipe covers the agent_ready
    # overlay's bytes and its own, the agent_ready digest left as the placeholder too; before that
    # its recipe is empty and its key matches no ledger entry.
    base_name = _local_name(spec.set_id, task_id, "base")
    if variant == "openshell_ready" and workdir is None:
        return _Variant(
            name=variant,
            key=BuildKey(spec.set_id, task_id, variant, tree, ""),
            recipe="",
            archive=spec.out_dir / f"{task_id}.{variant}.oci.tar",
            record_path=spec.out_dir / f"{task_id}.{variant}.record.json",
            overlay=None,
            context=context,
            base_user=base_user,
        )
    if variant == "grader_ready" and own is not None:
        recipe_id, version = SEPARATE_VERIFIER_PINNED_RECIPE if own[2] else SEPARATE_VERIFIER_RECIPE
        overlay, overlay_bytes = None, b""
        build_args: dict[str, str] = {}
        base_text = own[0]
    elif variant == "base":
        overlay, recipe_id, version, overlay_bytes, build_args = None, "base", 1, b"", {}
    elif variant == "openshell_ready":
        under = _overlay(
            spec.set_id,
            "agent_ready",
            f"{base_name}@{BASE_DIGEST_PLACEHOLDER}",
            task_id=task_id,
            base_user=base_user,
        )
        agent_name = _local_name(spec.set_id, task_id, "agent_ready")
        overlay = _overlay(
            spec.set_id,
            variant,
            f"{agent_name}@{BASE_DIGEST_PLACEHOLDER}",
            context=context,
            base_user=base_user,
            workdir=workdir,
        )
        recipe_id, version = overlay.recipe_id, overlay.recipe_version
        # the rules the image is built and checked under (identity, paths, reserved roots, fit
        # script, CLI pins) are recipe bytes too: a ledger hit never serves an image built under others
        overlay_bytes = (
            under.bytes
            + b"# openshell_ready over agent_ready\n"
            + overlay.bytes
            + openshell.rules_bytes(spec.set_id)
        )
        build_args = {}
    else:
        overlay = _overlay(
            spec.set_id,
            variant,
            f"{base_name}@{BASE_DIGEST_PLACEHOLDER}",
            install,
            identity,
            prefetch,
            context,
            wheelhouse_2,
            task_id,
            base_user,
        )
        recipe_id, version = overlay.recipe_id, overlay.recipe_version
        overlay_bytes, build_args = overlay.bytes, dict(overlay.build_args)
    recipe = recipe_sha256(
        recipe_id=recipe_id,
        recipe_version=version,
        dockerfile=base_text.encode(),
        overlay=overlay_bytes,
        build_args=build_args,
    )
    return _Variant(
        name=variant,
        key=BuildKey(spec.set_id, task_id, variant, tree, recipe),
        recipe=recipe,
        archive=spec.out_dir / f"{task_id}.{variant}.oci.tar",
        record_path=spec.out_dir / f"{task_id}.{variant}.record.json",
        overlay=overlay,
        install=install if variant == "grader_ready" else None,
        identity=identity if variant == "grader_ready" else None,
        prefetch=prefetch if variant == "grader_ready" else None,
        context=context if variant in ("grader_ready", "openshell_ready", "agent_ready") else (),
        wheelhouse_2=wheelhouse_2 if variant == "grader_ready" else False,
        own=own if variant == "grader_ready" else None,
        base_user=base_user if variant in ("agent_ready", "openshell_ready") else None,
        workdir=workdir if variant == "openshell_ready" else None,
    )


def build_task(
    spec: BatchSpec,
    ex: CommandExecutor,
    task_id: str,
    resolve: Resolve,
    checkout: SetCheckout | None = None,
) -> list[TaskOutcome]:
    """Every listed variant of one task, from one base build; one outcome per variant."""
    inp = catalog_input(spec.catalog, spec.set_id, task_id)
    path = SET_VARIANTS.get(spec.set_id, ("base",))
    for variant in spec.variants:
        if variant not in path:
            raise BuildRefused(
                f"{spec.set_id} has no {variant} variant (its path: {', '.join(path)})"
            )
    if checkout is None:
        checkout = SetCheckout(
            ex, [inp["path"]], spec.work_dir / "src" / ".set", spec.generated_store
        )
    task_dir = checkout.task_dir(inp, spec.work_dir / "src" / task_id)
    tree = tree_sha256(task_dir)
    if inp.get("tree_sha256") is not None and tree != inp["tree_sha256"]:
        # A candidate catalog pins each task's tree; nothing else is built.
        raise BuildRefused("the fetched task tree differs from the candidate catalog's")
    index = tests_index(spec.set_id, task_dir)
    _check_listed_files(spec, task_id, task_dir)
    if spec.set_id in UPSTREAM_IMAGE_SETS:
        base_text, context = (
            f"FROM {upstream_images(spec.set_id, task_id)['environment']}\n",
            None,
        )
    elif spec.set_id == swebench_multilingual.SET_ID:
        base_text, context = swml_base_definition(task_dir, task_id)
    elif spec.set_id == DEEPSWE_SET_ID:
        base_text, context = deepswe_base_definition(task_dir, task_id), None
    else:
        base_text, context = base_definition(resolve, task_dir, source_edits(spec.set_id, task_id))
        try:
            # A base drift pin (recipes.BASE_DRIFT_PINS: Terminal-Bench-Science's animal-reid).
            base_text = base_drift_pin(spec.set_id, task_id, base_text)
        except ValueError as exc:
            raise BuildRefused(str(exc)) from None
    names = [name for name in path if name in spec.variants]
    separate = spec.set_id in TESTS_INCLUDED_SETS
    own: tuple[str, Path | None, bool] | None = None
    outcomes: dict[str, TaskOutcome] = {}
    install: InstallStep | None = None
    identity: dict[str, str] | None = None
    prefetch: Any = None
    files: tuple[tuple[str, bytes], ...] = ()
    if "grader_ready" in names and spec.set_id == swebench_pro.SET_ID:
        # Pro V2: the grading's own fetches, prefetched at build (recipes/swebench_pro.py); no
        # wheelhouse, so a test.sh install line is refused here for review.
        try:
            if install_step((task_dir / "tests" / "test.sh").read_bytes()) is not None:
                raise swebench_pro.PrefetchRefused("test.sh has an install line")
            prefetch = swebench_pro.prefetch_plan(task_dir, task_id)
            files = swebench_pro.context_files(task_dir) if prefetch.needs_patches else ()
        except (OSError, UnicodeDecodeError, InstallRefused, swebench_pro.PrefetchRefused) as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: prefetch: {exc}"
            )
    elif "grader_ready" in names and spec.set_id == swebench_multilingual.SET_ID:
        # SWE-bench Multilingual: the parser's environment, the warm-up
        # prefetch and the offline tool settings, planned from the task's own files; the test
        # patch and the gold manifests' dependency hunks reach the build as a read-only
        # bind-mounted context only. No install step, instance identity or wheelhouse.
        try:
            prefetch = swebench_multilingual.warmup_plan(task_dir)
            files = swebench_multilingual.context_files(task_dir, prefetch)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: warm-up: {exc}"
            )
    elif "grader_ready" in names and spec.set_id == nl2repo.SET_ID:
        # NL2Repo-Bench: the wheelhouse of what grading installs offline,
        # from the task's tests/meta.json (requirements only; no test file reaches the image).
        try:
            prefetch = nl2repo.wheelhouse_plan(task_dir)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: wheelhouse: {exc}"
            )
    elif "grader_ready" in names and separate:
        # A separate verifier's image: its own definition (no install step, no identity).
        try:
            own = verifier_definition(resolve, spec.set_id, task_id, task_dir)
        except BuildRefused as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: verifier: {exc}"
            )
    elif "grader_ready" in names:
        # The install step (test.sh's, or the eval script's in a generated tree: install_script)
        # decides the wheelhouse and the preflight; a script whose step cannot be extracted
        # refuses grader_ready, for review.
        try:
            install = install_step(install_script(task_dir, spec.set_id).read_bytes())
        except (OSError, InstallRefused) as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: install step: {exc}"
            )
        grade41 = task_dir / "tests" / "grade41.py"
        if "grader_ready" in names and spec.set_id == "swebench-verified" and grade41.is_file():
            # A generated tree (SWE-bench 4.1.0's grading): the parser environment is
            # grade41.py's own (grader_ready.swebench41), from its header, which must be the
            # recipe's byte for byte.
            parser = Grade41Parser()
            try:
                header_ok = grade41.read_bytes().startswith(parser.header.encode())
            except OSError:
                header_ok = False
            if header_ok:
                prefetch = parser
            else:
                names.remove("grader_ready")
                outcomes["grader_ready"] = TaskOutcome(
                    task_id,
                    "grader_ready",
                    "refused",
                    "build_failed: parser header: tests/grade41.py's is not the recipe's",
                )
    if "grader_ready" in names and spec.set_id not in OWN_GRADER_SETS and not separate:
        # The instance identity (repo, version, environment_setup_commit) from
        # tests/config.json: for the parser's recorded fetches, and for a generated tree only
        # the owned build tree's rule (recipes.owned_build_tree) and, for one reviewed task, its
        # base commit (recipes.uncommitted_setup_base); nothing else of it is used.
        try:
            config = json.loads((task_dir / "tests" / "config.json").read_text())
            identity = identity_from_config(config)
            if isinstance(prefetch, Grade41Parser):
                base_commit = uncommitted_setup_base(
                    spec.set_id, task_id, config.get("base_commit")
                )
                prefetch = Grade41Parser(setup_base=base_commit)
        except (OSError, ValueError) as exc:
            names.remove("grader_ready")
            outcomes["grader_ready"] = TaskOutcome(
                task_id, "grader_ready", "refused", f"build_failed: instance identity: {exc}"
            )
    if (
        "grader_ready" in names
        and spec.set_id == "swebench-verified"
        and install is not None
        and install.pip_target is not None
    ):
        # grader_ready version 4: a reference patch that changes the
        # packaging files also fills the wheelhouse from the patched copy; bind-mounted only
        # (an install line without build isolation prefetches nothing).
        try:
            files = reference_prefetch_context(
                (task_dir / "solution" / "solve.sh").read_bytes().decode("utf-8")
            )
        except (OSError, UnicodeDecodeError):
            files = ()
    cli_files: tuple[tuple[str, bytes], ...] = ()
    if "openshell_ready" in names:
        # The pinned agent CLI tarballs, each checked against its pin before anything is built.
        try:
            cli_files = openshell.context_files(spec.agent_cli_store, spec.set_id)
        except ValueError as exc:
            names.remove("openshell_ready")
            outcomes["openshell_ready"] = TaskOutcome(
                task_id, "openshell_ready", "refused", f"build_failed: agent CLIs: {exc}"
            )
    # grader_ready version 5: the reviewed tasks' second wheelhouse form.
    wheelhouse_2 = (
        spec.set_id == "swebench-verified"
        and task_id in WHEELHOUSE_2_TASKS
        and install is not None
        and not files
    )
    # swebench-verified's agent_ready version 3: the sanitize step's files from the row.
    sanitize_files: tuple[tuple[str, bytes], ...] = ()
    if "agent_ready" in names and spec.set_id == "swebench-verified":
        try:
            sanitize_files = swebench_sanitize.context(
                json.loads((task_dir / "tests" / "config.json").read_text())
            )
        except (OSError, ValueError) as exc:
            names.remove("agent_ready")
            outcomes["agent_ready"] = TaskOutcome(
                task_id, "agent_ready", "refused", f"build_failed: sanitize inputs: {exc}"
            )
    variants = [
        _plan_variant(
            spec,
            task_id,
            name,
            tree,
            base_text,
            install,
            identity,
            prefetch,
            cli_files
            if name == "openshell_ready"
            else sanitize_files
            if name == "agent_ready"
            else files,
            wheelhouse_2,
            own,
        )
        for name in names
    ]
    ledger = BuildLedger(spec.ledger_dir)
    for v in variants:
        cached = (
            publish_cached(ledger, v.key, v.archive, v.record_path)
            if v.recipe and ledger.done(v.key)
            else None
        )
        if cached is not None:
            outcomes[v.name] = TaskOutcome(
                task_id,
                v.name,
                "skipped",
                "already built (build once)",
                str(v.archive),
                str(v.record_path),
                cached,
            )
    pending = [v for v in variants if v.name not in outcomes]
    if pending:
        try:
            outcomes.update(
                _build_variants(spec, ex, inp, task_id, tree, index, base_text, context, pending)
            )
        except (BuildRefused, oci.OciError) as exc:  # the shared base: every pending variant
            outcomes.update(
                {v.name: TaskOutcome(task_id, v.name, "refused", str(exc)) for v in pending}
            )
        except CommandFailed as exc:
            outcomes.update(
                {v.name: TaskOutcome(task_id, v.name, "failed", str(exc)) for v in pending}
            )
    return [outcomes[name] for name in path if name in outcomes]


def _check_listed_files(spec: BatchSpec, task_id: str, task_dir: Path) -> None:
    """The exception list's entries for this task name files of its fetched tree (which equals the
    catalog's) with their sha256 and size, before anything is built (leakexceptions.check_tree)."""
    if spec.leak_exceptions is None:
        return
    try:
        spec.leak_exceptions.check_tree(spec.set_id, task_id, task_dir)
    except LeakExceptionsRefused as exc:
        raise BuildRefused(f"leak check: {exc}") from None


def _exemption(
    spec: BatchSpec, inp: dict[str, Any], task_id: str, variant: str
) -> Exemption | None:
    """The listed exact files this image's leak check lets through (leakexceptions.py): only for
    an agent image of a listed task, and only from a list made at the catalog's pin."""
    if spec.leak_exceptions is None:
        return None
    try:
        return spec.leak_exceptions.exemption(spec.set_id, task_id, variant, inp["commit"])
    except LeakExceptionsRefused as exc:
        raise BuildRefused(f"leak check: {exc}") from None


def _build_variants(
    spec: BatchSpec,
    ex: CommandExecutor,
    inp: dict[str, Any],
    task_id: str,
    tree: str,
    index: TaskTestsIndex,
    base_text: str,
    context: Path | None,
    pending: list[_Variant],
) -> dict[str, TaskOutcome]:
    """One base build, then each pending variant; prune once the task's archives and records
    are written."""
    # Before anything is built: an exception list made at another pin refuses the task.
    exemptions = {v.name: _exemption(spec, inp, task_id, v.name) for v in pending if v.own is None}
    scratch = spec.work_dir / "build" / task_id
    started = spec.clock()
    base_name = _local_name(spec.set_id, task_id, "base")
    wants_base = any(v.name == "base" for v in pending)
    base_archive = (
        spec.out_dir / f"{task_id}.base.oci.tar"
        if wants_base
        else scratch / f"{task_id}.base.oci.tar"
    )
    base: oci.OciImage | None = None
    base_user = ""
    # A separate verifier's image needs no base, nor does openshell_ready (its agent_ready archive).
    if any(v.own is None and v.name != "openshell_ready" for v in pending):
        base = build_archive(
            ex,
            dockerfile=base_text,
            context=context,
            image_name=base_name,
            archive=base_archive,
            scratch=scratch,
        )
        if any(v.overlay is not None for v in pending if v.name != "openshell_ready"):
            load_base(ex, base_archive, base_name)
            base_user = base_user_of(base_archive)
    outcomes: dict[str, TaskOutcome] = {}
    ledger = BuildLedger(spec.ledger_dir)
    for v in pending:
        built_message = ""
        preflight: dict[str, Any] | None = None
        statement: dict[str, Any] | None = None
        agent: _AgentReadyImage | None = None
        try:
            if v.name == "agent_ready" and not runs_as_root(base_user):
                # The overlay restores the base's user (recipes.agent_ready): planned again, so its
                # recipe and build key cover its USER lines; build once still holds.
                v = _plan_variant(
                    spec, task_id, v.name, tree, base_text, context=v.context, base_user=base_user
                )
                cached = (
                    publish_cached(ledger, v.key, v.archive, v.record_path)
                    if ledger.done(v.key)
                    else None
                )
                if cached is not None:
                    outcomes[v.name] = TaskOutcome(
                        task_id,
                        v.name,
                        "skipped",
                        "already built (build once)",
                        str(v.archive),
                        str(v.record_path),
                        cached,
                    )
                    continue
            if v.name == "openshell_ready":
                # Planned now that the agent_ready archive is there (its WorkingDir and User).
                agent = _agent_ready_image(spec, task_id, outcomes)
                v = _plan_variant(
                    spec,
                    task_id,
                    v.name,
                    tree,
                    base_text,
                    context=v.context,
                    base_user=agent.user,
                    workdir=agent.workdir,
                )
                cached = (
                    publish_cached(ledger, v.key, v.archive, v.record_path)
                    if ledger.done(v.key)
                    else None
                )
                if cached is not None:
                    outcomes[v.name] = TaskOutcome(
                        task_id,
                        v.name,
                        "skipped",
                        "already built (build once)",
                        str(v.archive),
                        str(v.record_path),
                        cached,
                    )
                    continue
            if v.own is not None:
                image = build_archive(
                    ex,
                    dockerfile=v.own[0],
                    context=v.own[1],
                    image_name=_local_name(spec.set_id, task_id, v.name),
                    archive=v.archive,
                    scratch=scratch,
                )
            elif agent is not None:
                # openshell_ready: FROM the agent_ready image by digest, loaded as the base is.
                load_base(ex, agent.archive, agent.name)
                overlay = _overlay(
                    spec.set_id,
                    v.name,
                    f"{agent.name}@{agent.digest}",
                    context=v.context,
                    base_user=agent.user,
                    workdir=agent.workdir,
                )
                name = _local_name(spec.set_id, task_id, v.name)
                image = build_archive(
                    ex,
                    dockerfile=overlay.dockerfile,
                    context=None,
                    image_name=name,
                    archive=v.archive,
                    scratch=scratch,
                    files=overlay.context,
                )
                statement = _openshell_checks(ex, v.archive, agent, spec.set_id)
            elif v.overlay is None:
                assert base is not None
                image = base
            else:
                assert base is not None
                overlay = _overlay(
                    spec.set_id,
                    v.name,
                    f"{base_name}@{base.manifest_digest}",
                    v.install,
                    v.identity,
                    v.prefetch,
                    v.context,
                    v.wheelhouse_2,
                    v.key.task_id,
                    v.base_user,
                )
                build_log: list[str] = []
                image = build_archive(
                    ex,
                    dockerfile=overlay.dockerfile,
                    context=None,
                    image_name=_local_name(spec.set_id, task_id, v.name),
                    archive=v.archive,
                    scratch=scratch,
                    files=overlay.context,
                    build_log=build_log,
                )
                if overlay.recipe_id == swebench_sanitize.RECIPE_ID:
                    # The sanitize step's own summary goes into the outcome's message (the
                    # driver's ledger keeps it); a build without one is refused.
                    try:
                        built_message = swebench_sanitize.summary("".join(build_log))
                    except ValueError as exc:
                        v.archive.unlink(missing_ok=True)
                        raise BuildRefused(f"build_failed: sanitize: {exc}") from None
            if v.install is not None:
                preflight = install_preflight(
                    ex, _local_name(spec.set_id, task_id, v.name), v.install
                )
                if preflight["exit_code"] != 0:
                    v.archive.unlink(missing_ok=True)
                    outcomes[v.name] = TaskOutcome(
                        task_id,
                        v.name,
                        "refused",
                        f"build_failed: the install preflight exited {preflight['exit_code']}",
                        preflight=preflight,
                    )
                    continue
            overlap: list[dict[str, str]] = []
            try:
                if v.own is None:  # mandatory, except on a verifier image, which holds the tests
                    exemption = exemptions[v.name]
                    # A leaking image never leaves the builder. Without an exemption the call
                    # keeps its two-argument form, which wrappers of enforce (tests) take.
                    overlap = (
                        enforce(v.archive, index)
                        if exemption is None
                        else enforce(v.archive, index, exemption)
                    ) or []
            except LeakFound as exc:
                v.archive.unlink(missing_ok=True)
                raise BuildRefused(f"leak check: {'; '.join(exc.findings[:3])}") from None
            record = make_record(
                set_id=spec.set_id,
                task_id=task_id,
                variant=v.name,
                source={
                    "repository": inp["repository"],
                    "commit": inp["commit"],
                    "path": inp["path"],
                    "tree_sha256": tree,
                },
                recipe_sha256=v.recipe,
                manifest_digest=image.manifest_digest,
                config_digest=image.config_digest,
                uncompressed_bytes=oci.uncompressed_bytes(v.archive),
                vm=spec.vm,
                started_at=started,
                ended_at=spec.clock(),
                commit=spec.chutes_sandboxes_commit,
                mirror=spec.mirror,
                test_file_overlap=overlap,
                openshell=statement,
            )
            data = canonical_bytes(record) + b"\n"
            v.record_path.write_bytes(data)
            ledger.record(v.key, data, v.archive)
        except (BuildRefused, oci.OciError) as exc:
            outcomes[v.name] = TaskOutcome(task_id, v.name, "refused", str(exc))
            continue
        except CommandFailed as exc:
            outcomes[v.name] = TaskOutcome(task_id, v.name, "failed", str(exc))
            continue
        outcomes[v.name] = TaskOutcome(
            task_id,
            v.name,
            "built",
            built_message,
            str(v.archive),
            str(v.record_path),
            image.manifest_digest,
            preflight=preflight,
        )
    # Pruned once the task's archives and records are written: after a build, and also when the
    # base was built only to find every variant in the ledger (an agent_ready over a base that does
    # not run as root, whose build key needs the built base's user).
    served = bool(outcomes) and all(o.status == "skipped" for o in outcomes.values())
    if any(o.status == "built" for o in outcomes.values()) or (base is not None and served):
        prune(ex)
    return outcomes


def _task_paths(spec: BatchSpec) -> list[str]:
    """The repository paths of the batch's catalog tasks, for its one sparse fetch; a task
    that is no catalog input is refused by its own build."""
    paths = []
    for task_id in spec.tasks:
        try:
            inp = catalog_input(spec.catalog, spec.set_id, task_id)
        except (BuildInputError, CatalogError):
            continue
        paths.append(inp["path"])
    return paths


def run_batch(spec: BatchSpec, ex: CommandExecutor) -> list[TaskOutcome]:
    if not spec.variants or len(set(spec.variants)) != len(spec.variants):
        raise BuildInputError("variants: a non-empty list without repeats")
    for variant in spec.variants:
        if variant not in VARIANTS:
            raise BuildInputError(f"unknown variant {variant!r}")
    if "openshell_ready" in spec.variants and "agent_ready" not in spec.variants:
        raise BuildInputError("openshell_ready is built over the batch's agent_ready: list both")
    if not _VM.match(spec.vm):
        raise BuildInputError("builders are sbx-tb-<n> VMs")
    if not re.fullmatch(r"[a-z0-9-]{1,32}", spec.batch):
        raise BuildInputError("bad batch id")
    if not spec.tasks:
        raise BuildInputError("no tasks")
    spec.out_dir.mkdir(parents=True, exist_ok=True)
    resolve = DigestResolver(spec.registry)  # one cache per batch
    checkout = SetCheckout(
        ex, _task_paths(spec), spec.work_dir / "src" / ".set", spec.generated_store
    )
    outcomes: list[TaskOutcome] = []
    for task_id in spec.tasks:
        try:
            outcomes.extend(build_task(spec, ex, task_id, resolve, checkout))
        except (BuildInputError, BuildRefused, CatalogError, TreeError, oci.OciError) as exc:
            outcomes.extend(TaskOutcome(task_id, v, "refused", str(exc)) for v in spec.variants)
        except CommandFailed as exc:
            outcomes.extend(TaskOutcome(task_id, v, "failed", str(exc)) for v in spec.variants)
    return outcomes


def batch_exit_code(outcomes: list[TaskOutcome]) -> int:
    """0 only when every task has an image (built now or recorded before); a batch that
    produced nothing fails clearly."""
    if outcomes and all(o.status in ("built", "skipped") for o in outcomes):
        return 0
    return 1


def summary(outcomes: list[TaskOutcome]) -> str:
    produced = sum(1 for o in outcomes if o.status in ("built", "skipped"))
    head = (
        f"batch: {produced}/{len(outcomes)} tasks have an image"
        if produced
        else "batch FAILED: no image was produced"
    )
    return json.dumps({"summary": head, "tasks": [asdict(o) for o in outcomes]}, indent=2)
