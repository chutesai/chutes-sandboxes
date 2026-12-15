"""NL2Repo-Bench's grader_ready (recipe ``grader_ready.nl2repo``, version 3).

The set's tasks come from the generated source ``catalog/bench_nl2repo.py``. Each task's base is a
deps-only image (``environment/Dockerfile``: the grading image's Python and its ``pip freeze`` minus the
target project, ``/workspace`` a git repository holding ``start.md``, ``/testbed`` a link to it), so no
layer holds a hidden test or the upstream source. Its agent_ready is the plain tmux overlay
(``agent_ready.harbor`` version 2, the same bytes SWE-bench Verified uses).

Grading runs offline in a grader started from grader_ready. Upstream graded online: ``pip install -e .``
fetched the original packaging's build backend from PyPI (pip's build isolation), and seven tasks'
commands install more packages. grader_ready is the base plus a **wheelhouse** of exactly those
requirements and their dependencies, downloaded while the image is built (network), and pip set to
read only that wheelhouse at grading (``PIP_NO_INDEX=1``, ``PIP_FIND_LINKS``), so the commands
``test.sh`` runs as upstream wrote them install offline. The requirements are the task's
``tests/meta.json`` ``wheelhouse`` list, which the generator writes for what the original
packaging's ``[build-system] requires`` (with setuptools, wheel and editables, which an editable
build's hooks ask for) and the reviewed extra installs need; the target project is never among them
(the generator refuses it). Version 2: the build also fails when the downloaded wheelhouse holds a
wheel or source distribution of one of the task's target distributions (``tests/meta.json``
``drop``), a dependency pulled in transitively included, since grading installs from it. Version 3:
every line is an exact version with the
sha256 of each file pip may select for it (``name==version --hash=sha256:...``; the versions the
set's first graded wheelhouses held, from the generator's reviewed hash file), written to
``/opt/chutes/nl2repo/wheelhouse.lock`` and downloaded with ``pip download --require-hashes``: a
file without a listed hash, or a dependency the list does not pin, fails the build. Nothing else of
``tests/`` is read, and the image holds no test file.

The module returns plain text and data (no import of the recipe package at import time), as
``swebench_pro`` does; ``grader_ready`` builds the ``Overlay`` lazily.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from chutes_sandboxes_builder.recipes import Overlay

SET_ID = "nl2repo-bench"
RECIPE_ID = "grader_ready.nl2repo"
RECIPE_VERSION = 3
WHEELHOUSE = "/opt/chutes/wheelhouse"
WHEELHOUSE_LOCK = "/opt/chutes/nl2repo/wheelhouse.lock"
META = "tests/meta.json"
# An exact version (``==``) of a distribution name and one or more sha256 hashes; no extra, range,
# URL, marker, option or path (the generator's WHEEL_PIN).
REQUIREMENT = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.!+_-]+(?: --hash=sha256:[0-9a-f]{64})+"
)
# A distribution name (PEP 508), as the generator's ``drop`` list holds them.
DIST_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
MAX_REQUIREMENTS = 64
MAX_DROP = 32
# The wheelhouse check, run by the image's own Python (3.7+) after the download: every file's
# distribution name, normalized (PEP 503), against the target names. A wheel's name is the part
# before its first "-"; a source distribution's may hold "-", so every prefix ending before a "-"
# and a digit is a candidate (a candidate that matches a target fails the build).
CHECK = (
    "import os,re,sys\n"
    "norm=lambda s:re.sub(r'[-_.]+','-',s).lower()\n"
    "d=sys.argv[1];drop={norm(n) for n in sys.argv[2:]};bad=[];files=sorted(os.listdir(d))\n"
    "for f in files:\n"
    " s=f[:-4] if f.endswith('.whl') else re.sub(r'\\.(tar\\.gz|tar\\.bz2|tar\\.xz|tgz|zip|tar)$','',f)\n"
    " names=[s.split('-')[0]] if f.endswith('.whl') else [s[:m.start()] for m in re.finditer(r'-(?=[0-9])',s)]+[s]\n"
    " if any(norm(n) in drop for n in names):bad.append(f)\n"
    "if bad:sys.exit('the wheelhouse holds a target distribution: '+' '.join(bad))\n"
    "print('wheelhouse: %d files, no target distribution' % len(files))\n"
)
# One line (a Dockerfile instruction ends at a newline): the check as a string literal, exec'd.
CHECK_COMMAND = f"exec({CHECK!r})"


@dataclass(frozen=True)
class Wheelhouse:
    """A task's grader wheelhouse: what to download, and the target distributions it may not hold."""

    requirements: tuple[str, ...]
    drop: tuple[str, ...]


def wheelhouse_plan(task_dir: Path) -> Wheelhouse:
    """The task's wheelhouse from ``tests/meta.json``: ``wheelhouse`` (hashed exact versions, each
    checked against ``REQUIREMENT``) and ``drop`` (the target distributions, each a ``DIST_NAME``; the list
    may be empty, but it must be there). A task without them, or with a malformed entry, is
    refused."""
    try:
        meta = json.loads((Path(task_dir) / META).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"nl2repo grader_ready: no readable {META}: {type(exc).__name__}"
        ) from None
    if not isinstance(meta, dict):
        raise ValueError(f"nl2repo grader_ready: {META} is not an object")
    reqs = meta.get("wheelhouse")
    if not isinstance(reqs, list) or not reqs or len(reqs) > MAX_REQUIREMENTS:
        raise ValueError(f"nl2repo grader_ready: {META} has no usable wheelhouse list")
    drop = meta.get("drop")
    if not isinstance(drop, list):
        raise ValueError(f"nl2repo grader_ready: {META} has no drop list")
    return Wheelhouse(tuple(check_requirements(reqs)), tuple(check_drop(drop)))


def check_requirements(reqs: Sequence[object]) -> list[str]:
    out = []
    for req in reqs:
        if not isinstance(req, str) or not REQUIREMENT.fullmatch(req):
            raise ValueError(f"nl2repo grader_ready: refused requirement {req!r}")
        out.append(req)
    names = [re.sub(r"[-_.]+", "-", req.split("==", 1)[0]).lower() for req in out]
    if len(set(names)) != len(names):
        raise ValueError("nl2repo grader_ready: duplicate requirement")
    return out


def check_drop(names: Sequence[object]) -> list[str]:
    if len(names) > MAX_DROP or not all(
        isinstance(n, str) and DIST_NAME.fullmatch(n) for n in names
    ):
        raise ValueError(f"nl2repo grader_ready: refused drop list {list(names)!r}")
    return list(names)  # type: ignore[arg-type]


def grader_steps(plan: Wheelhouse) -> str:
    """The overlay's body after its FROM line: the hashed wheelhouse lock written, the wheelhouse
    downloaded from it in hash-checking mode with the image's own interpreter during the networked
    build and checked for the target distributions, then pip pointed at it alone."""
    reqs = check_requirements(list(plan.requirements))
    drop = check_drop(list(plan.drop))
    lines = " ".join(shlex.quote(r) for r in reqs)
    targets = "".join(" " + shlex.quote(n) for n in drop)
    return (
        f"RUN set -eux; mkdir -p {WHEELHOUSE} {WHEELHOUSE_LOCK.rsplit('/', 1)[0]}; "
        f"printf '%s\\n' {lines} > {WHEELHOUSE_LOCK}; python -m pip download --no-cache-dir "
        f"--disable-pip-version-check --require-hashes --dest {WHEELHOUSE} -r {WHEELHOUSE_LOCK}; "
        f"ls {WHEELHOUSE}; python -I -c {shlex.quote(CHECK_COMMAND)} {WHEELHOUSE}{targets}\n"
        f"ENV PIP_NO_INDEX=1 PIP_FIND_LINKS={WHEELHOUSE} PIP_DISABLE_PIP_VERSION_CHECK=1\n"
    )


def grader_ready(base_ref: str, plan: Wheelhouse) -> Overlay:
    """``grader_ready.nl2repo`` version 3: ``FROM <base digest>`` and ``grader_steps``."""
    from chutes_sandboxes_builder.recipes import Overlay

    if "@sha256:" not in base_ref:
        raise ValueError("overlays build FROM a base digest")
    if not isinstance(plan, Wheelhouse):
        raise ValueError("nl2repo grader_ready takes the task's Wheelhouse (wheelhouse_plan)")
    return Overlay(RECIPE_ID, RECIPE_VERSION, f"FROM {base_ref}\n" + grader_steps(plan))
