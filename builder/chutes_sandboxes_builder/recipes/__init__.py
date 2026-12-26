"""Build recipes: each non-base variant is an overlay ``FROM <base digest>``.

The task's own Dockerfile is never edited beyond pinning its FROM lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes_builder.recipes import (
    nl2repo,
    openshell,
    swebench_multilingual,
    swebench_pro,
    swebench_sanitize,
)
from chutes_sandboxes_builder.recipes.swebench_offline import IDENTITY, identity_from_config


@dataclass(frozen=True)
class Overlay:
    recipe_id: str
    recipe_version: int
    dockerfile: str
    build_args: dict[str, str] = field(default_factory=dict)
    # Files of the overlay's build context, by name (``RUN --mount=type=bind`` reads them; they
    # are in no layer). Their names and sha256s are part of the recipe's bytes.
    context: tuple[tuple[str, bytes], ...] = ()

    @property
    def bytes(self) -> bytes:
        data = self.dockerfile.encode()
        if self.context:
            data += swebench_pro.context_manifest(self.context)
        return data


def _from(base_ref: str) -> str:
    if "@sha256:" not in base_ref:
        raise ValueError("overlays build FROM a base digest")
    return f"FROM {base_ref}\n"


# Terminus-2 installs these during setup otherwise (hb:agents/terminus_2/tmux_session.py:99).
# Version 2: an apt install that fails is sent once more with the image's
# own release as the target (`-t <VERSION_CODENAME>`), so a package the release's main suite holds
# is taken from there. That is the Debian 11 images' case (26 Pro V2 openlibrary tasks): bullseye's
# security suite has been archived since its LTS ended, yet deb.debian.org's bullseye-security
# index still names python3-pkg-resources 52.0.0-4+deb11u2 (asciinema's dependency), whose pool
# file it no longer serves (404, apt-get exit 100); bullseye main still holds 52.0.0-4. An install
# that works the first time is unchanged. When both fail, or the image names no release, the step
# fails (with apt's status, or 1).
_APT_INSTALL = "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends"
_TMUX_OWN_RELEASE = (
    'release="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")" && [ -n "$release" ] && '
    + _APT_INSTALL
    + ' -t "$release" tmux asciinema'
)
_TMUX = (
    "RUN set -eux; "
    "if command -v apt-get >/dev/null; then apt-get update && "
    "{ " + _APT_INSTALL + " tmux asciinema || { " + _TMUX_OWN_RELEASE + "; }; } "
    "&& rm -rf /var/lib/apt/lists/*; "
    "elif command -v apk >/dev/null; then apk add --no-cache tmux asciinema; "
    "elif command -v dnf >/dev/null; then dnf install -y tmux asciinema; "
    "elif command -v yum >/dev/null; then yum install -y tmux asciinema; "
    "else echo 'no package manager for tmux' >&2; exit 1; fi\n"
)

# The Terminal-Bench sets' overlay:
# the same tmux install, but the apt
# lists stay in the image. The upstream TB images keep their lists, and a task whose solution (or an
# agent) runs `apt-get install X` without `apt-get update` (chess-best-move's stockfish,
# code-from-image's and gcode-to-text's tesseract-ocr) needs them. Its own recipe id, so
# ``agent_ready.harbor`` (swebench-verified) stays byte-equal.
_TMUX_KEEP_LISTS = (
    "RUN set -eux; "
    "if command -v apt-get >/dev/null; then apt-get update && "
    "{ " + _APT_INSTALL + " tmux asciinema || { " + _TMUX_OWN_RELEASE + "; }; }; "
    "elif command -v apk >/dev/null; then apk add --no-cache tmux asciinema; "
    "elif command -v dnf >/dev/null; then dnf install -y tmux asciinema; "
    "elif command -v yum >/dev/null; then yum install -y tmux asciinema; "
    "else echo 'no package manager for tmux' >&2; exit 1; fi\n"
)
TERMINAL_BENCH_SETS = ("terminal-bench-2", "terminal-bench-2-1")
# Terminal-Bench 3.0, 4.0 and 4.1: Harbor's separate verifier on every task. Their
# agent_ready is Terminal-Bench's overlay version 1 (tmux and asciinema, apt lists kept), or
# version 2 for a drift-pinned task (``TB34_DRIFT_PINS``); their grader_ready is the task's own
# verifier image (``batch.SEPARATE_VERIFIER_SETS``, recipe ``grader_ready.harbor_separate``),
# with no overlay.
TERMINAL_BENCH_SEPARATE_SETS = ("terminal-bench-3", "terminal-bench-4", "terminal-bench-4-1")
# Terminal-Bench-Science 0.1, a separate verifier on every task, built from its
# sources as Terminal-Bench 3.0: the same agent_ready (Terminal-Bench's overlay version 1). Kept beside
# TB34's tuple, which stays as it is.
BENCH_TERMINAL_BENCH_SEPARATE_SETS = ("terminal-bench-science",)
# Sets whose agent_ready is SWE-bench Verified's plain tmux overlay
# (``agent_ready.harbor`` version 2, the same bytes): SWE-bench Multilingual (its /testbed is the
# repository's own), NL2Repo-Bench (/testbed links to /workspace in its base) and AutomationBench (the
# function-calling agent needs no tmux; Harbor's own agents and console checks do). DeepSWE v1.1:
# over upstream's prebuilt task image by digest; /app is its repository,
# with no /testbed link (a separate verifier grades the collect hook's artifact, not a diff of /testbed).
PLAIN_AGENT_READY_SETS = (
    swebench_multilingual.SET_ID,
    nl2repo.SET_ID,
    "automationbench-public",
    "cwe-bench-2",
    "deepswe-1-1",
)

# Upstream-drift pins (catalog sequence 6: "upstream-drift pins, recorded per task and visible
# to agents"). A pinned task's agent_ready is ``agent_ready.terminal_bench`` version 2: version 1's
# bytes, then the task's pin lines, which write the pin's own file(s) and add one line per pin to
# /etc/chutes/drift-pins.txt, the agent-visible statement of what was pinned and why. Every other
# Terminal-Bench task renders version 1 byte for byte. Each pin was proved locally (the oracle
# fails without it and passes with it; qemu-alpine-ssh's pin removes its
# apt 404s, after which its oracle passed 1 of 3 runs: solve.sh returns before the guest's sshd is up,
# an upstream race the admission run decides): the pins make the artifact the task
# pins available again (apt preferences, apt's snapshot mode, a snapshot source with a version
# preference, pip constraints), except mcmc-sampling-stan, whose solve.sh hard-codes its CRAN
# repository, so cmake is preinstalled and remotes keeps the task's own StanHeaders.
_DRIFT_PINS_FILE = "/etc/chutes/drift-pins.txt"
_DRIFT_SET = "set 2026-11-27"


def _drift_statement(text: str, when: str = _DRIFT_SET) -> str:
    """One agent-visible line of /etc/chutes/drift-pins.txt (no quote: it is a printf argument)."""
    if "'" in text or "\n" in text:
        raise ValueError("a drift pin statement is one line without a single quote")
    return f"printf '%s\\n' 'chutes drift pin: {text}; {when}' >> {_DRIFT_PINS_FILE}"


def _printf_file(lines: tuple[str, ...], path: str, append: bool = False) -> str:
    if any("'" in line or "\n" in line for line in lines):
        raise ValueError("a pinned file line is one line without a single quote")
    quoted = " ".join(f"'{line}'" for line in lines)
    return f"printf '%s\\n' {quoted} {'>>' if append else '>'} {path}"


_PIN_BULLSEYE_SECURITY = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        (
            "Explanation: chutes drift pin: bullseye-security pool files answer 404; take bullseye",
            "Package: *",
            "Pin: release n=bullseye-security",
            "Pin-Priority: 100",
        ),
        "/etc/apt/preferences.d/chutes-drift-pin",
    )
    + "; "
    + _drift_statement(
        "apt prefers bullseye over bullseye-security (/etc/apt/preferences.d/chutes-drift-pin) "
        "because deb.debian.org still indexes bullseye-security versions whose pool files answer "
        "404 (curl 7.74.0-1.3+deb11u16, libnghttp2-14 1.43.0-1+deb11u3)"
    )
    + "\n"
)
_PIN_PLANARITY = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        ("# chutes drift pin: planarity 1.0.0 breaks pyknotid 0.5.3", "planarity<1"),
        "/etc/chutes/drift-constraints.txt",
    )
    + "; "
    + _drift_statement(
        "pip installs planarity<1 (PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt) because "
        "planarity 1.0.0 no longer sets the node pos attribute that pyknotid 0.5.3 reads"
    )
    + "\nENV PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt\n"
)
_PIN_CMAKE_REMOTES = (
    "RUN set -eux; "
    + _APT_INSTALL
    + " cmake; mkdir -p /etc/chutes; "
    + _drift_statement(
        "cmake is preinstalled (Ubuntu noble apt) and R_REMOTES_UPGRADE=never is set because CRAN "
        "RcppParallel 6.2.1 (2026-08-27; a StanHeaders/rstan dependency) builds its bundled TBB "
        "with cmake, and remotes would otherwise upgrade the pinned StanHeaders 2.32.10 of the "
        "task to the current CRAN 2.39.0, whose stanc rejects the old Stan array syntax"
    )
    + "\nENV R_REMOTES_UPGRADE=never\n"
)
_PIN_DEBIAN_SNAPSHOT = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        (
            "// chutes drift pin: the Debian archive as of 2025-10-31 (snapshot.debian.org)",
            'APT::Snapshot "20251031T000000Z";',
            'Acquire::Check-Valid-Until "false";',
        ),
        "/etc/apt/apt.conf.d/50chutes-drift-snapshot",
    )
    + "; apt-get update; "
    + _drift_statement(
        "apt reads the Debian archive as of 2025-10-31T00:00Z from snapshot.debian.org "
        "(APT::Snapshot in /etc/apt/apt.conf.d/50chutes-drift-snapshot, with Acquire::Check-Valid-Until "
        "false for every apt source, as the Release files of the snapshot have expired) because the task "
        "pins dpkg-dev=1.22.21 and trixie now ships 1.22.22"
    )
    + "\n"
)
_PIN_NOBLE_CURL_SETUPTOOLS = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        (
            "Types: deb",
            "URIs: https://snapshot.ubuntu.com/ubuntu/20251031T000000Z",
            "Suites: noble-security",
            "Components: main",
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg",
        ),
        "/etc/apt/sources.list.d/chutes-drift-snapshot.sources",
    )
    + "; "
    + _printf_file(
        (
            "Explanation: chutes drift pin: curl 8.5.0-2ubuntu10.6 (the task pins it) from "
            "snapshot.ubuntu.com",
            "Package: curl libcurl4t64 libcurl3t64-gnutls",
            "Pin: version 8.5.0-2ubuntu10.6",
            "Pin-Priority: 990",
        ),
        "/etc/apt/preferences.d/chutes-drift-pin",
    )
    + "; apt-get update; "
    + _drift_statement(
        "apt takes curl, libcurl4t64 and libcurl3t64-gnutls 8.5.0-2ubuntu10.6 from "
        "snapshot.ubuntu.com noble-security as of 2025-10-31T00:00Z "
        "(/etc/apt/sources.list.d/chutes-drift-snapshot.sources, "
        "/etc/apt/preferences.d/chutes-drift-pin) because the task pins curl=8.5.0-2ubuntu10.6 "
        "and noble now ships 8.5.0-2ubuntu10.16"
    )
    + "\nRUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        (
            "# chutes drift pin: setuptools 82 removed pkg_resources (pystan 3.10.0 imports it)",
            "setuptools<82",
        ),
        "/etc/chutes/drift-constraints.txt",
        append=True,
    )
    + "; "
    + _drift_statement(
        "pip installs setuptools<82 (PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt) because "
        "setuptools 82.0.0 (2026-02-08) removed pkg_resources, which pystan 3.10.0 imports"
    )
    + "\nENV PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt\n"
)
# (set, task) -> the pin lines after version 1's tmux step. TB 2.1's build-pmars and
# rstan-to-pystan pass at their pin without one (rstan-to-pystan needs only the Launchpad hosts).
TB_DRIFT_PINS: dict[tuple[str, str], str] = {
    **{
        (set_id, task): _PIN_BULLSEYE_SECURITY
        for set_id in TERMINAL_BENCH_SETS
        for task in ("qemu-startup", "qemu-alpine-ssh")
    },
    **{(set_id, "build-cython-ext"): _PIN_PLANARITY for set_id in TERMINAL_BENCH_SETS},
    **{(set_id, "mcmc-sampling-stan"): _PIN_CMAKE_REMOTES for set_id in TERMINAL_BENCH_SETS},
    ("terminal-bench-2", "build-pmars"): _PIN_DEBIAN_SNAPSHOT,
    ("terminal-bench-2", "rstan-to-pystan"): _PIN_NOBLE_CURL_SETUPTOOLS,
}


# Terminal-Bench 3.0/4.0 drift pins (approved, each proved locally). Built as TB2's: a
# pinned task's agent_ready is ``agent_ready.terminal_bench`` version 2, version 1's bytes then the
# pin lines, each with its line in /etc/chutes/drift-pins.txt. cad-model's pin is a pip constraint in
# the agent image (upstream's own Terminal-Bench 4.1 fix). The other two pins change how the image
# is built (``batch.TB3_VERIFIER_FROM_TB4``, ``batch.TB3_SOURCE_EDITS``), so their agent_ready
# carries only the statement.
_TB34_DRIFT_SET = "set 2026-12-01"
_PIN_OCP_GORDON = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        ("# chutes drift pin: ocp_gordon after 0.2.2 imports OCP.collections", "ocp_gordon==0.2.2"),
        "/etc/chutes/drift-constraints.txt",
    )
    + "; "
    + _drift_statement(
        "pip installs ocp_gordon==0.2.2 (PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt) because "
        "build123d 0.10.0 resolves ocp_gordon unpinned and its later releases import "
        "OCP.collections, which the OCP build123d 0.10.0 installs lacks (Terminal-Bench 4.1 pins "
        "the same)",
        _TB34_DRIFT_SET,
    )
    + "\nENV PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt\n"
)
_PIN_FREECAD_VERIFIER = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _drift_statement(
        "the verifier image is the Terminal-Bench 4.0 published verifier image of the same tests "
        "tree, by digest, because building the 3.0 tests Dockerfile now fails: pip cannot upgrade "
        "the apt-installed vtk 9.2.6 for gnucleus-freecad-validator[render] 0.1.3",
        _TB34_DRIFT_SET,
    )
    + "\n"
)
_PIN_FONTS_URL = (
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _drift_statement(
        "the image takes its Google Fonts snapshot (google/fonts@de88e79a) from the Hugging Face "
        "dataset harborframework/terminal-bench-lfs at f01fff04, the address Terminal-Bench 4.0 "
        "uses, because the 3.0 address (terminal-bench-3.0-lfs at 527de472) answers 404",
        _TB34_DRIFT_SET,
    )
    + "\n"
)
TB34_DRIFT_PINS: dict[tuple[str, str], str] = {
    ("terminal-bench-3", "cad-model"): _PIN_OCP_GORDON,
    ("terminal-bench-4", "cad-model"): _PIN_OCP_GORDON,
    **{
        ("terminal-bench-3", task): _PIN_FREECAD_VERIFIER
        for task in ("freecad-impeller", "freecad-platform-drawing", "freecad-spring-clip")
    },
    ("terminal-bench-3", "layout-config-recreation2"): _PIN_FONTS_URL,
}


# Base drift pins: a pin
# the task's own environment build needs, so it is applied to the base definition (a set built from
# its sources), not to agent_ready. (set, task) -> (the exact text of the task's environment/Dockerfile
# it replaces, once; the replacement). As TB_DRIFT_PINS: the pin's own file under /etc/chutes and one
# agent-visible line in /etc/chutes/drift-pins.txt; the base recipe covers the pinned definition, so
# the build record's recipe_sha256 names it. Proved locally (the build
# fails at v0.1.0 without it and succeeds with requirements.txt's own lightglue line as a uv override).
_DRIFT_OVERRIDES_FILE = "/etc/chutes/drift-overrides.txt"
_LIGHTGLUE = (
    "lightglue @ git+https://github.com/cvg/LightGlue.git@eb42fee2d71449efb0aa5c10549752b5d75384d8"
)
_ANIMAL_REID_INSTALL = (
    "RUN uv venv /opt/venv --python /usr/local/bin/python \\\n"
    "    && uv pip install --python /opt/venv/bin/python --no-cache{override} "
    "-r /app/requirements.txt\n"
)
_PIN_LIGHTGLUE_OVERRIDE = (
    _ANIMAL_REID_INSTALL.format(override=""),
    "RUN set -eux; mkdir -p /etc/chutes; "
    + _printf_file(
        ("# chutes drift pin: the lightglue line of /app/requirements.txt", _LIGHTGLUE),
        _DRIFT_OVERRIDES_FILE,
    )
    + "; "
    + _drift_statement(
        "uv installs /app/requirements.txt with --override /etc/chutes/drift-overrides.txt "
        "(also UV_OVERRIDE), which holds the lightglue line of requirements.txt (LightGlue at "
        "eb42fee2), because gluefactory at 1f56839 requires lightglue from the moving default "
        "branch of LightGlue and uv refuses two URLs for one package",
        "set 2026-12-02",
    )
    + "\n"
    + _ANIMAL_REID_INSTALL.format(override=f" --override {_DRIFT_OVERRIDES_FILE}")
    + f"ENV UV_OVERRIDE={_DRIFT_OVERRIDES_FILE}\n",
)
BASE_DRIFT_PINS: dict[tuple[str, str], tuple[str, str]] = {
    ("terminal-bench-science", "animal-reid"): _PIN_LIGHTGLUE_OVERRIDE,
}


def base_drift_pin(set_id: str, task_id: str, dockerfile: str) -> str:
    """The base definition with the task's base drift pin applied (``BASE_DRIFT_PINS``); unchanged
    for every other task. The pinned text must occur exactly once, else ``ValueError``."""
    pin = BASE_DRIFT_PINS.get((set_id, task_id))
    if pin is None:
        return dockerfile
    old, new = pin
    if dockerfile.count(old) != 1:
        raise ValueError(f"{set_id}/{task_id}: the drift pin's text is not in the Dockerfile once")
    return dockerfile.replace(old, new)


# The base's user. A base image whose configuration names a
# user other than root (Terminal-Bench 3.0/4.0/4.1's risk-scorer-replay ``USER nobody`` and
# rs-archive-clone ``USER agent``) would run the tmux overlay's package install as that user, and
# apt-get exits 100 on its lock. The overlays that install tmux (and a pinned task's drift-pin
# lines, which write /etc and install packages) therefore run as root on such a base, and the
# base's user is restored as their last line, so the agent runs as the task's image says:
# ``FROM <base>``, ``USER 0`` (uid 0, which needs no passwd entry), the recipe's steps, ``USER <the
# base's user>``. The user is the
# base image's configuration ``User`` (``batch``: read from the archive of the base the builder has
# just built). On a base that runs as root (``User`` unset, ``root`` or ``0``, with any group)
# the overlay is the same bytes as before, under the same recipe id and version.
_ROOT_RUN_RECIPES = (
    "agent_ready.terminal_bench",
    "agent_ready.harbor",
    "agent_ready.swebench_pro",
    swebench_sanitize.RECIPE_ID,
)
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?")


def runs_as_root(user: str | None) -> bool:
    """Whether an image configuration's ``User`` is root: unset, ``root`` or ``0``, any group."""
    return (user or "").split(":", 1)[0] in ("", "root", "0")


def agent_ready(
    set_id: str,
    base_ref: str,
    task_id: str | None = None,
    base_user: str | None = None,
    context: tuple[tuple[str, bytes], ...] = (),
) -> Overlay:
    """The set's agent_ready overlay over ``base_ref``; ``base_user`` is the base image's
    configuration ``User`` (``None`` or a root user: the overlay as it always was). ``context``:
    swebench-verified's sanitize step's files (``swebench_sanitize.context``), which make its
    version 3; without them it is version 2, as before."""
    overlay = (
        _agent_ready(set_id, base_ref, task_id, context)
        if context
        else _agent_ready(set_id, base_ref, task_id)
    )
    if runs_as_root(base_user) or overlay.recipe_id not in _ROOT_RUN_RECIPES:
        return overlay
    assert base_user is not None
    if not _USER.fullmatch(base_user):
        raise ValueError(f"the base's user {base_user!r} cannot be restored by a USER line")
    head = _from(base_ref)
    if not overlay.dockerfile.startswith(head):
        raise ValueError(f"{overlay.recipe_id} does not start with its FROM line")
    steps = overlay.dockerfile[len(head) :]
    return Overlay(
        overlay.recipe_id,
        overlay.recipe_version,
        f"{head}USER 0\n{steps}USER {base_user}\n",
        dict(overlay.build_args),
        overlay.context,
    )


def openshell_ready(
    set_id: str,
    agent_ready_ref: str,
    workdir: str,
    context: tuple[tuple[str, bytes], ...],
    user: str | None = None,
) -> Overlay:
    """The set's openshell_ready overlay (recipes/openshell.py) over its agent_ready image
    ``agent_ready_ref``: its WorkingDir ``workdir`` and configuration ``User`` ``user`` (both read
    from the agent_ready image) and the pinned agent CLI tarballs ``context``. Over an image that does
    not run as root, the step runs as root and the user is restored last, as agent_ready does."""
    if set_id not in openshell.SETS:
        raise ValueError(f"no openshell_ready recipe for {set_id!r}")
    head = _from(agent_ready_ref)
    step = openshell.steps(workdir, context, set_id)
    if runs_as_root(user):
        text = head + step
    else:
        assert user is not None
        if not _USER.fullmatch(user):
            raise ValueError(
                f"the agent_ready image's user {user!r} cannot be restored by a USER line"
            )
        text = f"{head}USER 0\n{step}USER {user}\n"
    return Overlay(openshell.RECIPE_ID, openshell.RECIPE_VERSION, text, {}, context)


def _agent_ready(
    set_id: str,
    base_ref: str,
    task_id: str | None = None,
    context: tuple[tuple[str, bytes], ...] = (),
) -> Overlay:
    if context and set_id != "swebench-verified":
        raise ValueError(f"no agent_ready context for {set_id!r}")
    if set_id == "swebench-verified" and context:
        swebench_sanitize.check_context(context)
        return Overlay(
            swebench_sanitize.RECIPE_ID,
            swebench_sanitize.RECIPE_VERSION,
            _from(base_ref) + _TMUX + swebench_sanitize.step(),
            context=context,
        )
    if set_id in TERMINAL_BENCH_SETS:
        pin = TB_DRIFT_PINS.get((set_id, task_id)) if task_id is not None else None
        if pin is not None:
            return Overlay(
                "agent_ready.terminal_bench", 2, _from(base_ref) + _TMUX_KEEP_LISTS + pin
            )
        return Overlay("agent_ready.terminal_bench", 1, _from(base_ref) + _TMUX_KEEP_LISTS)
    if set_id in (*TERMINAL_BENCH_SEPARATE_SETS, *BENCH_TERMINAL_BENCH_SEPARATE_SETS):
        pin = TB34_DRIFT_PINS.get((set_id, task_id)) if task_id is not None else None
        if pin is not None:
            return Overlay(
                "agent_ready.terminal_bench", 2, _from(base_ref) + _TMUX_KEEP_LISTS + pin
            )
        return Overlay("agent_ready.terminal_bench", 1, _from(base_ref) + _TMUX_KEEP_LISTS)
    if set_id in ("swebench-verified", *PLAIN_AGENT_READY_SETS):
        return Overlay("agent_ready.harbor", 2, _from(base_ref) + _TMUX)
    if set_id == swebench_pro.SET_ID:
        # patch_transfer's /testbed (swebench_pro), then Terminus-2's tmux.
        body = swebench_pro.TESTBED_LINK + _TMUX
        return Overlay("agent_ready.swebench_pro", 2, _from(base_ref) + body)
    raise ValueError(f"no agent_ready recipe for {set_id!r}")


# The inline-script dependencies of the SWE-bench test.sh's `uv run parser.py`
# (adapters/swebench/.../task-template/tests/test.sh:82).
SWEBENCH_PARSER_DEPS = ["swebench==4.0.3", "datasets==2.16.1", "fastcore<1.11"]

# grader_ready version 2: test.sh's install line, run offline in the grader,
# installs from a wheelhouse filled during the networked build.
WHEELHOUSE = "/opt/chutes/wheelhouse"
TESTBED_PYTHON = "/opt/miniconda3/envs/testbed/bin/python"  # the SWE-bench testbed env
PIP_TARGETS = (".", ".[test]", ".[dev]")
# Run in /testbed by the testbed interpreter (any Python 3): download the project's build
# requirements (its pyproject [build-system] requires, else setuptools and wheel), which an
# isolated `pip install` fetches from the index, and, best effort, the install target's own
# dependencies. Never reads or copies test.sh.
WHEELHOUSE_SCRIPT = r"""import os, re, subprocess, sys
WHEELHOUSE = "/opt/chutes/wheelhouse"
target = sys.argv[1]
requires = ["setuptools>=40.8.0", "wheel"]
if os.path.exists("pyproject.toml"):
    with open("pyproject.toml") as f:
        text = f.read()
    section = re.search(r"(?ms)^\[build-system\]\s*$(.*?)(?=^\[|\Z)", text)
    listed = section and re.search(r"(?ms)^requires\s*=\s*\[(.*?)\]\s*$", section.group(1))
    if listed:
        requires = re.findall("[\"']([^\"']+)[\"']", listed.group(1)) or requires
def download(args):
    return subprocess.call([sys.executable, "-m", "pip", "download", "--dest", WHEELHOUSE] + args)
if download(requires) != 0:
    sys.exit("wheelhouse: the build requirements could not be downloaded")
if download([target]) != 0:
    print("wheelhouse: the target's dependencies were not all downloaded", file=sys.stderr)
"""

# The wheelhouse script's second form (grader_ready version 5, the plan's "fix the task's offline install
# inputs" for the swebench-verified tasks whose vms build failed at the wheelhouse step or the install preflight): it parses under
# Python 2 (sys.stderr.write instead of print(..., file=)), and it always fetches `wheel` with the build requirements (setuptools'
# editable backend asks for it even when pyproject's build-system list does not name it). Used only for WHEELHOUSE_2_TASKS.
WHEELHOUSE_SCRIPT_2 = WHEELHOUSE_SCRIPT.replace(
    """        requires = re.findall("[\\"']([^\\"']+)[\\"']", listed.group(1)) or requires
""",
    """        requires = re.findall("[\\"']([^\\"']+)[\\"']", listed.group(1)) or requires
if not any(re.match(r"wheel\\b", r) for r in requires):
    requires.append("wheel")
""",
).replace(
    """    print("wheelhouse: the target's dependencies were not all downloaded", file=sys.stderr)""",
    """    sys.stderr.write("wheelhouse: the target's dependencies were not all downloaded\\n")""",
)
# The tasks that build grader_ready version 5, each with its observed failure (builds vms-s5swev-*; the same as
# in the dev builds): every other task renders version 3 (or 4) byte for byte.
WHEELHOUSE_2_TASKS = {
    # testbed Python 2.7: version 1's script is a SyntaxError there, so the step fails before it downloads anything
    "psf__requests-1724": "python2-testbed",
    # pyproject's build-system names no wheel; the offline editable install's backend asks for it (preflight exit 1)
    "astropy__astropy-14995": "editable-backend-wheel",
}


def _wheelhouse(
    pip_target: str | None, reference: bool = False, script: str = WHEELHOUSE_SCRIPT
) -> str:
    """The wheelhouse and the offline variables; a prefetch only for a task that installs.
    ``reference`` (grader_ready version 4): the same prefetch once more, in a throwaway copy of
    /testbed with the reference patch applied, so the requirements the reference adds are in the
    wheelhouse too."""
    import base64

    run = f"RUN set -eux; mkdir -p {WHEELHOUSE}"
    if pip_target is not None:
        if pip_target not in PIP_TARGETS:
            raise ValueError(f"unknown pip target {pip_target!r}")
        encoded = base64.b64encode(script.encode()).decode()
        run += (
            f"; echo {encoded} | base64 -d > /opt/chutes/wheelhouse.py; "
            f'PY={TESTBED_PYTHON}; [ -x "$PY" ] || PY=python3; '
            f"cd /testbed; \"$PY\" /opt/chutes/wheelhouse.py '{pip_target}'; "
            "rm -f /opt/chutes/wheelhouse.py"
        )
    elif reference:
        raise ValueError("the reference prefetch is for a test.sh with an install line")
    if reference:
        encoded = base64.b64encode(script.encode()).decode()
        patch = f"{REFERENCE_TARGET}/{REFERENCE_PATCH}"
        run += (
            f"\nRUN --mount=type=bind,target={REFERENCE_TARGET} set -eux; "
            'W="$(mktemp -d)"; cp -a /testbed/. "$W/"; cd "$W"; '
            f"patch --batch --fuzz=5 -p1 -i {patch}; "
            f"echo {encoded} | base64 -d > /opt/chutes/wheelhouse.py; "
            f'PY={TESTBED_PYTHON}; [ -x "$PY" ] || PY=python3; '
            f"\"$PY\" /opt/chutes/wheelhouse.py '{pip_target}'; "
            'cd /; rm -rf "$W" /opt/chutes/wheelhouse.py'
        )
    return run + f"\nENV PIP_NO_INDEX=1 PIP_FIND_LINKS={WHEELHOUSE}\n"


# grader_ready version 4 (pylint-dev__pylint-4661): when
# the task's reference patch changes the project's packaging files, the wheelhouse also holds what
# the patched project requires (Pro V2's "prefetch at build" rule). The patch reaches the build as
# a read-only bind-mounted context file, in no layer and no history line, and the patched copy is
# removed in the same step. Every other swebench-verified task renders version 3 byte for byte.
REFERENCE_TARGET = "/opt/chutes/prefetch"
REFERENCE_PATCH = "gold.patch"
_PACKAGING_FILE = re.compile(
    r"(?:^|/)(?:setup\.py|setup\.cfg|pyproject\.toml|requirements[^/]*\.txt)$"
)
_SOLUTION_PATCH = re.compile(
    r"^cat > /testbed/solution_patch\.diff << '__SOLUTION__'\n(.*?\n)__SOLUTION__$", re.M | re.S
)


def reference_prefetch_context(solve_sh: str) -> tuple[tuple[str, bytes], ...]:
    """The bind-mounted context of grader_ready version 4 for a swebench-verified task: its
    reference patch (the diff ``solution/solve.sh`` writes to /testbed/solution_patch.diff) when
    that patch changes a packaging file (setup.py, setup.cfg, pyproject.toml, requirements*.txt),
    else nothing. A solve.sh without that form gives nothing."""
    found = _SOLUTION_PATCH.search(solve_sh)
    if found is None:
        return ()
    diff = found.group(1)
    paths = re.findall(r"^(?:\+\+\+ b/|--- a/)(\S+)", diff, re.M)
    if not any(_PACKAGING_FILE.search(path) for path in paths):
        return ()
    return ((REFERENCE_PATCH, diff.encode()),)


def swebench_parser_header() -> str:
    """test.sh's inline-script metadata block of parser.py, byte for byte."""
    deps = ", ".join(f'"{d}"' for d in SWEBENCH_PARSER_DEPS)
    return f'# /// script\n# requires-python = ">=3.11"\n# dependencies = [{deps}]\n# ///\n'


# swebench-verified's generated trees (graded by SWE-bench 4.1.0, ``catalog/bench_swev41.py``):
# test.sh runs the tree's tests/grade41.py as /parser.py, whose header names the third-party
# modules 4.1.0's vendored grading code imports, pinned at the versions swebench 4.0.3's
# environment resolved to, and no swebench package (an installed swebench's files equal the
# vendored ones, which the leak check refuses in an image).
SWEBENCH41_PARSER_DEPS = [
    "datasets==2.16.1",
    "fastcore==1.10.5",
    "python-dotenv==1.2.4",
    "requests==2.34.2",
    "unidiff==1.0.1",
    "chardet==7.7.0",
]


def swebench41_parser_header() -> str:
    """grade41.py's inline-script metadata block, byte for byte."""
    deps = "".join(f'#     "{d}",\n' for d in SWEBENCH41_PARSER_DEPS)
    return f'# /// script\n# requires-python = ">=3.11"\n# dependencies = [\n{deps}# ]\n# ///\n'


@dataclass(frozen=True)
class Grade41Parser:
    """A generated swebench-verified tree's grader_ready parser environment
    (``grader_ready.swebench41``): made from grade41.py's header (``swebench41_parser_header``),
    with no swebench package and no recorded fetches (grade41.py builds its test spec itself).
    ``setup_base``: for a task of ``UNCOMMITTED_SETUP_TASKS`` its base commit
    (``uncommitted_setup_base``), which adds ``uncommitted_setup_step``; None for every other."""

    header: str = field(default_factory=swebench41_parser_header)
    setup_base: str | None = None


# grader_ready version 3: run as /parser.py in the networked
# build, it records make_test_spec's fetches and serves them in the parser's environment only.
SWEBENCH_OFFLINE_SCRIPT = Path(__file__).with_name("swebench_offline.py")

# A generated swebench-verified tree whose task image carries a build tree owned by ids outside a
# grader sandbox's user namespace: matplotlib from config version 3.4 unpacks qhull's source
# tarball into /testbed/build/qhull-2020.2 with the tarball's own owner (197609:197121). Root in
# the grader can read that tree but cannot remove it, so test.sh's restore of /testbed before the
# second scoring run fails. Its grader_ready.swebench41 gives the tree to root, one step before
# the parser's (versions 4-6: versions 1-3 with that step), and checks that nothing under /testbed
# is then owned by an id above 65535 (outside a grader sandbox's map); every other task's recipe
# is unchanged.
OWNED_BUILD_TREE = "/testbed/build/qhull-2020.2"
OWNED_BUILD_TREE_REPO = "matplotlib/matplotlib"
OWNED_BUILD_TREE_SINCE = (3, 4)
OWNED_BUILD_TREE_STEP = (
    f"RUN set -eux; test -d {OWNED_BUILD_TREE}; chown -R -h root:root {OWNED_BUILD_TREE}; "
    'left=$(find /testbed \\( -uid +65535 -o -gid +65535 \\) -print -quit); test -z "$left"\n'
)


# A generated swebench-verified tree whose grader image keeps the task's test setup in a commit its
# own eval script discards. SWE-bench's task images commit their setup (here setup.py's pinned
# versions and tox.ini's ``pytest -rA``) over the task's base commit, and the eval script checks out
# the test files at the base commit. Where the test patch names no file to restore, SWE-bench 4.1.0
# writes ``git checkout <base commit>`` with no file list, which moves the whole tree to the base:
# the setup is gone, pytest prints no per-test line, and a passing test is graded as missing (the
# reference solution scores 0). The step moves the branch to the base commit and leaves the setup
# uncommitted, as the script assumes: the working tree is unchanged, and that checkout then keeps it.
# The tests, the eval script and the grading are unchanged. The task and its base commit, which the
# build checks against the tree's tests/config.json; one task only, and its grader_ready only
# (versions 7-9 of grader_ready.swebench41: versions 1-3 with the step first).
UNCOMMITTED_SETUP_TASKS = {
    "sphinx-doc__sphinx-9711": "81a4fd973d4cfcb25d01a7b0be62cdb28f82406d",
}
_COMMIT = re.compile(r"[0-9a-f]{40}")


def uncommitted_setup_base(set_id: str, task_id: str, base_commit: Any) -> str | None:
    """The base commit the task's grader image is moved to (``UNCOMMITTED_SETUP_TASKS``), None for
    every other task. ``base_commit`` is the tree's (tests/config.json); a reviewed task whose tree
    names another one is refused, for review."""
    if set_id != "swebench-verified" or task_id not in UNCOMMITTED_SETUP_TASKS:
        return None
    base = UNCOMMITTED_SETUP_TASKS[task_id]
    if base_commit != base:
        raise ValueError(f"{task_id}: the tree's base commit is not the reviewed one")
    return base


def uncommitted_setup_step(base: str) -> str:
    """One RUN line: the setup must be one commit over ``base``; the branch moves to ``base``; the
    index (and so the working tree) keeps the setup, which must then differ from ``base``."""
    if _COMMIT.fullmatch(base) is None:
        raise ValueError("the base commit is 40 lower-case hex characters")
    return (
        "RUN set -eux; cd /testbed; "
        f'test "$(git rev-parse HEAD^)" = {base}; tree=$(git write-tree); '
        f"git reset -q --soft {base}; "
        f'test "$(git rev-parse HEAD)" = {base}; test "$(git write-tree)" = "$tree"; '
        'test -n "$(git diff --cached --name-only)"\n'
    )


def owned_build_tree(identity: dict[str, str] | None) -> bool:
    """Whether a generated tree's grader_ready takes the build tree's owner step: its instance
    identity names ``OWNED_BUILD_TREE_REPO`` at a config version of ``OWNED_BUILD_TREE_SINCE`` or
    later (a version that is not dotted numbers is not one)."""
    if identity is None or identity.get("repo") != OWNED_BUILD_TREE_REPO:
        return False
    parts = str(identity.get("version", "")).split(".")
    if not all(part.isdigit() for part in parts):
        return False
    return tuple(int(part) for part in parts) >= OWNED_BUILD_TREE_SINCE


def grader_ready(
    set_id: str,
    base_ref: str,
    pip_target: str | None = None,
    identity: dict[str, str] | None = None,
    prefetch: Any = None,
    context: tuple[tuple[str, bytes], ...] = (),
    wheelhouse_2: bool = False,
) -> Overlay:
    """Version 3: the parser's environment is the one test.sh's
    ``cd / && uv run parser.py`` selects (uv keys it by the script's absolute path), created by
    running ``swebench_offline.py`` as ``/parser.py`` with the parser's metadata; that run
    records the fetches of ``make_test_spec`` for the task's ``identity`` (repo, version and
    environment_setup_commit from its tests/config.json, nothing else from tests/) and serves
    them offline in that environment only. Version 2's wheelhouse for test.sh's install line
    (``pip_target``: what that line installs, from ``chutes_sandboxes.harbor_install``; ``None``
    for a test.sh without one), ``PIP_NO_INDEX=1``, ``PIP_FIND_LINKS=/opt/chutes/wheelhouse``
    and ``UV_OFFLINE=1`` are unchanged. Version 4 is version 3 with one more
    wheelhouse step, from a copy of /testbed patched with the reference patch (``context``, the
    bind-mounted ``gold.patch`` of ``reference_prefetch_context``); it needs ``pip_target``. Version 5
    (``wheelhouse_2``, for ``WHEELHOUSE_2_TASKS`` only) is version 3 with ``WHEELHOUSE_SCRIPT_2``.

    A generated tree's (``prefetch`` a ``Grade41Parser``: its test.sh runs tests/grade41.py as
    /parser.py) is ``grader_ready.swebench41``, versions 1-3 being versions 3-5 above with the
    parser environment made from grade41.py's header instead (no swebench package, no recorded
    fetches); its ``identity`` decides only the owned build tree's step: for a task the rule names
    (``owned_build_tree``), versions 4-6 are versions 1-3 with ``OWNED_BUILD_TREE_STEP`` first.
    The parser's ``setup_base`` (one reviewed task's base commit) makes versions 7-9, versions 1-3
    with ``uncommitted_setup_step`` first.
    Every swebench-verified grader needs the identity."""
    import base64

    if set_id == swebench_pro.SET_ID:
        return swebench_pro_grader(base_ref, prefetch, context)
    if set_id == swebench_multilingual.SET_ID:
        # ``prefetch`` is the task's warm-up plan.
        if not isinstance(prefetch, swebench_multilingual.Plan):
            raise ValueError("the swebench-multilingual grader needs the task's warm-up plan")
        return swebench_multilingual.grader_ready(base_ref, prefetch, context)
    if set_id == nl2repo.SET_ID:
        # ``prefetch`` is the task's wheelhouse plan (requirements and the
        # dropped distributions the build refuses in the wheelhouse).
        if not isinstance(prefetch, nl2repo.Wheelhouse) or context:
            raise ValueError("the nl2repo-bench grader takes the task's Wheelhouse only")
        return nl2repo.grader_ready(base_ref, prefetch)
    if set_id != "swebench-verified":
        raise ValueError(
            "grader_ready is for swebench-verified, swebench-pro-v2, swebench-multilingual and "
            "nl2repo-bench only"
        )
    grade41 = isinstance(prefetch, Grade41Parser)
    if prefetch is not None and not grade41:
        raise ValueError("swebench-verified's grader_ready takes no prefetch but Grade41Parser")
    if identity is None:
        raise ValueError("grader_ready needs the task's instance identity (tests/config.json)")
    reference = bool(context)
    if reference and sorted(name for name, _ in context) != [REFERENCE_PATCH]:
        raise ValueError("the swebench-verified reference prefetch takes the reference patch only")
    if wheelhouse_2 and (reference or pip_target is None):
        raise ValueError(
            "grader_ready version 5 is for an install line without a reference prefetch"
        )
    if grade41:
        # A generated tree: the parser environment is grade41.py's, made from its header with a
        # body that imports nothing; nothing is recorded (grade41.py fetches nothing).
        if prefetch.header != swebench41_parser_header():
            raise ValueError("the grade41 parser header is not swebench41_parser_header()")
        stub = prefetch.header + 'print("parser environment ready")\n'
        parser = (
            "RUN set -eux; export PATH=/root/.local/bin:$PATH; "
            f"echo {base64.b64encode(stub.encode()).decode()} | base64 -d > /parser.py; "
            "cd /; uv run parser.py; rm -f /parser.py\n"
        )
    else:
        identity = identity_from_config(identity)  # strict patterns: safe as quoted arguments
        source = SWEBENCH_OFFLINE_SCRIPT.read_bytes()
        if not source.startswith(swebench_parser_header().encode()):
            raise ValueError("swebench_offline.py must carry test.sh's parser metadata")
        script = base64.b64encode(source).decode()
        args = " ".join(f"'{identity[key]}'" for key in IDENTITY)
        parser = (
            "RUN set -eux; export PATH=/root/.local/bin:$PATH; "
            f"echo {script} | base64 -d > /parser.py; "
            f"cd /; uv run parser.py record {args}; rm -f /parser.py\n"
        )
    owned = grade41 and owned_build_tree(identity)
    setup_base = prefetch.setup_base if grade41 else None
    if setup_base is not None and owned:
        raise ValueError("one grader_ready takes one repair step, not two")
    repair = OWNED_BUILD_TREE_STEP if owned else ""
    if setup_base is not None:
        repair = uncommitted_setup_step(setup_base)
    body = (
        repair
        + parser
        + _wheelhouse(
            pip_target, reference, WHEELHOUSE_SCRIPT_2 if wheelhouse_2 else WHEELHOUSE_SCRIPT
        )
        + "ENV UV_OFFLINE=1\n"
    )
    # grader_ready.swebench41 versions 1-3 are grader_ready.swebench's 3-5 with grade41.py's
    # parser environment; 4-6 are 1-3 with the owned build tree's step, 7-9 with the uncommitted
    # setup's.
    recipe, offset = ("grader_ready.swebench41", -2) if grade41 else ("grader_ready.swebench", 0)
    if owned:
        offset += 3
    if setup_base is not None:
        offset += 6
    if wheelhouse_2:
        return Overlay(recipe, 5 + offset, _from(base_ref) + body)
    if reference:
        return Overlay(recipe, 4 + offset, _from(base_ref) + body, context=context)
    return Overlay(recipe, 3 + offset, _from(base_ref) + body)


def swebench_pro_grader(
    base_ref: str,
    prefetch: swebench_pro.Prefetch | None,
    context: tuple[tuple[str, bytes], ...] = (),
) -> Overlay:
    """SWE-bench Pro V2's grader_ready (``recipes/swebench_pro.py``): /testbed, then the task's
    build-time prefetch; the reference and test patches are bind-mounted context only when a
    prefetch needs them. Version 1; version 2 for a module-graph or node-gyp prefetch,
    every other task's version 1 byte for byte."""
    if prefetch is None:
        raise ValueError("the swebench-pro-v2 grader needs the task's prefetch plan")
    names = sorted(name for name, _ in context)
    if prefetch.needs_patches and names != sorted(swebench_pro.CONTEXT_FILES):
        raise ValueError("the swebench-pro-v2 prefetch needs the reference and test patches")
    body = swebench_pro.grader_steps(prefetch)
    return Overlay(
        "grader_ready.swebench_pro",
        prefetch.version,
        _from(base_ref) + body,
        context=context if prefetch.needs_patches else (),
    )
