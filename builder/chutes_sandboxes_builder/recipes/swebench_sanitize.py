"""swebench-verified's agent_ready version 3: the sanitize step (``swebench_sanitize.sh``).

Version 2's bytes (Terminus-2's tmux), then one step that runs ``swebench_sanitize.sh`` from
bind-mounted context files (in no layer and no history line): the agent image keeps no git history
after the task's base commit and no copy of the task's own package outside /testbed. The step's
inputs are context files too, so the recipe covers them: the script, the base commit, the
distribution and its import name (``PACKAGES``, by the row's repository). The step prints one
``SANITIZE {...}`` line (tags and refs deleted, the copies removed, pip-vendored copies reported)
for the build log. Only swebench-verified takes it.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

RECIPE_ID = "agent_ready.swebench_verified"
RECIPE_VERSION = 3
TARGET = "/opt/chutes/sanitize"
SCRIPT = "sanitize.sh"
SCRIPT_PATH = Path(__file__).with_name("swebench_sanitize.sh")
FILES = (SCRIPT, "base_commit", "distribution", "import_name")
# The repository of a SWE-bench Verified row -> (its distribution, its import name).
PACKAGES = {
    "astropy/astropy": ("astropy", "astropy"),
    "django/django": ("Django", "django"),
    "matplotlib/matplotlib": ("matplotlib", "matplotlib"),
    "mwaskom/seaborn": ("seaborn", "seaborn"),
    "pallets/flask": ("Flask", "flask"),
    "psf/requests": ("requests", "requests"),
    "pydata/xarray": ("xarray", "xarray"),
    "pylint-dev/pylint": ("pylint", "pylint"),
    "pytest-dev/pytest": ("pytest", "pytest"),
    "scikit-learn/scikit-learn": ("scikit-learn", "sklearn"),
    "sphinx-doc/sphinx": ("Sphinx", "sphinx"),
    "sympy/sympy": ("sympy", "sympy"),
}
_COMMIT = re.compile(r"[0-9a-f]{40}")


def context(config: Any) -> tuple[tuple[str, bytes], ...]:
    """The step's context files for a task's ``tests/config.json`` row (``ValueError`` for a row
    without a known repository or a 40-hex base commit)."""
    if not isinstance(config, dict):
        raise ValueError("config.json is not an object")
    repo, base = config.get("repo"), config.get("base_commit")
    if repo not in PACKAGES:
        raise ValueError(f"no sanitize package for repository {repo!r}")
    if not isinstance(base, str) or not _COMMIT.fullmatch(base):
        raise ValueError("config.json has no 40-hex base_commit")
    dist, module = PACKAGES[repo]
    return (
        (SCRIPT, SCRIPT_PATH.read_bytes()),
        ("base_commit", base.encode()),
        ("distribution", dist.encode()),
        ("import_name", module.encode()),
    )


def check_context(files: tuple[tuple[str, bytes], ...]) -> None:
    if tuple(name for name, _ in files) != FILES:
        raise ValueError(
            "the sanitize step takes its script, base commit, distribution and import name"
        )
    values = dict(files)
    if values[SCRIPT] != SCRIPT_PATH.read_bytes():
        raise ValueError("the sanitize script is not this package's")
    if not _COMMIT.fullmatch(values["base_commit"].decode("ascii", "replace")):
        raise ValueError("the base commit is not 40-hex")
    if (values["distribution"].decode(), values["import_name"].decode()) not in PACKAGES.values():
        raise ValueError("unknown distribution")


def step() -> str:
    """The step: the context files bind-mounted read-only at ``TARGET``; nothing stays in a layer."""
    return (
        f"RUN --mount=type=bind,target={TARGET} set -eux; "
        f'bash {TARGET}/{SCRIPT} "$(cat {TARGET}/base_commit)" '
        f'"$(cat {TARGET}/distribution)" "$(cat {TARGET}/import_name)"\n'
    )


SUMMARY_PREFIX = "SANITIZE "
SUMMARY_KEYS = (
    "base",
    "tags_deleted",
    "refs_deleted",
    "commits_reachable",
    "package",
    "pip_nonfunctional",
)
# The outcome message's note for a pip that no longer runs once its vendored copy is removed
# (sanitize.sh step 4); ``{}`` is each distinct reason the step recorded, joined by "; ".
PIP_NONFUNCTIONAL_NOTE = "pip: non-functional ({})"
# The reason of an entry in the older form (a bare interpreter path).
PIP_NONFUNCTIONAL_REASON = "vendored requests removed"


def summary(build_output: str) -> str:
    """The outcome message of a build whose step printed its ``SANITIZE {...}`` line: the counts
    (tags and refs deleted, commits reachable, package copies removed and kept, vendored copies
    removed, pips checked and pips non-functional), ``PIP_NONFUNCTIONAL_NOTE`` with the recorded
    reasons when a pip is non-functional, and the line's sha256. ``ValueError`` when the output holds no such line or
    one that is not the step's form."""
    lines = [
        ln.strip() for ln in build_output.splitlines() if ln.strip().startswith(SUMMARY_PREFIX)
    ]
    if not lines:
        raise ValueError("the build output holds no SANITIZE line")
    line = lines[-1]
    try:
        doc = json.loads(line[len(SUMMARY_PREFIX) :])
    except ValueError:
        raise ValueError("the SANITIZE line is not JSON") from None
    if not isinstance(doc, dict) or any(key not in doc for key in SUMMARY_KEYS):
        raise ValueError("the SANITIZE line lacks the step's fields")
    package = doc["package"] if isinstance(doc["package"], dict) else {}
    if not isinstance(doc["pip_nonfunctional"], list):
        raise ValueError("the SANITIZE line's pip_nonfunctional is not a list")
    counts = {
        "commits_reachable": doc["commits_reachable"],
        "tags_deleted": doc["tags_deleted"],
        "refs_deleted": doc["refs_deleted"],
        "setup_commit": str(doc.get("setup_commit") or "")[:12] or "none",
        # the root packaging files whose content the setup commit changes (sanitize.sh step 2)
        "setup_content": len(doc.get("setup_content") or []),
        "copies_removed": len(package.get("removed") or []),
        "copies_kept": len(package.get("kept") or []),
        "vendored_removed": len(package.get("vendored_removed") or []),
        # 1 when /root/.bashrc's conda activation became a static one (sanitize.sh step 3)
        "conda_static_activation": int(doc.get("conda_static_activation") or 0),
        "pip_checked": len(package.get("pip_checked") or []),
        "pip_nonfunctional": len(doc["pip_nonfunctional"]),
    }
    reasons = sorted(
        {
            str(entry.get("reason") or PIP_NONFUNCTIONAL_REASON)
            if isinstance(entry, dict)
            else PIP_NONFUNCTIONAL_REASON
            for entry in doc["pip_nonfunctional"]
        }
    )
    note = f" {PIP_NONFUNCTIONAL_NOTE.format('; '.join(reasons))}" if reasons else ""
    digest = hashlib.sha256(line.encode()).hexdigest()
    return (
        "sanitize "
        + " ".join(f"{k}={v}" for k, v in counts.items())
        + note
        + f" line_sha256={digest}"
    )
