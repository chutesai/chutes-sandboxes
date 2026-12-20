"""The install step of a SWE-bench Verified ``test.sh``.

``install_step(test_sh)`` returns test.sh's own bytes from its first byte through the end of
its install line, unchanged, so the shell options, ``cd /testbed``, the conda activation and
every repo-specific setup command before the install line (a Django locale, say) are kept.
Nothing after the install line (the test-file reset, the test patch, the tests) is included.
``None`` when test.sh has no install line. The pinned scripts' install lines take six forms
(``pip install -e .``, ``-e .[test]`` with or without ``--verbose``, ``-e .[dev]``,
``pip install .``, ``setup.py install`` and scikit-learn's
``pip install -v --no-use-pep517 --no-build-isolation -e .``); any other install line, two install
lines, or an install line after the test patch is refused (``InstallRefused``) and reported for
review: the task is ``build_failed``.

A task of an ``EVAL_SCRIPT_SETS`` set whose tree carries the benchmark's own eval script
(``tests/eval.sh``, which its test.sh runs: SWE-bench Verified graded by SWE-bench 4.1.0) takes its
install step from eval.sh, by the same extraction (``install_script``); its test.sh has no install
line of its own.

The same function serves the builder's preflight (grader_ready recipe version 2) and the
grader install exec of the patch-transfer verifier, in both seeding modes; it is in the client
package because the verifier needs it.

The grader install evidence (the oracle's grader install exec, ``harbor_run.grader_install_check``,
and the candidate's ``has_install_step``) applies to every patch-transfer set except those of
``INSTALL_EVIDENCE_EXEMPT_SETS``: SWE-bench
Multilingual, whose 300 test.sh files fall back to a ``pip install`` after their test patch (the
parser's fallback), which this extraction refuses, and no grading of theirs depends on such a step.
SWE-bench Verified and Pro V2 (no install line in any of its 642 pinned test.sh files) are
unchanged.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# The sets exempt from the grader install evidence
# (an exemption list, so every other set keeps the rule fail closed): SWE-bench Multilingual, whose
# test.sh embeds SWE-bench's own eval script and a parser fallback that installs after the test patch
# (``install_step`` refuses all 300), and whose builds and installs run in the graded eval itself.
INSTALL_EVIDENCE_EXEMPT_SETS: tuple[str, ...] = ("swebench-multilingual",)

# The sets whose task trees may carry the benchmark's own eval script, ``tests/eval.sh``, which
# test.sh runs; a tree that has one takes its install step from it.
EVAL_SCRIPT_SETS: tuple[str, ...] = ("swebench-verified",)

# The forms of the pinned dataset's install lines, each with whether the build prefetches for it:
# every form but scikit-learn's builds in pip's isolated environment (its build requirements come
# from the index, so the wheelhouse holds them); scikit-learn's ``--no-build-isolation`` line
# builds with the testbed environment's own packages and fetches nothing.
_FORMS: tuple[tuple[re.Pattern[str], bool], ...] = (
    (re.compile(r"python -m pip install -e \.(?P<extra>\[(?:test|dev)\])?(?: --verbose)?"), True),
    (re.compile(r"python -m pip install \.(?: --verbose)?"), True),
    (re.compile(r"python setup\.py install"), True),
    (re.compile(r"python -m pip install -v --no-use-pep517 --no-build-isolation -e \."), False),
)
# Any line that installs: a pip or setup.py install, whatever its form.
_ANY_INSTALL = re.compile(
    r"(?:^|[\s;&|(])(?:\S*/)?(?:python[0-9.]*\s+-m\s+)?pip[0-9.]*\s+install\b"
    r"|\bsetup\.py\s+(?:install|develop)\b"
    r"|\buv\s+pip\s+install\b"
)
# Where test.sh starts applying its test patch: the adapter echoes the diff into a file.
_PATCH_START = re.compile(r"^\s*(?:echo\s+'diff --git|git\s+apply\b|patch\s)")
_PATCH_END = re.compile(r"^'\s*>")
_QUOTE_CLOSE = re.compile(r"'\s*>")


class InstallRefused(ValueError):
    """A test.sh whose install step cannot be extracted (``build_failed``, for review)."""


@dataclass(frozen=True)
class InstallStep:
    prefix: bytes  # test.sh's first byte through the end of its install line, unchanged
    install_line: str  # that line, stripped
    prefix_sha256: str

    def __post_init__(self) -> None:
        if hashlib.sha256(self.prefix).hexdigest() != self.prefix_sha256:
            raise InstallRefused("prefix_sha256 is not the prefix's sha256")

    @property
    def prefix_text(self) -> str:
        return self.prefix.decode("utf-8")

    def argv(self) -> list[str]:
        """The grader exec and the builder preflight: ``bash -c <prefix>``."""
        return ["bash", "-c", self.prefix_text]

    @property
    def pip_target(self) -> str | None:
        """What the install line installs, for the build's wheelhouse prefetch: ``.`` or
        ``.[test]`` / ``.[dev]``; ``None`` for a line without build isolation (nothing to
        prefetch)."""
        for pattern, prefetch in _FORMS:
            match = pattern.fullmatch(self.install_line)
            if match:
                return "." + (match.groupdict().get("extra") or "") if prefetch else None
        raise InstallRefused(f"unknown install line form: {self.install_line[:120]!r}")

    def as_dict(self) -> dict[str, Any]:
        """JSON form (the verifier's kwargs travel in Harbor's trial configuration)."""
        return {
            "prefix": self.prefix_text,
            "install_line": self.install_line,
            "prefix_sha256": self.prefix_sha256,
        }

    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> InstallStep:
        return cls(
            prefix=str(doc["prefix"]).encode("utf-8"),
            install_line=str(doc["install_line"]),
            prefix_sha256=str(doc["prefix_sha256"]),
        )


def _is_install(line: str) -> bool:
    text = line.strip()
    return bool(text) and not text.startswith("#") and bool(_ANY_INSTALL.search(text))


def install_step(test_sh: bytes) -> InstallStep | None:
    """The install step of ``test_sh``, or ``None`` when it has no install line."""
    lines = test_sh.splitlines(keepends=True)
    found: list[tuple[int, str]] = []
    offset = 0
    ends: list[int] = []
    in_patch = False
    after_patch = False
    for index, raw in enumerate(lines):
        body = raw.rstrip(b"\r\n")
        ends.append(offset + len(body))
        offset += len(raw)
        try:
            line = body.decode("utf-8")
        except UnicodeDecodeError:
            if after_patch or in_patch:
                continue
            raise InstallRefused("test.sh is not UTF-8 before its test patch") from None
        if in_patch:
            # The quoted diff is data, not commands; it ends at the closing quote.
            if _PATCH_END.match(line):
                in_patch, after_patch = False, True
            continue
        if not after_patch and _PATCH_START.match(line):
            opening = line.lstrip()
            # ``echo 'diff --git ...`` opens a quoted diff unless it closes on the same line.
            in_patch = opening.startswith("echo '") and not _QUOTE_CLOSE.search(opening[6:])
            after_patch = not in_patch
            continue
        if _is_install(line):
            if after_patch:
                raise InstallRefused("test.sh installs after its test patch")
            found.append((index, line.strip()))
    if not found:
        return None
    if len(found) > 1:
        raise InstallRefused(f"test.sh has {len(found)} install lines")
    index, install_line = found[0]
    if not any(pattern.fullmatch(install_line) for pattern, _ in _FORMS):
        raise InstallRefused(f"unknown install line form: {install_line[:120]!r}")
    prefix = test_sh[: ends[index]]
    return InstallStep(
        prefix=prefix,
        install_line=install_line,
        prefix_sha256=hashlib.sha256(prefix).hexdigest(),
    )


def install_script(task_dir: Path, set_id: str) -> Path:
    """The script whose install line is the task's install step: ``tests/eval.sh`` for a task of an
    ``EVAL_SCRIPT_SETS`` set whose tree has one, else ``tests/test.sh``."""
    tests = Path(task_dir) / "tests"
    if set_id in EVAL_SCRIPT_SETS and (tests / "eval.sh").is_file():
        return tests / "eval.sh"
    return tests / "test.sh"


def install_supports(record: dict[str, Any] | None, *, has_install_step: bool) -> bool:
    """A task with an install step is supported only when the grader's
    install exec exited 0 without a timeout, whatever its reward; otherwise it is excluded
    ``install_offline_failed``. A task without one needs no record."""
    if not has_install_step:
        return True
    if not record:
        return False
    return record.get("exit_code") == 0 and not record.get("timed_out")
