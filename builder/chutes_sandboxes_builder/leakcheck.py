"""Leak check.

A build is refused when any layer contains:
- a path under ``/tests`` (after normalising ``./``, leading ``/`` and ``..``), except the
  ``/tests`` directory entry itself (below);
- a regular file of at least 256 bytes whose sha256 equals a file in the task's ``tests/``;
- for SWE-bench, the test-patch text.

Files under 256 bytes are left out of the content match (an empty ``__init__.py`` matches
common base-image files).

An empty ``/tests`` directory passes (CWE-bench
v2's base image has one). Only a directory entry named exactly ``/tests``, owned by uid 0 with no
group or world write bit, is let through, in any layer and any number of times
(grading uploads the tests into an existing ``/tests``, so a directory another user can write to
would let an agent leave files there that grading then runs; CWE-bench's base entry is uid 0, gid
0, 0755). Every other entry at or under ``/tests`` stays a finding, in whichever layer adds it: a
``/tests`` directory owned by another uid or writable by group or world, a file, symlink,
hardlink, device, FIFO or subdirectory under it, a whiteout of a member (``/tests/.wh.<name>``) or
the opaque marker (``/tests/.wh..wh..opq``), a whiteout of ``/tests`` itself (``/.wh.tests``), and
a ``/tests`` that is not a directory. So the image passes only when ``/tests`` is root's, not
writable by others, and has no entry of any kind under it in any layer.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import stat
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from chutes_sandboxes_builder.oci import iter_layers

if TYPE_CHECKING:  # the exact-file exception list (leakexceptions.py), which imports this module
    from chutes_sandboxes_builder.leakexceptions import Exemption

MIN_CONTENT_MATCH_BYTES = 256
_CHUNK = 1 << 20


class LeakFound(Exception):
    def __init__(self, findings: list[str]) -> None:
        super().__init__("; ".join(findings[:10]))
        self.findings = findings


def normalise_member(name: str) -> str:
    """Absolute, normalised POSIX path of a layer member (never escapes ``/``)."""
    path = posixpath.normpath("/" + name.replace("\\", "/"))
    while path.startswith("//"):
        path = path[1:]
    return path


def is_empty_tests_dir_entry(member: tarfile.TarInfo) -> bool:
    """The ``/tests`` directory entry itself: a directory member named exactly ``/tests`` once
    normalised (a whiteout's name ends in ``.wh.<name>``, so it is never this), owned by uid 0
    and with neither the group nor the world write bit."""
    return (
        member.isdir()
        and normalise_member(member.name) == "/tests"
        and member.uid == 0
        and not member.mode & 0o022
    )


def is_under_tests(name: str) -> bool:
    path = normalise_member(name)
    base = posixpath.basename(path)
    if base.startswith(".wh."):
        # A whiteout names a path too; ".wh..wh..opq" marks its directory.
        target = posixpath.dirname(path)
        if base != ".wh..wh..opq":
            target = posixpath.join(target, base[4:])
        path = target
    return path == "/tests" or path.startswith("/tests/")


@dataclass
class TaskTestsIndex:
    digests: set[str] = field(default_factory=set)
    test_patch: bytes = b""

    @classmethod
    def from_dir(cls, tests_dir: Path, test_patch: str | bytes | None = None) -> TaskTestsIndex:
        """Index every regular file of ``tests_dir`` (links are not followed). The walk either
        covers the whole tree or raises ``OSError``. A directory that cannot be listed or
        traversed is never skipped silently, since an incomplete index would let copied test
        content through."""
        digests = set()

        def unreadable(exc: OSError) -> None:
            raise exc

        for root, _dirs, files in os.walk(tests_dir, onerror=unreadable):
            for name in files:
                path = Path(root) / name
                # Path.is_file says no to a file this process cannot reach, from Python 3.14 on.
                if stat.S_ISREG(path.lstat().st_mode):
                    data = path.read_bytes()
                    if len(data) >= MIN_CONTENT_MATCH_BYTES:
                        digests.add(hashlib.sha256(data).hexdigest())
        patch = test_patch.encode() if isinstance(test_patch, str) else (test_patch or b"")
        return cls(digests, patch)


def _scan_file(handle, size: int, index: TaskTestsIndex) -> tuple[str, bool]:
    """Return (the sha256 when it matches a tests/ file, else "", test patch found)."""
    digest = hashlib.sha256()
    patch = index.test_patch
    keep = max(len(patch) - 1, 0)
    tail = b""
    found_patch = False
    while True:
        chunk = handle.read(_CHUNK)
        if not chunk:
            break
        digest.update(chunk)
        if patch and not found_patch:
            window = tail + chunk
            if patch in window:
                found_patch = True
            tail = window[-keep:] if keep else b""
    matched = size >= MIN_CONTENT_MATCH_BYTES and digest.hexdigest() in index.digests
    return (digest.hexdigest() if matched else ""), found_patch


def check_archive(
    archive: Path, index: TaskTestsIndex, exemption: Exemption | None = None
) -> list[str]:
    """Return the findings for an OCI archive (empty when clean). ``exemption`` lets through
    only content matches of the listed exact files (leakexceptions.py); no other rule changes."""
    findings: list[str] = []
    for layer_number, layer in enumerate(iter_layers(archive)):
        for member in layer:
            path = normalise_member(member.name)
            if is_empty_tests_dir_entry(member):
                # The directory alone passes; any entry under it is its own finding.
                continue
            if is_under_tests(member.name):
                findings.append(f"layer {layer_number}: path under /tests: {path}")
                continue
            if member.islnk() and is_under_tests(member.linkname):
                findings.append(f"layer {layer_number}: hardlink into /tests: {path}")
                continue
            if not member.isfile():
                continue
            handle = layer.extractfile(member)
            if handle is None:
                continue
            content, patch = _scan_file(handle, member.size, index)
            if content and not (exemption is not None and exemption.allows(path, content)):
                findings.append(f"layer {layer_number}: test file content at {path}")
            if patch:
                findings.append(f"layer {layer_number}: test-patch text in {path}")
    return findings


def enforce(
    archive: Path, index: TaskTestsIndex, exemption: Exemption | None = None
) -> list[dict[str, str]]:
    """Raise ``LeakFound`` on any finding; otherwise return the listed overlaps the exemption let
    through (the build record's ``test_file_overlap``; empty without one)."""
    findings = check_archive(archive, index, exemption)
    if findings:
        raise LeakFound(findings)
    return exemption.overlap() if exemption is not None else []
