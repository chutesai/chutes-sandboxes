"""The leak check lets an empty ``/tests`` directory through (CWE-bench v2's base image holds one)
and nothing else.

Only a directory entry named exactly ``/tests``, owned by uid 0 with no group or world write bit
(CWE-bench's base layer entry is uid 0, gid 0, 0755), passes, in any layer and any number of times.
A writable or non-root ``/tests`` directory is refused, and so is every entry of any kind under it
(file, empty file, symlink, hardlink, character or block device, FIFO, subdirectory, a member's
whiteout, the opaque marker), in whichever layer adds it, a whiteout of ``/tests`` itself and a
``/tests`` that is not a directory. The content and test-patch rules are unchanged. Synthetic OCI
archives only."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from chutes_sandboxes_builder.cli import main as cli_main
from chutes_sandboxes_builder.leakcheck import (
    LeakFound,
    TaskTestsIndex,
    check_archive,
    enforce,
    is_empty_tests_dir_entry,
)

# A layer member: (name, tar type, payload or link target[, header fields such as uid and mode]).
Member = (
    tuple[str, bytes, bytes | str | None] | tuple[str, bytes, bytes | str | None, dict[str, int]]
)
APP: Member = ("app/main.py", tarfile.REGTYPE, b"print(1)\n")
TESTS_DIR: Member = ("tests", tarfile.DIRTYPE, None)


def _tests_dir(uid: int = 0, gid: int = 0, mode: int = 0o755) -> Member:
    return ("tests", tarfile.DIRTYPE, None, {"uid": uid, "gid": gid, "mode": mode})


def _info(
    name: str, kind: bytes, value: bytes | str | None, fields: dict[str, int] | None = None
) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.type = kind
    for key, number in (fields or {}).items():
        setattr(info, key, number)
    data = b""
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        assert isinstance(value, str)
        info.linkname = value
    elif kind in (tarfile.CHRTYPE, tarfile.BLKTYPE):
        info.devmajor, info.devminor = 1, 3
    elif kind == tarfile.REGTYPE:
        assert isinstance(value, bytes)
        data = value
        info.size = len(data)
    return info, data


def _layer(members: list[Member]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, kind, value, *fields in members:
            info, data = _info(name, kind, value, *fields)
            tf.addfile(info, io.BytesIO(data) if info.isreg() else None)
    return gzip.compress(buf.getvalue(), mtime=0)


def _archive(path: Path, layers: list[list[Member]]) -> Path:
    """An OCI image layout tar with these layers (as tests/fakes/oci_archive.py writes one)."""
    blobs: dict[str, bytes] = {}
    descs = []
    for members in layers:
        gz = _layer(members)
        digest = "sha256:" + hashlib.sha256(gz).hexdigest()
        blobs[digest] = gz
        descs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest,
                "size": len(gz),
            }
        )
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    blobs[config_digest] = config
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config),
            },
            "layers": descs,
        }
    ).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    blobs[manifest_digest] = manifest
    index = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest_digest,
                    "size": len(manifest),
                }
            ],
        }
    ).encode()
    files = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "index.json": index}
    for digest, data in blobs.items():
        files["blobs/sha256/" + digest.split(":", 1)[1]] = data
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def _index(tmp_path: Path) -> TaskTestsIndex:
    tests = tmp_path / "task-tests"
    tests.mkdir(parents=True)
    (tests / "test.sh").write_bytes(b"#!/bin/bash\n" + b"echo check\n" * 40)
    return TaskTestsIndex.from_dir(tests, "diff --git a/t.py b/t.py\n+assert secret\n")


@pytest.mark.parametrize(
    "layers",
    [
        [[APP, TESTS_DIR]],  # CWE-bench's base: the directory and nothing under it
        [[TESTS_DIR], [APP]],
        [[APP], [TESTS_DIR], [("tests/", tarfile.DIRTYPE, None)]],  # again in a later layer
        [[("./tests", tarfile.DIRTYPE, None), APP]],
        [[("/tests", tarfile.DIRTYPE, None), APP]],
    ],
    ids=["one-layer", "first-layer", "repeated", "dot-slash", "absolute"],
)
def test_an_empty_tests_directory_passes(tmp_path: Path, layers: list[list[Member]]) -> None:
    archive = _archive(tmp_path / "img.tar", layers)
    index = _index(tmp_path)
    assert check_archive(archive, index) == []
    enforce(archive, index)


# Every kind of entry under /tests, each refused wherever it sits relative to the directory.
UNDER_TESTS: dict[str, Member] = {
    "file": ("tests/conftest.py", tarfile.REGTYPE, b"x"),
    "empty-file": ("tests/empty", tarfile.REGTYPE, b""),
    "symlink": ("tests/link", tarfile.SYMTYPE, "/etc/hostname"),
    "hardlink": ("tests/hard", tarfile.LNKTYPE, "app/main.py"),
    "char-device": ("tests/null", tarfile.CHRTYPE, None),
    "block-device": ("tests/disk", tarfile.BLKTYPE, None),
    "fifo": ("tests/pipe", tarfile.FIFOTYPE, None),
    "subdirectory": ("tests/sub", tarfile.DIRTYPE, None),
    "nested-subdirectory": ("tests/a/b", tarfile.DIRTYPE, None),
    "member-whiteout": ("tests/.wh.old", tarfile.REGTYPE, b""),
    "opaque-whiteout": ("tests/.wh..wh..opq", tarfile.REGTYPE, b""),
}
PLACEMENTS = {
    "same-layer": lambda entry: [[APP, TESTS_DIR, entry]],
    "later-layer": lambda entry: [[APP, TESTS_DIR], [entry]],
    "earlier-layer": lambda entry: [[entry], [APP, TESTS_DIR]],
    "without-the-directory": lambda entry: [[APP], [entry]],
}


@pytest.mark.parametrize("placement", sorted(PLACEMENTS))
@pytest.mark.parametrize("kind", sorted(UNDER_TESTS))
def test_any_entry_under_tests_is_refused_in_any_layer(
    tmp_path: Path, kind: str, placement: str
) -> None:
    entry = UNDER_TESTS[kind]
    archive = _archive(tmp_path / "img.tar", PLACEMENTS[placement](entry))
    findings = check_archive(archive, _index(tmp_path))
    assert findings and all("path under /tests" in f for f in findings)
    assert any(entry[0].split("/", 1)[1] in f for f in findings)
    with pytest.raises(LeakFound):
        enforce(archive, _index(tmp_path / "again"))


@pytest.mark.parametrize("with_directory", [True, False])
def test_a_whiteout_of_tests_itself_is_refused(tmp_path: Path, with_directory: bool) -> None:
    layers = [[APP, TESTS_DIR], [(".wh.tests", tarfile.REGTYPE, b"")]]
    if not with_directory:
        layers = [[APP], [(".wh.tests", tarfile.REGTYPE, b"")]]
    archive = _archive(tmp_path / "img.tar", layers)
    findings = check_archive(archive, _index(tmp_path))
    assert findings == ["layer 1: path under /tests: /.wh.tests"]


NOT_A_DIRECTORY: dict[str, Member] = {
    "file": ("tests", tarfile.REGTYPE, b"x"),
    "empty-file": ("tests", tarfile.REGTYPE, b""),
    "symlink": ("tests", tarfile.SYMTYPE, "/opt/elsewhere"),
    "relative-symlink": ("tests", tarfile.SYMTYPE, "app"),
    "hardlink": ("tests", tarfile.LNKTYPE, "app/main.py"),
    "char-device": ("tests", tarfile.CHRTYPE, None),
    "block-device": ("tests", tarfile.BLKTYPE, None),
    "fifo": ("tests", tarfile.FIFOTYPE, None),
}


@pytest.mark.parametrize("kind", sorted(NOT_A_DIRECTORY))
def test_a_tests_entry_that_is_not_a_directory_is_refused(tmp_path: Path, kind: str) -> None:
    archive = _archive(tmp_path / "img.tar", [[APP, NOT_A_DIRECTORY[kind]]])
    assert check_archive(archive, _index(tmp_path)) == ["layer 0: path under /tests: /tests"]
    # Beside an empty directory in another layer, still refused.
    both = _archive(tmp_path / "both.tar", [[APP, TESTS_DIR], [NOT_A_DIRECTORY[kind]]])
    assert check_archive(both, _index(tmp_path / "b")) == ["layer 1: path under /tests: /tests"]


def test_the_other_rules_still_apply_beside_an_empty_tests_directory(tmp_path: Path) -> None:
    index = _index(tmp_path)
    test_sh = (tmp_path / "task-tests" / "test.sh").read_bytes()
    cases: dict[str, list[list[Member]]] = {
        "content": [[APP, TESTS_DIR], [("opt/copy.sh", tarfile.REGTYPE, test_sh)]],
        "patch": [
            [APP, TESTS_DIR],
            [("opt/n.txt", tarfile.REGTYPE, b"a diff --git a/t.py b/t.py\n+assert secret\n b")],
        ],
        "hardlink-into": [[APP, TESTS_DIR], [("opt/x", tarfile.LNKTYPE, "tests/test.sh")]],
    }
    expected = {
        "content": "layer 1: test file content at /opt/copy.sh",
        "patch": "layer 1: test-patch text in /opt/n.txt",
        "hardlink-into": "layer 1: hardlink into /tests: /opt/x",
    }
    for label, layers in cases.items():
        archive = _archive(tmp_path / f"{label}.tar", layers)
        assert check_archive(archive, index) == [expected[label]], label


def test_only_a_directory_named_exactly_tests_is_the_empty_directory_entry() -> None:
    def member(name: str, kind: bytes) -> tarfile.TarInfo:
        return _info(name, kind, "x" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else b"")[0]

    assert is_empty_tests_dir_entry(member("tests", tarfile.DIRTYPE))
    assert is_empty_tests_dir_entry(member("./tests/", tarfile.DIRTYPE))
    assert is_empty_tests_dir_entry(member("a/../tests", tarfile.DIRTYPE))
    for name in ("tests/sub", "testsuite", "x/tests", ".wh.tests", "tests/.wh..wh..opq"):
        assert not is_empty_tests_dir_entry(member(name, tarfile.DIRTYPE)), name
    for kind in (tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
        assert not is_empty_tests_dir_entry(member("tests", kind)), kind


@pytest.mark.parametrize(
    ("uid", "gid", "mode"),
    [(0, 0, 0o755), (0, 1000, 0o755), (0, 0, 0o700), (0, 0, 0o555), (0, 0, 0o1755)],
    ids=["cwe-bench-base", "other-group", "private", "read-only", "sticky"],
)
def test_a_root_owned_tests_directory_without_group_or_world_write_passes(
    tmp_path: Path, uid: int, gid: int, mode: int
) -> None:
    # cwe-bench-base: ghcr.io/collinear-ai/cybersec-base-public@sha256:7897fd32..., layer 1
    # (sha256:47405813...), read anonymously: 'tests' dir, uid 0, gid 0, mode 0o755.
    archive = _archive(tmp_path / "img.tar", [[APP, _tests_dir(uid, gid, mode)]])
    assert check_archive(archive, _index(tmp_path)) == []


@pytest.mark.parametrize(
    "mode", [0o775, 0o757, 0o777, 0o1777, 0o2775, 0o722, 0o720, 0o702], ids=oct
)
def test_a_group_or_world_writable_tests_directory_is_refused(tmp_path: Path, mode: int) -> None:
    entry = _tests_dir(mode=mode)
    archive = _archive(tmp_path / "img.tar", [[APP, entry]])
    assert check_archive(archive, _index(tmp_path)) == ["layer 0: path under /tests: /tests"]
    # A writable entry in a later layer is refused beside a sound one in the base.
    later = _archive(tmp_path / "later.tar", [[APP, TESTS_DIR], [entry]])
    assert check_archive(later, _index(tmp_path / "l")) == ["layer 1: path under /tests: /tests"]
    with pytest.raises(LeakFound):
        enforce(later, _index(tmp_path / "e"))


@pytest.mark.parametrize("uid", [1, 1000, 65534])
@pytest.mark.parametrize("mode", [0o755, 0o700])
def test_a_tests_directory_owned_by_another_user_is_refused(
    tmp_path: Path, uid: int, mode: int
) -> None:
    entry = _tests_dir(uid=uid, gid=0, mode=mode)
    archive = _archive(tmp_path / "img.tar", [[APP, entry]])
    assert check_archive(archive, _index(tmp_path)) == ["layer 0: path under /tests: /tests"]
    later = _archive(tmp_path / "later.tar", [[APP, TESTS_DIR], [entry]])
    assert check_archive(later, _index(tmp_path / "l")) == ["layer 1: path under /tests: /tests"]


def test_the_empty_directory_entry_needs_root_and_no_group_or_world_write() -> None:
    def member(uid: int, mode: int) -> tarfile.TarInfo:
        return _info("tests", tarfile.DIRTYPE, None, {"uid": uid, "mode": mode})[0]

    assert is_empty_tests_dir_entry(member(0, 0o755))
    assert not is_empty_tests_dir_entry(member(0, 0o775))
    assert not is_empty_tests_dir_entry(member(0, 0o757))
    assert not is_empty_tests_dir_entry(member(1000, 0o755))


def test_the_builder_cli_passes_an_empty_tests_directory_and_refuses_content(
    tmp_path: Path, capsys
) -> None:
    tests = tmp_path / "task-tests"
    tests.mkdir()
    (tests / "test.sh").write_bytes(b"#!/bin/bash\n" + b"echo check\n" * 40)
    clean = _archive(tmp_path / "clean.tar", [[APP, TESTS_DIR]])
    assert cli_main(["leakcheck", "--archive", str(clean), "--tests", str(tests)]) == 0
    assert "leakcheck: clean" in capsys.readouterr().out
    dirty = _archive(tmp_path / "dirty.tar", [[APP, TESTS_DIR], [UNDER_TESTS["file"]]])
    assert cli_main(["leakcheck", "--archive", str(dirty), "--tests", str(tests)]) != 0
    writable = _archive(tmp_path / "writable.tar", [[APP, _tests_dir(mode=0o777)]])
    assert cli_main(["leakcheck", "--archive", str(writable), "--tests", str(tests)]) != 0
