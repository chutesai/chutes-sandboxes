"""``catalog/leak_lists.py``, the exact-file lists from a task's Dockerfile, and the committed
Terminal-Bench 2 / 2.1 list (``catalog/tb2/leak-exceptions.json``). Synthetic task trees only."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import stat
import tarfile
from pathlib import Path

import pytest
from chutes_sandboxes_builder.leakexceptions import LeakExceptions, LeakExceptionsRefused

from tests.conftest import REPO_ROOT


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / f"catalog/{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


leak_lists = _load("leak_lists")

TB2_LIST = REPO_ROOT / "catalog/tb2/leak-exceptions.json"
TB2_LIST_SHA256 = "f24febb7eb9d27abad9db798abf76af41e83b7fc3904d30bf3cff580db870e7a"
PIN = "a" * 40
# The 9 tasks per set the builder's leak check refused.
TB2_TASKS = [
    "break-filter-js-from-html",
    "circuit-fibsqrt",
    "large-scale-text-editing",
    "overfull-hbox",
    "portfolio-optimization",
    "pytorch-model-recovery",
    "schemelike-metacircular-eval",
    "tune-mjcf",
    "write-compressor",
]


def _blob(tag: str, size: int = 300) -> bytes:
    return (tag.encode() * size)[:size]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _task(root: Path, task_id: str, dockerfile: str, env: dict, tests: dict) -> Path:
    task = root / task_id
    for rel, data in env.items():
        (task / "environment" / rel).parent.mkdir(parents=True, exist_ok=True)
        (task / "environment" / rel).write_bytes(data)
    for rel, data in tests.items():
        (task / "tests" / rel).parent.mkdir(parents=True, exist_ok=True)
        (task / "tests" / rel).write_bytes(data)
    (task / "environment").mkdir(parents=True, exist_ok=True)
    (task / "environment" / "Dockerfile").write_text(dockerfile)
    return task


SHIPS = """FROM python:3.13-slim
WORKDIR /app
# a comment
COPY input.txt /app/
COPY tests/public /app/test
COPY --chown=1000:1000 data.bin \\
     /opt/data.bin
COPY ["small.txt", "/app/"]
COPY --from=ghcr.io/example/tool:1 /tool /usr/bin/tool
"""


def _shipping_task(root: Path) -> Path:
    return _task(
        root,
        "t1",
        SHIPS,
        {
            "input.txt": _blob("in"),
            "tests/public/a.scm": _blob("a"),
            "tests/shadow/b.scm": _blob("b"),  # never copied: never listed
            "data.bin": _blob("d"),
            "small.txt": b"tiny",  # under the 256-byte floor
            "unshipped.txt": _blob("u"),
        },
        {
            "input-copy.txt": _blob("in"),
            "public/a.scm": _blob("a"),
            "shadow/b.scm": _blob("b"),
            "data.bin": _blob("d"),
            "small.txt": b"tiny",
            "unshipped.txt": _blob("u"),
        },
    )


def test_entries_are_the_shipped_files_equal_to_tests_files(tmp_path) -> None:
    _shipping_task(tmp_path)
    entries = leak_lists.task_entries("set-a", "t1", tmp_path / "t1")
    assert [(e["environment_path"], e["tests_paths"], e["sha256"], e["size"]) for e in entries] == [
        ("environment/data.bin", ["tests/data.bin"], _sha(_blob("d")), 300),
        ("environment/input.txt", ["tests/input-copy.txt"], _sha(_blob("in")), 300),
        ("environment/tests/public/a.scm", ["tests/public/a.scm"], _sha(_blob("a")), 300),
    ]
    reasons = {e["environment_path"]: e["reason"] for e in entries}
    assert "ships at /opt/data.bin;" in reasons["environment/data.bin"]
    assert "ships at /app/input.txt;" in reasons["environment/input.txt"]
    assert "ships at /app/test/a.scm;" in reasons["environment/tests/public/a.scm"]
    data, counts = leak_lists.build_list([("set-a", PIN, tmp_path, ["t1"])], "synthetic")
    listing = LeakExceptions.parse(data, _sha(data))
    listing.check_tree("set-a", "t1", tmp_path / "t1")  # the builder's own check passes
    assert counts == {"set-a/t1": 3}
    exemption = listing.exemption("set-a", "t1", "agent_ready", PIN)
    assert exemption is not None
    assert _sha(_blob("b")) not in exemption.files  # the hidden file is not exempted
    assert _sha(_blob("u")) not in exemption.files  # nor one the Dockerfile does not ship


def test_only_the_last_stage_ships(tmp_path) -> None:
    dockerfile = "FROM a AS build\nCOPY input.txt /x/\nFROM b\nWORKDIR /app\nCOPY data.bin .\n"
    _task(
        tmp_path,
        "t2",
        dockerfile,
        {"input.txt": _blob("in"), "data.bin": _blob("d")},
        {"input.txt": _blob("in"), "data.bin": _blob("d")},
    )
    entries = leak_lists.task_entries("set-a", "t2", tmp_path / "t2")
    assert [e["environment_path"] for e in entries] == ["environment/data.bin"]
    assert "ships at /app/data.bin;" in entries[0]["reason"]


@pytest.mark.parametrize(
    "line, extra, message",
    [
        ("COPY *.txt /app/", {}, "cannot read exactly"),
        ("COPY $SRC /app/", {}, "cannot read exactly"),
        ("COPY input.txt $DEST", {}, "cannot read exactly"),
        ("ADD https://example.com/x /app/", {}, "cannot read exactly"),
        ("ADD bundle.tar.gz /app/", {"bundle.tar.gz": b"x"}, "ADD of a local archive"),
        ("COPY <<EOF /app/x\nEOF", {}, "heredoc"),
        ("COPY ../outside /app/", {}, "outside the build context"),
        ("COPY missing.txt /app/", {}, "not in the build context"),
        ("COPY input.txt", {}, "without source and destination"),
        ("RUN true", {}, "nothing to list"),
        # A flag that may change what is copied refuses; --chown/--chmod need a value
        (
            "COPY --exclude=*.md input.txt /app/",
            {},
            r"a COPY flag the rule does not read \(--exclude\)",
        ),
        ("COPY --parents input.txt /app/", {}, r"\(--parents\)"),
        ("ADD --keep-git-dir=true input.txt /app/", {}, r"\(--keep-git-dir\)"),
        ("COPY --chown 1000 input.txt /app/", {}, r"\(--chown\)"),
    ],
)
def test_lines_the_rule_cannot_read_refuse_the_task(tmp_path, line, extra, message) -> None:
    _task(
        tmp_path,
        "t3",
        f"FROM a\nWORKDIR /app\n{line}\n",
        {"input.txt": _blob("in"), **extra},
        {"input.txt": _blob("in")},
    )
    with pytest.raises(leak_lists.ListRefused, match=message):
        leak_lists.task_entries("set-a", "t3", tmp_path / "t3")


def test_ownership_mode_and_link_flags_are_read(tmp_path) -> None:
    dockerfile = (
        "FROM a\nWORKDIR /app\nCOPY --link --chmod=644 --chown=1:1 input.txt /srv/in.txt\n"
        "ADD --chown=0:0 data.bin /app/\n"
    )
    _task(
        tmp_path,
        "t5",
        dockerfile,
        {"input.txt": _blob("in"), "data.bin": _blob("d")},
        {"input.txt": _blob("in"), "data.bin": _blob("d")},
    )
    entries = leak_lists.task_entries("set-a", "t5", tmp_path / "t5")
    assert [e["reason"].split(";")[0] for e in entries] == [
        "a file the task's environment build ships at /app/data.bin",
        "a file the task's environment build ships at /srv/in.txt",
    ]


def test_a_dockerignore_or_no_dockerfile_refuses(tmp_path) -> None:
    task = _task(
        tmp_path, "t4", "FROM a\nCOPY in.txt /app/\n", {"in.txt": _blob("i")}, {"i": _blob("i")}
    )
    (task / "environment" / ".dockerignore").write_text("*\n")
    with pytest.raises(leak_lists.ListRefused, match="dockerignore"):
        leak_lists.task_entries("set-a", "t4", task)
    (task / "environment" / ".dockerignore").unlink()
    (task / "environment" / "Dockerfile").unlink()
    with pytest.raises(leak_lists.ListRefused, match="no environment/Dockerfile"):
        leak_lists.task_entries("set-a", "t4", task)


def test_the_tree_cli_writes_a_private_mode_list_and_check_reads_it(tmp_path, capsys) -> None:
    _shipping_task(tmp_path / "tasks")
    out = tmp_path / "list.json"
    argv = ["tree", "--set", f"set-a={PIN}={tmp_path / 'tasks'}", "--task", "set-a/t1"]
    assert leak_lists.main([*argv, "--basis", "synthetic", "--out", str(out)]) == 0
    sha = _sha(out.read_bytes())
    assert capsys.readouterr().out == f"ok {sha} {out}\ntasks 1 entries 3\n  set-a/t1 3\n"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert leak_lists.main([*argv, "--basis", "synthetic", "--out", str(out)]) == 1  # never over
    capsys.readouterr()
    check = ["check", "--list", str(out), "--list-sha256", sha]
    assert leak_lists.main([*check, "--set", f"set-a={PIN}={tmp_path / 'tasks'}"]) == 0
    assert capsys.readouterr().out == f"ok {sha} tasks checked 1 entries 3\n"
    assert leak_lists.main([*check, "--set", f"set-a={'b' * 40}={tmp_path / 'tasks'}"]) == 1
    assert "are not for pin bbbbbbbbbbbb" in capsys.readouterr().err
    (tmp_path / "tasks" / "t1" / "tests" / "data.bin").write_bytes(_blob("changed"))
    assert leak_lists.main([*check, "--quiet", "--set", f"set-a={PIN}={tmp_path / 'tasks'}"]) == 1
    # --quiet: the refusal names the task, never a task file
    assert capsys.readouterr().err == "leak_lists.py: refused: t1: check_tree refused\n"


def _archive(tmp_path: Path) -> tuple[Path, str]:
    _shipping_task(tmp_path / "src")
    path = tmp_path / "gen.tar"
    with tarfile.open(path, "w") as tar:
        tar.add(tmp_path / "src" / "t1", arcname="tasks/t1")
        info = tarfile.TarInfo("tasks/t1/environment/link")
        info.type, info.linkname = tarfile.SYMTYPE, "input.txt"
        tar.addfile(info)
        manifest = json.dumps({"schema": "synthetic"}).encode()
        info = tarfile.TarInfo("GENERATED.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    return path, _sha(path.read_bytes())


def test_the_archive_cli_names_no_task_file(tmp_path, capsys) -> None:
    archive, sha = _archive(tmp_path)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    out = tmp_path / "private.json"
    argv = ["archive", "--set", f"gen-set={sha}={archive}", "--work", str(work)]
    assert leak_lists.main([*argv, "--task", "gen-set/t1", "--basis", "b", "--out", str(out)]) == 0
    listed = _sha(out.read_bytes())
    assert capsys.readouterr().out == f"ok {listed} {out}\ntasks 1 entries 3\n"
    assert list(work.iterdir()) == []  # the extraction is removed
    check = ["check", "--list", str(out), "--list-sha256", listed, "--work", str(work)]
    assert leak_lists.main([*check, "--quiet", "--set", f"gen-set={sha}={archive}"]) == 0
    assert capsys.readouterr().out == f"ok {listed} tasks checked 1 entries 3\n"
    assert list(work.iterdir()) == []
    out2 = tmp_path / "p2.json"
    bad = [*argv, "--task", "gen-set/absent", "--basis", "b", "--out", str(out2)]
    assert leak_lists.main(bad) == 1
    err = capsys.readouterr().err
    assert err == "leak_lists.py: refused: tasks not in the archive: ['absent']\n"
    wrong = ["archive", "--set", f"gen-set={'0' * 64}={archive}", "--work", str(work)]
    assert (
        leak_lists.main([*wrong, "--task", "gen-set/t1", "--basis", "b", "--out", str(out2)]) == 1
    )
    assert "not the pinned bytes" in capsys.readouterr().err
    # an unexpected refusal is reported by its kind only (its text could name a task file)
    assert leak_lists.main([*argv, "--task", "gen-set/t1", "--basis", "b", "--out", str(out)]) == 1
    assert capsys.readouterr().err == "leak_lists.py: refused: FileExistsError\n"


def test_the_committed_tb2_list() -> None:
    """The TB2 / TB2.1 list (18 tasks, 9 per set), generated from the trees at each set's pin
    (all 18 trees equal the candidate's tree_sha256): it loads as the builder loads it,
    names exactly the 9 tasks per set at the vms base's pins, keeps schemelike's hidden shadow
    tests out, and names an image path in every reason."""
    data = TB2_LIST.read_bytes()
    assert _sha(data) == TB2_LIST_SHA256
    listing = LeakExceptions.parse(data, TB2_LIST_SHA256)
    base = json.loads((REPO_ROOT / "catalog/sets.vms-base.json").read_text())
    pins = {s["set_id"]: s["source"]["pin"] for s in base["sets"]}
    assert listing.pins == {
        "terminal-bench-2": pins["terminal-bench-2"],
        "terminal-bench-2-1": pins["terminal-bench-2-1"],
    }
    for set_id in listing.pins:
        assert sorted(t for s, t in listing.entries if s == set_id) == TB2_TASKS
        assert sum(len(v) for (s, _), v in listing.entries.items() if s == set_id) == 45
    doc = json.loads(data)
    for set_doc in doc["sets"]:
        for entry in set_doc["entries"]:
            assert "shadow_test" not in entry["environment_path"]
            assert "ships at /app/" in entry["reason"]
    schemelike = listing.entries[("terminal-bench-2", "schemelike-metacircular-eval")]
    assert len(schemelike) == 33  # interp.py and tests/test's 32 files
    assert data == leak_lists.dump(doc)
    with pytest.raises(LeakExceptionsRefused):
        listing.exemption("terminal-bench-2", "tune-mjcf", "agent_ready", "0" * 40)
