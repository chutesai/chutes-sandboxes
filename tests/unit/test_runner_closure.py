"""The runner image's closure checks (``tools/check_runner_closure.py``) and the cache probe's
harness (``tools/runner_cache_probe.py``).

A Harbor or QA image passes with no payload and no guard exception; the isolated entry is checked
byte for byte and by mode; a QA image bakes no task. Record v2 keeps v1's seven checks."""

from __future__ import annotations

import importlib.util
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

_spec = importlib.util.spec_from_file_location(
    "check_runner_closure", REPO_ROOT / "tools/check_runner_closure.py"
)
assert _spec is not None and _spec.loader is not None
crc = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = crc  # dataclasses resolve their module's annotations
_spec.loader.exec_module(crc)

_probe_spec = importlib.util.spec_from_file_location(
    "runner_cache_probe", REPO_ROOT / "tools/runner_cache_probe.py"
)
assert _probe_spec is not None and _probe_spec.loader is not None
probe = importlib.util.module_from_spec(_probe_spec)
sys.modules[_probe_spec.name] = probe
_probe_spec.loader.exec_module(probe)


def _rootfs(tmp_path: Path) -> Path:
    rootfs = tmp_path / "rootfs"
    entry = rootfs / "usr/local/bin/chutes-runner-td"
    entry.parent.mkdir(parents=True)
    shutil.copyfile(crc.ENTRY_SOURCE, entry)
    entry.chmod(0o755)
    return rootfs


def test_the_checks_are_record_v2s_seven() -> None:
    from chutes_sandboxes_builder import runner_record as rr

    assert crc.CHECKS == rr.REQUIRED_CHECKS
    assert crc.HARNESSES == ("harbor", "qa")


def test_a_harbor_image_passes_with_no_payload_and_no_exception(tmp_path: Path) -> None:
    tasks = tmp_path / "tasks"
    (tasks / "terminal-bench-2/regex-log").mkdir(parents=True)
    report = crc.run_checks(harness="harbor", rootfs=_rootfs(tmp_path), tasks_root=tasks)
    assert report.ok and report.checks == dict.fromkeys(crc.CHECKS, True)
    assert report.payloads == [] and report.guard_exceptions == [] and report.problems == []


def test_a_qa_image_bakes_no_task_at_all(tmp_path: Path) -> None:
    """A QA image's tasks root holds nothing (the recipe adds only its empty ``task-images.json``);
    any baked entry fails ``approved_sets``."""

    def qa(tasks_root: Path) -> crc.Report:
        return crc.run_checks(
            harness="qa",
            rootfs=tmp_path / "rootfs" if (tmp_path / "rootfs").exists() else _rootfs(tmp_path),
            tasks_root=tasks_root,
        )

    clean = tmp_path / "clean"
    clean.mkdir()
    report = qa(clean)
    assert report.ok and report.payloads == [] and report.guard_exceptions == []
    harbor = tmp_path / "harbor"
    (harbor / "terminal-bench-2/a").mkdir(parents=True)
    report = qa(harbor)
    assert not report.checks["approved_sets"]
    assert report.problems == ["a QA image bakes no task, but has ['terminal-bench-2']"]


def test_another_harness_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown harness"):
        crc.run_checks(harness="other", rootfs=_rootfs(tmp_path), tasks_root=tmp_path)


def test_the_qa_cli_runs(tmp_path: Path) -> None:
    _rootfs(tmp_path)
    (tmp_path / "tasks").mkdir()
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(REPO_ROOT / "tools/check_runner_closure.py"),
            "--harness",
            "qa",
            "--rootfs",
            str(tmp_path / "rootfs"),
            "--tasks-root",
            str(tmp_path / "tasks"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["checks"] == dict.fromkeys(crc.CHECKS, True)


# ---------------------------------------------------------------------- the entry


def test_the_entry_execs_the_isolated_interpreter() -> None:
    text = crc.ENTRY_SOURCE.read_text()
    assert text.startswith("#!/bin/sh\n")
    assert [line for line in text.splitlines() if not line.startswith("#")] == [crc.ENTRY_EXEC]
    assert crc.ENTRY_EXEC.endswith("python -I -B -m chutes_sandboxes_runner.td_main")
    # Executable by all and not writable by others: a checkout gives 0755 or 0775 by the umask; the
    # image's own copy is checked at 0755 exactly (check_runner_closure).
    mode = crc.ENTRY_SOURCE.stat().st_mode & 0o777
    assert mode & 0o111 == 0o111 and not mode & 0o002


@pytest.mark.parametrize("change", ["bytes", "mode", "link"])
def test_another_entry_fails(tmp_path: Path, change: str) -> None:
    rootfs = _rootfs(tmp_path)
    entry = rootfs / "usr/local/bin/chutes-runner-td"
    if change == "bytes":
        entry.write_text(entry.read_text().replace(" -I", ""))
    elif change == "mode":
        entry.chmod(0o775)
    else:
        entry.unlink()
        entry.symlink_to(crc.ENTRY_SOURCE)
    assert crc.check_entry(rootfs)


def test_the_cli_prints_the_report_and_exits_1_on_a_failure(tmp_path: Path) -> None:
    rootfs, tasks = _rootfs(tmp_path), tmp_path / "tasks"
    tasks.mkdir()
    argv = [
        sys.executable,
        "-I",
        "-B",  # -I ignores PYTHONDONTWRITEBYTECODE
        str(REPO_ROOT / "tools/check_runner_closure.py"),
        "--harness",
        "harbor",
        "--rootfs",
        str(rootfs),
        "--tasks-root",
        str(tasks),
    ]
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"}
    ok = subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["checks"] == {name: True for name in crc.CHECKS}
    (rootfs / "usr/local/bin/chutes-runner-td").chmod(0o775)
    bad = subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
    assert bad.returncode == 1 and "is not mode 0755" in bad.stderr
    assert json.loads(bad.stdout)["checks"]["isolated_entry"] is False


# -------------------------------------------------------------------- the cache probe


def _probe(tmp_path: Path, workload) -> dict:
    recorder = probe.Recorder([])
    sys.addaudithook(recorder)  # audit hooks stay; the recorder records only while active
    environ: dict[str, str] = {"HOME": str(tmp_path / "home")}
    return probe.run_probe(
        {"entry": {}},
        lambda: workload,
        work=tmp_path / "work",
        environ=environ,
        recorder=recorder,
    )


def test_a_clean_probe_passes_and_sets_the_offline_posture(tmp_path: Path) -> None:
    environ: dict[str, str] = {}
    roots = probe.posture(tmp_path / "w", environ)
    assert environ["HF_HUB_OFFLINE"] == environ["HF_DATASETS_OFFLINE"] == "1"
    assert Path(environ["HF_HOME"]).resolve() in roots
    report = _probe(tmp_path, lambda set_id, spec: probe.SetResult(True, reward=1.0))
    assert report["passed"] and report["sets"] == {
        "entry": {"completed": True, "reward": 1.0, "error": None}
    }
    assert report["cache_reads"] == report["network_attempts"] == []


def test_a_cache_read_fails_the_probe(tmp_path: Path) -> None:
    def workload(set_id, spec):
        target = tmp_path / "work/cache/hf/datasets/x.lock"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x")
        return probe.SetResult(True, reward=0.0)

    report = _probe(tmp_path, workload)
    assert not report["passed"]
    assert report["cache_reads"] == [str(tmp_path / "work/cache/hf/datasets/x.lock")]


def test_a_network_attempt_fails_the_probe(tmp_path: Path) -> None:
    """The attempt is what counts, whatever its result."""

    def workload(set_id, spec):
        try:
            socket.getaddrinfo("localhost", 9, type=socket.SOCK_STREAM)
        except OSError:
            pass
        return probe.SetResult(True, reward=0.0)

    report = _probe(tmp_path, workload)
    assert not report["passed"]
    assert any(item.startswith("socket.getaddrinfo") for item in report["network_attempts"])


def test_a_completed_entry_without_the_expected_reward_fails_the_probe(tmp_path: Path) -> None:
    """The probe asserts the reward its workload earns, not only completion."""
    report = _probe(tmp_path, lambda set_id, spec: probe.SetResult(True, reward=0.0))
    assert report["sets"]["entry"] == {"completed": True, "reward": 0.0, "error": None}
    assert report["cache_reads"] == report["network_attempts"] == []
    assert not report["passed"]


def test_the_qa_probe_imports_the_qa_run_path(tmp_path: Path) -> None:
    """The QA image's probe has one entry, ``qa``: the QA run's modules import, under the
    hook, with no cache read and no network attempt."""
    recorder = probe.Recorder([])
    sys.addaudithook(recorder)  # audit hooks stay; the recorder records only while active
    report = probe.run_probe(
        {probe.QA_ENTRY: {}},
        probe.qa_workload,
        work=tmp_path / "work",
        environ={"HOME": str(tmp_path / "home")},
        recorder=recorder,
    )
    assert report["passed"] and report["sets"] == {
        "qa": {"completed": True, "reward": probe.EXPECTED_REWARD, "error": None}
    }
    assert report["cache_reads"] == report["network_attempts"] == []
    assert "chutes_sandboxes_runner.qa_trials" in probe.QA_MODULES


# The QA env installs no agent harness (envs/qa): its probe must pass with them all refused.
_NO_HARNESS = """
import importlib.abc, sys
BLOCKED = {"harbor", "litellm", "verifiers", "swebench", "datasets", "mcp"}
class Refuse(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path, target=None):
        if name.split(".")[0] in BLOCKED:
            raise ImportError(name)
sys.meta_path.insert(0, Refuse())
sys.argv = ["runner_cache_probe.py", *sys.argv[1:]]
sys.path[:0] = PATHS
import runpy
runpy.run_path(TOOL, run_name="__main__")
"""


def _run_probe_tool(tmp_path: Path, code: str, harness: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, "--harness", harness],
        capture_output=True,
        text=True,
        check=False,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
    )


def test_the_qa_probe_passes_with_no_agent_harness_installed(tmp_path: Path) -> None:
    code = _NO_HARNESS.replace(
        "PATHS", repr([str(REPO_ROOT / "src"), str(REPO_ROOT / "runners")])
    ).replace("TOOL", repr(str(REPO_ROOT / "tools/runner_cache_probe.py")))
    proc = _run_probe_tool(tmp_path, code, "qa")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout.splitlines()[-1])
    assert report["passed"] and report["sets"] == {
        "qa": {"completed": True, "reward": probe.EXPECTED_REWARD, "error": None}
    }
    blocked = code.replace('"verifiers", ', '"verifiers", "chutes_sandboxes_runner", ')
    proc = _run_probe_tool(tmp_path, blocked, "qa")
    assert proc.returncode == 1
    assert json.loads(proc.stdout.splitlines()[-1])["sets"]["qa"]["error"].startswith("ImportError")


def test_the_harbor_probe_has_nothing_to_run_and_passes(tmp_path: Path) -> None:
    code = _NO_HARNESS.replace(
        "PATHS", repr([str(REPO_ROOT / "src"), str(REPO_ROOT / "runners")])
    ).replace("TOOL", repr(str(REPO_ROOT / "tools/runner_cache_probe.py")))
    proc = _run_probe_tool(tmp_path, code, "harbor")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout.splitlines()[-1])
    assert report["passed"] and report["sets"] == {}


def test_a_failed_entry_fails_the_probe(tmp_path: Path) -> None:
    def workload(set_id, spec):
        raise RuntimeError("no runtime")

    report = _probe(tmp_path, workload)
    assert not report["passed"]
    assert report["sets"]["entry"]["error"] == "RuntimeError: no runtime"
