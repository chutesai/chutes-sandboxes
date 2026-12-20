"""The install step of a SWE-bench Verified test.sh."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from chutes_sandboxes.harbor_install import (
    EVAL_SCRIPT_SETS,
    InstallRefused,
    InstallStep,
    install_script,
    install_step,
    install_supports,
)
from tests.fakes.executor import BwrapExecutor, prepare_root

CANARY = "# BENCHMARK DATA SHOULD NEVER testbedEAR IN TRAINING CORPORA.\n\n"
PREAMBLE = (
    "#!/bin/bash\n"
    "        set -uo pipefail -x\n\n"
    "        cd /testbed\n"
    "        set +x\n"
    "        source /opt/miniconda3/bin/activate\n"
    "        conda activate testbed\n"
    "        set -x\n\n"
)
# The pinned django__django-10554 setup lines (hd@86723674 tests/test.sh:12-16).
DJANGO_SETUP = (
    "        #We run all of the repo-specific setup commands (If any exist)\n"
    "        sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen && locale-gen\n"
    "export LANG=en_US.UTF-8\n"
    "export LANGUAGE=en_US:en\n"
    "export LC_ALL=en_US.UTF-8\n\n"
)
TAIL = (
    "\n\n        #First we reset all of the files which out test patch touches\n"
    "        git checkout 14d026cccb144c6877294ba4cd4e03ebf0842498 tests/x.py\n\n"
    "        #Then we apply the test patch given to us by swebench\n"
    "        echo 'diff --git a/tests/x.py b/tests/x.py\n"
    "--- a/tests/x.py\n"
    "+++ b/tests/x.py\n"
    "@@ -1 +1,2 @@\n"
    "+# run python -m pip install -e . before testing\n"
    "+    assert f(x='\"'\"'y'\"'\"')\n"
    "' > /tmp/test_patch.diff\n"
    "        git apply --check /tmp/test_patch.diff\n"
    "        git apply /tmp/test_patch.diff\n"
    "        ./tests/runtests.py x || true\n"
    "cat > parser.py <<EOF\n"
    '# dependencies = ["swebench==4.0.3"]\n'
    "EOF\n"
)
FORMS = {
    "python -m pip install -e .": ".",
    "python -m pip install -e .[test]": ".[test]",
    "python -m pip install -e .[test] --verbose": ".[test]",
    "python -m pip install -e .[dev]": ".[dev]",
    "python -m pip install .": ".",
    "python setup.py install": ".",
    # scikit-learn's line builds without isolation: nothing to prefetch
    "python -m pip install -v --no-use-pep517 --no-build-isolation -e .": None,
}
# SWE-bench 4.1.0's eval script (make_eval_script_list's form): the install line before the test
# files' reset and the heredoc test patch.
EVAL_SH = (
    "#!/bin/bash\n"
    "set -uxo pipefail\n"
    "source /opt/miniconda3/bin/activate\n"
    "conda activate testbed\n"
    "cd /testbed\n"
    "git config --global --add safe.directory /testbed\n"
    "cd /testbed\n"
    "git status\n"
    "git show\n"
    "git -c core.fileMode=false diff 0123456789abcdef0123456789abcdef01234567\n"
    "source /opt/miniconda3/bin/activate\n"
    "conda activate testbed\n"
    "{install}\n"
    "git checkout 0123456789abcdef0123456789abcdef01234567 tests/test_x.py\n"
    "git apply -v - <<'EOF_114329324912'\n"
    "diff --git a/tests/test_x.py b/tests/test_x.py\n"
    "--- a/tests/test_x.py\n"
    "+++ b/tests/test_x.py\n"
    "@@ -1 +1,2 @@\n"
    "+def test_y(): pass\n"
    "EOF_114329324912\n"
    ": '>>>>> Start Test Output'\n"
    "pytest -rA tests/test_x.py\n"
    ": '>>>>> End Test Output'\n"
    "git checkout 0123456789abcdef0123456789abcdef01234567 tests/test_x.py\n"
)


def _test_sh(install: str | None, *, setup: str = "", tail: str = TAIL) -> bytes:
    middle = (
        f"        #We then re-run any repo-specific install commands\n        {install}"
        if install
        else ""
    )
    return (CANARY + PREAMBLE + setup + middle + tail).encode()


@pytest.mark.parametrize("line", sorted(FORMS))
def test_each_install_form_gives_the_prefix_through_its_line(line: str) -> None:
    data = _test_sh(line, setup=DJANGO_SETUP)
    step = install_step(data)
    assert step is not None
    assert data.startswith(step.prefix)  # test.sh's own bytes, from its first byte
    assert step.prefix.endswith(line.encode())  # through the end of the install line
    assert step.prefix == data[: data.index(line.encode()) + len(line)]
    assert b"git checkout" not in step.prefix and b"diff --git" not in step.prefix
    assert step.install_line == line and step.pip_target == FORMS[line]
    assert step.prefix_sha256 == hashlib.sha256(step.prefix).hexdigest()
    assert step.argv() == ["bash", "-c", step.prefix.decode()]
    assert InstallStep.from_dict(step.as_dict()) == step


def test_a_test_sh_without_an_install_line_has_no_step() -> None:
    assert install_step(_test_sh(None, setup=DJANGO_SETUP)) is None
    assert install_step(b"#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n") is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            _test_sh("python -m pip install -e .\n        python -m pip install -e .[test]"),
            "2 install lines",
        ),
        (
            _test_sh(None, tail=TAIL + "        python -m pip install -e .\n"),
            "after its test patch",
        ),
        (_test_sh("pip install -e '.[test]'"), "unknown install line form"),
        (_test_sh("python -m pip install pytest==7.0"), "unknown install line form"),
        (_test_sh("uv pip install -e ."), "unknown install line form"),
    ],
    ids=["two-lines", "after-patch", "quoted-extra", "named-package", "uv-pip"],
)
def test_unextractable_install_steps_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(InstallRefused, match=message):
        install_step(data)


def test_install_text_inside_the_test_patch_is_data_not_a_command() -> None:
    step = install_step(_test_sh("python -m pip install -e ."))
    assert step is not None and step.install_line == "python -m pip install -e ."


def test_a_tampered_record_of_the_step_is_refused() -> None:
    step = install_step(_test_sh("python -m pip install -e ."))
    assert step is not None
    doc = dict(step.as_dict(), prefix=step.prefix_text + "\ntouch /tmp/x")
    with pytest.raises(InstallRefused, match="sha256"):
        InstallStep.from_dict(doc)


@pytest.mark.parametrize(
    ("record", "has_step", "supports"),
    [
        ({"exit_code": 0, "timed_out": False}, True, True),
        ({"exit_code": 1, "timed_out": False}, True, False),
        ({"exit_code": None, "timed_out": True}, True, False),
        ({"exit_code": 0, "timed_out": True}, True, False),
        (None, True, False),
        (None, False, True),
    ],
)
def test_support_needs_exit_0_without_a_timeout(record, has_step, supports) -> None:
    """Whatever the reward, a task with an install step is supported only when the grader install
    exec exited 0 without a timeout."""
    assert install_supports(record, has_install_step=has_step) is supports


# -------------------------------------------------------------------- context equivalence

ACTIVATE = "conda() { export PATH=/opt/miniconda3/envs/testbed/bin:$PATH; }\n"
# A context-sensitive stub install: it succeeds only with the locale the Django setup exports.
STUB_PYTHON = (
    "#!/bin/sh\n"
    'if [ "$*" = "-m pip install -e ." ] && [ "${LANG:-}" = "en_US.UTF-8" ]; then exit 0; fi\n'
    'echo "stub install: LANG=${LANG:-unset}" >&2\n'
    "exit 1\n"
)


def _testbed_root(root: Path) -> Path:
    prepare_root(root)
    (root / "etc/locale.gen").write_text("# en_US.UTF-8 UTF-8\n")
    activate = root / "opt/miniconda3/bin/activate"
    activate.parent.mkdir(parents=True)
    activate.write_text(ACTIVATE)
    python = root / "opt/miniconda3/envs/testbed/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text(STUB_PYTHON)
    python.chmod(0o755)
    stub_bin = root / "opt/stub/bin"
    stub_bin.mkdir(parents=True)
    (stub_bin / "locale-gen").write_text("#!/bin/sh\necho generating locales\n")
    (stub_bin / "locale-gen").chmod(0o755)
    return root


def _run_bash(root: Path, script: str):
    env = {"PATH": "/opt/stub/bin:/usr/local/bin:/usr/bin:/bin"}
    return asyncio.run(
        BwrapExecutor().run(root, ["bash", "-c", script], cwd=None, env=env, timeout=30)
    )


def test_the_prefix_keeps_the_django_setup_the_install_needs(tmp_path: Path) -> None:
    """With the pinned Django preamble's setup (the locale.gen edit, locale-gen
    and the three exports), the extracted prefix run by bash exits 0, and the same stub install
    after the activation lines alone (a shorter extraction) exits non-zero."""
    data = _test_sh("python -m pip install -e .", setup=DJANGO_SETUP)
    step = install_step(data)
    assert step is not None
    for line in ("sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen", "export LC_ALL=en_US.UTF-8"):
        assert line.encode() in step.prefix
    full = _testbed_root(tmp_path / "full")
    ran = _run_bash(full, step.prefix_text)
    assert ran.exit_code == 0, ran.stderr.decode()
    assert (full / "etc/locale.gen").read_text() == "en_US.UTF-8 UTF-8\n"  # the setup ran
    activation_only = (CANARY + PREAMBLE + "        python -m pip install -e .").encode()
    bare = _run_bash(_testbed_root(tmp_path / "bare"), activation_only.decode())
    assert bare.exit_code != 0 and b"LANG=C.UTF-8" in bare.stderr


@pytest.mark.parametrize("line", sorted(FORMS))
def test_the_eval_script_gives_the_prefix_through_its_install_line(line: str) -> None:
    data = EVAL_SH.format(install=line).encode()
    step = install_step(data)
    assert step is not None and step.install_line == line and step.pip_target == FORMS[line]
    assert step.prefix == data[: data.index(line.encode()) + len(line)]
    assert b"git checkout" not in step.prefix and b"git apply" not in step.prefix


def _tree(tmp_path: Path, *, test_sh: bytes, eval_sh: bytes | None) -> Path:
    tests = tmp_path / "task" / "tests"
    tests.mkdir(parents=True)
    (tests / "test.sh").write_bytes(test_sh)
    if eval_sh is not None:
        (tests / "eval.sh").write_bytes(eval_sh)
    return tests.parent


def test_a_generated_swebench_verified_tree_takes_its_step_from_the_eval_script(tmp_path) -> None:
    assert EVAL_SCRIPT_SETS == ("swebench-verified",)
    runner = b"#!/bin/bash\ntimeout 1800 /bin/bash /eval.sh > /logs/verifier/out.txt 2>&1\n"
    eval_sh = EVAL_SH.format(install="python -m pip install -e .").encode()
    task = _tree(tmp_path / "gen", test_sh=runner, eval_sh=eval_sh)
    assert install_step(runner) is None  # the runner script installs nothing itself
    assert install_script(task, "swebench-verified") == task / "tests" / "eval.sh"
    step = install_step(install_script(task, "swebench-verified").read_bytes())
    assert step is not None and step.install_line == "python -m pip install -e ."
    # any other set, and a pinned tree without an eval script, keep test.sh
    for set_id in ("swebench-pro-v2", "nl2repo-bench", "a-future-set"):
        assert install_script(task, set_id) == task / "tests" / "test.sh"
    pinned = _tree(tmp_path / "pin", test_sh=_test_sh("python -m pip install -e ."), eval_sh=None)
    assert install_script(pinned, "swebench-verified") == pinned / "tests" / "test.sh"
