"""The Terminal-Bench overlay that keeps the apt lists and swebench-verified's grader_ready
version 4 (the reference patch's packaging requirements prefetched into the wheelhouse), with every
other recipe of the listed sets rendering byte for byte as before; and the Terminal-Bench
upstream-drift pins (``agent_ready.terminal_bench`` version 2)."""

from __future__ import annotations

import hashlib
import re
import subprocess

import pytest
from chutes_sandboxes_builder import recipes
from chutes_sandboxes_builder.cli import main as cli_main
from chutes_sandboxes_builder.recipes import (
    REFERENCE_PATCH,
    agent_ready,
    grader_ready,
    reference_prefetch_context,
)

BASE = "sandbox/x/base@sha256:" + "0" * 64
IDENTITY = {
    "repo": "pylint-dev/pylint",
    "version": "2.9",
    "environment_setup_commit": "c04f92ef68e5ea779a60bfddb91dc677c5470fd0",
}
# The overlay bytes the earlier recipes render for BASE.
EARLIER_SWEV_AGENT = "bdf9efe19913087de1564d5d14ed2f34524eb0bee23592ed1424b4f98e623d18"
# grader_ready version 3's bytes in the earlier recipes for BASE and IDENTITY, per pip target.
EARLIER_SWEV_GRADER_V3 = {
    None: "50a64c8f5376e186db0d71c2d5c1935d5abff6fd47f043847aca3507537db824",
    ".": "ef20dca46aaa1c9aa400a1dddc405cb46e7baa0cbcd9e55a4e519828d1c52525",
    ".[test]": "7eedc0908e17629e7fbe9f03b2981dabcdc98b0a9c531ca99a03ddf9433aadd8",
    ".[dev]": "84170ca27e0842f1c04f22c381e07bf74749ea0e6e8965ab6d0421505791a310",
}
# agent_ready.terminal_bench v1's bytes for BASE, as the version 1 builds rendered them.
TB_V1 = "927880a39d23f08977e5fbb76dcde78e6d6bbf43342dc3818b08a7f5c72e3b63"
TB2, TB21 = "terminal-bench-2", "terminal-bench-2-1"
# agent_ready.terminal_bench v2's bytes for BASE, per pinned task (the same in both sets). Each
# pin's lines are the validated ones (the oracle fails without the pin and passes with it), so an
# edit to a validated pin shows up here. build-pmars's drift-pins.txt statement text also
# discloses Acquire::Check-Valid-Until false; its other pin lines are the validated ones.
TB_V2 = {
    "build-cython-ext": "80193615f35b102aed3e86c98be7585c431f4718230d558a55b6c065a70ff9af",
    "build-pmars": "e91823285ad4528278a601abae11366bc2b88cc7f8a35a505e1c75b316fc4be9",
    "mcmc-sampling-stan": "bd6f093394ceaf0ec2e2dc62864092b7db2644cddc4b493414317d9c99ab38cd",
    "qemu-alpine-ssh": "67f75b98bcad99319444d8c740c1773734daa8d581d0f8b9048646f5b6c6cc49",
    "qemu-startup": "67f75b98bcad99319444d8c740c1773734daa8d581d0f8b9048646f5b6c6cc49",
    "rstan-to-pystan": "f837f90181c295fb662c143486ee6e2ddae4ae99ebcd947f52aca4f200b7321f",
}
# The pinned (set, task) pairs. TB 2.1's build-pmars and rstan-to-pystan pass at their pin
# without one.
TB_PINNED = {
    *((s, t) for s in (TB2, TB21) for t in TB_V2 if t not in ("build-pmars", "rstan-to-pystan")),
    (TB2, "build-pmars"),
    (TB2, "rstan-to-pystan"),
}
# One agent-visible line of /etc/chutes/drift-pins.txt per pin.
DRIFT_STATEMENT = re.compile(
    r"printf '%s\\n' '(chutes drift pin: [^'\n]*; set 2026-11-27)' >> /etc/chutes/drift-pins\.txt"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _solve(paths: tuple[str, ...], extra: str = "") -> str:
    diff = "".join(
        f"diff --git a/{p} b/{p}\n--- a/{p}\n+++ b/{p}\n@@ -1 +1,2 @@\n x\n+appdirs>=1.4.0\n"
        for p in paths
    )
    return (
        "# canary\n#!/bin/bash\nset -euo pipefail\n\n"
        f"cat > /testbed/solution_patch.diff << '__SOLUTION__'\n{diff}{extra}__SOLUTION__\n\n"
        "cd /testbed\n\npatch --fuzz=5 -p1 -i /testbed/solution_patch.diff\n"
    )


# --------------------------------------------------------------- the TB overlay


@pytest.mark.parametrize("set_id", ["terminal-bench-2", "terminal-bench-2-1"])
def test_the_tb_overlay_keeps_the_apt_lists(set_id) -> None:
    overlay = agent_ready(set_id, BASE)
    assert (overlay.recipe_id, overlay.recipe_version) == ("agent_ready.terminal_bench", 1)
    assert _sha(overlay.bytes) == TB_V1
    text = overlay.dockerfile
    assert text.startswith(f"FROM {BASE}\nRUN set -eux; ")
    assert "/var/lib/apt/lists" not in text
    assert "apt-get update && " in text and " tmux asciinema" in text
    assert recipes._TMUX_OWN_RELEASE in text  # the tmux release fallback is kept
    for other in ("apk add --no-cache", "dnf install -y", "yum install -y"):
        assert other in text
    # the same install as swebench-verified's, less only the lists' removal
    assert (
        recipes._TMUX.replace(" && rm -rf /var/lib/apt/lists/*;", ";") == recipes._TMUX_KEEP_LISTS
    )


def test_swebench_verified_and_pro_agent_ready_are_byte_equal_to_the_earlier_recipes() -> None:
    verified = agent_ready("swebench-verified", BASE)
    assert (verified.recipe_id, verified.recipe_version) == ("agent_ready.harbor", 2)
    assert _sha(verified.bytes) == EARLIER_SWEV_AGENT
    assert "rm -rf /var/lib/apt/lists/*" in verified.dockerfile
    pro = agent_ready("swebench-pro-v2", BASE)
    assert (pro.recipe_id, pro.recipe_version) == ("agent_ready.swebench_pro", 2)
    assert pro.dockerfile.endswith(recipes._TMUX)


# ------------------------------------------------------- the upstream-drift pins


def test_the_drift_pins_name_the_validated_tasks_only() -> None:
    assert set(recipes.TB_DRIFT_PINS) == TB_PINNED and len(TB_PINNED) == 10
    assert (TB21, "build-pmars") not in recipes.TB_DRIFT_PINS
    assert (TB21, "rstan-to-pystan") not in recipes.TB_DRIFT_PINS


@pytest.mark.parametrize(("set_id", "task_id"), sorted(TB_PINNED))
def test_a_pinned_task_is_version_2_version_1s_bytes_then_its_pins(set_id, task_id) -> None:
    v1 = agent_ready(set_id, BASE)
    v2 = agent_ready(set_id, BASE, task_id)
    assert (v2.recipe_id, v2.recipe_version) == ("agent_ready.terminal_bench", 2)
    assert (v2.build_args, v2.context) == ({}, ())
    assert _sha(v1.bytes) == TB_V1 and v2.dockerfile.startswith(v1.dockerfile)
    pins = v2.dockerfile[len(v1.dockerfile) :]
    assert pins == recipes.TB_DRIFT_PINS[(set_id, task_id)]
    assert all(line.startswith(("RUN set -eux; ", "ENV ")) for line in pins.splitlines())
    assert "/etc/chutes/drift-pins.txt" in pins and "/var/lib/apt/lists" not in pins
    statements = DRIFT_STATEMENT.findall(pins)
    assert len(statements) == (2 if (set_id, task_id) == (TB2, "rstan-to-pystan") else 1)
    assert pins.count(">> /etc/chutes/drift-pins.txt") == len(statements)
    assert _sha(v2.bytes) == TB_V2[task_id]


@pytest.mark.parametrize(("set_id", "task_id"), sorted(TB_PINNED))
def test_the_drift_statements_write_one_line_per_pin(tmp_path, set_id, task_id) -> None:
    """The statements run by /bin/sh as the build runs them, into a file under tmp_path in place
    of /etc/chutes/drift-pins.txt: one agent-visible line each, as written."""
    pins = recipes.TB_DRIFT_PINS[(set_id, task_id)]
    target = tmp_path / "drift-pins.txt"
    commands = [
        m.group(0).replace("/etc/chutes/drift-pins.txt", str(target))
        for m in DRIFT_STATEMENT.finditer(pins)
    ]
    done = subprocess.run(["/bin/sh", "-c", "; ".join(commands)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert target.read_text().splitlines() == DRIFT_STATEMENT.findall(pins)


@pytest.mark.parametrize(
    ("set_id", "task_id"),
    [
        (TB2, "regex-log"),
        (TB21, "regex-log"),
        (TB21, "build-pmars"),
        (TB21, "rstan-to-pystan"),
        (TB2, None),
        (TB21, None),
    ],
)
def test_an_unpinned_tb_task_is_version_1_byte_for_byte(set_id, task_id) -> None:
    overlay = agent_ready(set_id, BASE, task_id)
    assert (overlay.recipe_id, overlay.recipe_version) == ("agent_ready.terminal_bench", 1)
    assert _sha(overlay.bytes) == TB_V1
    assert "drift" not in overlay.dockerfile


def test_the_cli_overlay_takes_the_task_for_its_drift_pin(capsys) -> None:
    argv = ["overlay", "--set", TB2, "--variant", "agent_ready", "--base-ref", BASE]
    assert cli_main([*argv, "--task", "build-pmars"]) == 0
    assert capsys.readouterr().out == agent_ready(TB2, BASE, "build-pmars").dockerfile
    assert cli_main(argv) == 0
    out = capsys.readouterr().out
    assert out == agent_ready(TB2, BASE).dockerfile and _sha(out.encode()) == TB_V1


def test_a_task_id_changes_no_other_sets_agent_ready() -> None:
    verified = agent_ready("swebench-verified", BASE, "qemu-startup")
    assert (verified.recipe_version, _sha(verified.bytes)) == (2, EARLIER_SWEV_AGENT)
    pro = agent_ready("swebench-pro-v2", BASE, "qemu-startup")
    assert pro.bytes == agent_ready("swebench-pro-v2", BASE).bytes


def test_a_drift_statement_or_pinned_file_line_refuses_a_quote_or_a_newline() -> None:
    assert recipes._drift_statement("x pinned") == (
        "printf '%s\\n' 'chutes drift pin: x pinned; set 2026-11-27' >> /etc/chutes/drift-pins.txt"
    )
    assert recipes._printf_file(("a", "b c"), "/etc/x") == "printf '%s\\n' 'a' 'b c' > /etc/x"
    assert recipes._printf_file(("a",), "/etc/x", append=True) == "printf '%s\\n' 'a' >> /etc/x"
    for bad in ("the task's pin", "two\nlines"):
        with pytest.raises(ValueError, match="single quote"):
            recipes._drift_statement(bad)
        with pytest.raises(ValueError, match="single quote"):
            recipes._printf_file(("ok", bad), "/etc/x")


# ------------------------------------------------- the reference prefetch's rule


@pytest.mark.parametrize(
    "path",
    ["setup.cfg", "setup.py", "pyproject.toml", "requirements.txt", "ci/requirements-dev.txt"],
)
def test_a_reference_patch_that_changes_a_packaging_file_is_the_context(path) -> None:
    solve = _solve((path, "pkg/mod.py"))
    ((name, data),) = reference_prefetch_context(solve)
    assert name == REFERENCE_PATCH
    assert data.decode() == solve.split("<< '__SOLUTION__'\n", 1)[1].split("__SOLUTION__\n")[0]


@pytest.mark.parametrize(
    "solve",
    [
        _solve(("pkg/mod.py",)),
        _solve(("docs/setup.py.txt", "src/pyproject.toml.in")),
        "#!/bin/bash\ngit apply /x.diff\n",  # not the dataset's form
        "",
    ],
)
def test_no_context_without_a_packaging_change(solve) -> None:
    assert reference_prefetch_context(solve) == ()


# ------------------------------------------------------ grader_ready version 4


@pytest.mark.parametrize("target", sorted(EARLIER_SWEV_GRADER_V3, key=str))
def test_grader_ready_v3_is_byte_equal_to_the_earlier_recipes(target) -> None:
    overlay = grader_ready("swebench-verified", BASE, target, IDENTITY)
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.swebench", 3)
    assert _sha(overlay.bytes) == EARLIER_SWEV_GRADER_V3[target]


def test_grader_ready_without_a_reference_is_version_3_unchanged() -> None:
    plain = grader_ready("swebench-verified", BASE, ".", IDENTITY)
    assert (plain.recipe_id, plain.recipe_version, plain.context) == (
        "grader_ready.swebench",
        3,
        (),
    )
    assert "--mount" not in plain.dockerfile
    same = grader_ready("swebench-verified", BASE, ".", IDENTITY, context=())
    assert same.bytes == plain.bytes


def test_grader_ready_v4_prefetches_from_a_patched_copy_in_no_layer() -> None:
    context = reference_prefetch_context(_solve(("setup.cfg",)))
    v3 = grader_ready("swebench-verified", BASE, ".", IDENTITY)
    v4 = grader_ready("swebench-verified", BASE, ".", IDENTITY, context=context)
    assert (v4.recipe_id, v4.recipe_version, v4.context) == ("grader_ready.swebench", 4, context)
    text = v4.dockerfile
    # version 3's steps, in order, plus one bind-mounted step before the offline variables
    added = text.replace(v3.dockerfile.split("\nENV PIP_NO_INDEX")[0], "", 1)
    assert added.startswith("\nRUN --mount=type=bind,target=/opt/chutes/prefetch set -eux; ")
    assert text.index("--mount") < text.index("ENV PIP_NO_INDEX=1 PIP_FIND_LINKS=")
    assert 'W="$(mktemp -d)"; cp -a /testbed/. "$W/"; cd "$W"; ' in text
    assert "patch --batch --fuzz=5 -p1 -i /opt/chutes/prefetch/gold.patch" in text
    assert "/opt/chutes/wheelhouse.py '.'" in text
    assert text.rstrip().endswith("ENV UV_OFFLINE=1")
    assert 'cd /; rm -rf "$W" /opt/chutes/wheelhouse.py' in text
    assert "appdirs" not in text and "COPY" not in text and "ADD" not in text
    # the context is part of the recipe's bytes (its name and sha256)
    assert v4.bytes != v4.dockerfile.encode() and v4.bytes.startswith(v4.dockerfile.encode())
    other = reference_prefetch_context(_solve(("setup.py",)))
    assert grader_ready("swebench-verified", BASE, ".", IDENTITY, context=other).bytes != v4.bytes


def test_grader_ready_v4_refusals() -> None:
    context = reference_prefetch_context(_solve(("setup.cfg",)))
    with pytest.raises(ValueError, match="install line"):
        grader_ready("swebench-verified", BASE, None, IDENTITY, context=context)
    with pytest.raises(ValueError, match="reference patch only"):
        grader_ready("swebench-verified", BASE, ".", IDENTITY, context=(("test.patch", b"x"),))
    with pytest.raises(ValueError, match="reference patch only"):
        grader_ready("swebench-verified", BASE, ".", IDENTITY, context=context * 2)


# ------------------------------------------------------ grader_ready version 5


def test_the_second_wheelhouse_form_differs_by_its_two_changes_only() -> None:
    first, second = recipes.WHEELHOUSE_SCRIPT, recipes.WHEELHOUSE_SCRIPT_2
    assert "file=sys.stderr" in first and "file=" not in second
    assert (
        'sys.stderr.write("wheelhouse: the target\'s dependencies were not all downloaded\\n")'
        in second
    )
    assert 'requires.append("wheel")' in second and 'requires.append("wheel")' not in first
    added = [line for line in second.splitlines() if line not in first.splitlines()]
    assert added == [
        'if not any(re.match(r"wheel\\b", r) for r in requires):',
        '    requires.append("wheel")',
        '    sys.stderr.write("wheelhouse: the target\'s dependencies were not all downloaded\\n")',
    ]
    compile(
        second, "wheelhouse.py", "exec"
    )  # Python 3 parses it; its Python 2 run is the vms build's


def test_grader_ready_v5_is_version_3_with_the_second_form() -> None:
    import base64

    v3 = grader_ready("swebench-verified", BASE, ".", IDENTITY)
    v5 = grader_ready("swebench-verified", BASE, ".", IDENTITY, wheelhouse_2=True)
    assert (v5.recipe_id, v5.recipe_version, v5.context) == ("grader_ready.swebench", 5, ())
    first = base64.b64encode(recipes.WHEELHOUSE_SCRIPT.encode()).decode()
    second = base64.b64encode(recipes.WHEELHOUSE_SCRIPT_2.encode()).decode()
    assert v5.dockerfile == v3.dockerfile.replace(first, second)
    assert "--mount" not in v5.dockerfile
    with pytest.raises(ValueError, match="version 5"):
        grader_ready("swebench-verified", BASE, None, IDENTITY, wheelhouse_2=True)
    context = reference_prefetch_context(_solve(("setup.cfg",)))
    with pytest.raises(ValueError, match="version 5"):
        grader_ready("swebench-verified", BASE, ".", IDENTITY, context=context, wheelhouse_2=True)


def test_the_second_form_is_for_the_named_tasks_only() -> None:
    assert set(recipes.WHEELHOUSE_2_TASKS) == {"psf__requests-1724", "astropy__astropy-14995"}
