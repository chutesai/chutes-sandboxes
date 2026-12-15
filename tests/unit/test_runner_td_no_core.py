"""An assertion over the runner TD's no-core enforcement (in place of a VM unit's
``LimitCORE=0``) in the sandbox runtime's measured guest image recipe
(``tools/check_runner_td_no_core.py``, run by scripts/check.sh with its ``--sek8s`` input).

This package holds no sek8s files, so these tests build a recipe from the pinned sek8s ``383a69ea``
excerpts that carry the controls. It passes; removing any one of the four controls
(``kernel.core_pattern``, ``fs.suid_dumpable``, ``DefaultLimitCORE``, sandboxd's ``LimitCORE``),
commenting it out, giving it another value or overriding it later fails, as does dropping a play
that carries it into the image or a missing file (never a skip)."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

_spec = importlib.util.spec_from_file_location(
    "check_runner_td_no_core", REPO_ROOT / "tools/check_runner_td_no_core.py"
)
assert _spec is not None and _spec.loader is not None
no_core = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = no_core
_spec.loader.exec_module(no_core)

TOOL = [sys.executable, str(REPO_ROOT / "tools/check_runner_td_no_core.py")]
G = "ansible/guest"
NO_EGRESS = f"{G}/roles/security/tasks/no-egress.yml"
CHROOT = f"{G}/roles/security/tasks/chroot-hardening.yml"
SECURITY_MAIN = f"{G}/roles/security/tasks/main.yml"
SANDBOXD_UNIT = f"{G}/roles/sandbox-node/files/chutes-sandboxd@.service"
SANDBOX_TASKS = f"{G}/roles/sandbox-node/tasks/main.yml"
PLAYBOOK = f"{G}/playbooks/cpu-tee-vm.yml"
INVENTORY = f"{G}/inventory.sandbox-tdx-gcp.yml"

# Excerpts of the pinned sek8s recipe (383a69ea), lines and indentation as there.
RECIPE = {
    NO_EGRESS: """\
# --- 2. No core dumps: a crash must not persist process memory (secrets) to disk. ---
- name: Disable core dumps via sysctl
  ansible.builtin.copy:
    dest: /etc/sysctl.d/99-chutes-no-coredump.conf
    owner: root
    group: root
    mode: '0644'
    content: |
      # Core dumps could persist in-TEE secrets to host-backed disk; disable entirely.
      kernel.core_pattern=|/bin/false
      fs.suid_dumpable=0
""",
    CHROOT: """\
- name: Harden init process (systemd)
  ansible.builtin.lineinfile:
    path: /etc/systemd/system.conf
    regexp: "^{{ item.key }}="
    line: "{{ item.key }}={{ item.value }}"
  loop:
    - { key: "DumpCore", value: "no" }
    - { key: "CrashShell", value: "no" }
    - { key: "DefaultLimitCORE", value: "0" }
    - { key: "DefaultLimitNOFILE", value: "1024" }
""",
    SECURITY_MAIN: """\
- name: Security hardening
  tags: security
  block:
    - name: Chroot and init hardening
      ansible.builtin.include_tasks: chroot-hardening.yml
    - name: No plaintext egress (swap, core dumps, container/console logging)
      ansible.builtin.include_tasks: no-egress.yml
""",
    SANDBOXD_UNIT: """\
[Unit]
Description=Chutes sandbox service %i (sandboxd; TLS with a pinned client certificate)

[Service]
Type=notify
ExecStart=/opt/sek8s/venv/bin/python -m chutes_sandboxd %i
PrivateTmp=yes
LimitCORE=0
Restart=no
""",
    SANDBOX_TASKS: """\
- name: Install the sandbox units
  ansible.builtin.copy:
    src: "{{ item.src }}"
    dest: "{{ item.dest }}"
  loop:
    - {src: chutes-sandboxd@.service, dest: /etc/systemd/system/chutes-sandboxd@.service}
""",
    PLAYBOOK: """\
- name: Security Hardening
  hosts: vm
  tasks:
    - name: Include security role
      ansible.builtin.include_role:
        name: security

- name: Install the sandbox class before measurement
  hosts: vm
  tasks:
    - name: Install the sandbox class
      ansible.builtin.include_role:
        name: sandbox-node
      when: sandbox_node | default(false) | bool
""",
    INVENTORY: """\
all:
  vars:
    # The sandbox class: the guarded sandbox-node play installs it.
    sandbox_node: true
""",
}


def _recipe(tmp_path: Path) -> Path:
    root = tmp_path / "sek8s"
    for rel, text in RECIPE.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def _mutate(root: Path, rel: str, old: str, new: str) -> None:
    path = root / rel
    text = path.read_text()
    assert text.count(old) == 1, (rel, old)
    path.write_text(text.replace(old, new))


def test_the_pinned_recipes_controls_pass(tmp_path: Path) -> None:
    root = _recipe(tmp_path)
    assert no_core.check(root) == []
    proc = subprocess.run([*TOOL, "--sek8s", str(root)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.count("ok: ") == len(no_core.REQUIREMENTS)


CONTROLS = [
    pytest.param(
        NO_EGRESS,
        "      kernel.core_pattern=|/bin/false\n",
        "kernel.core_pattern",
        id="core_pattern",
    ),
    pytest.param(NO_EGRESS, "      fs.suid_dumpable=0\n", "fs.suid_dumpable", id="suid_dumpable"),
    pytest.param(
        CHROOT,
        '    - { key: "DefaultLimitCORE", value: "0" }\n',
        "DefaultLimitCORE",
        id="DefaultLimitCORE",
    ),
    pytest.param(SANDBOXD_UNIT, "LimitCORE=0\n", "sandboxd LimitCORE", id="sandboxd-LimitCORE"),
]


@pytest.mark.parametrize(("rel", "line", "label"), CONTROLS)
def test_removing_any_one_no_core_control_fails(
    tmp_path: Path, rel: str, line: str, label: str
) -> None:
    root = _recipe(tmp_path)
    _mutate(root, rel, line, "")
    problems = no_core.check(root)
    assert len(problems) == 1 and problems[0].startswith(f"MISSING: {label}"), problems
    proc = subprocess.run([*TOOL, "--sek8s", str(root)], capture_output=True, text=True)
    assert proc.returncode == 1 and f"MISSING: {label}" in proc.stdout, proc.stdout


@pytest.mark.parametrize(("rel", "line", "label"), CONTROLS)
def test_a_commented_out_no_core_control_fails(
    tmp_path: Path, rel: str, line: str, label: str
) -> None:
    root = _recipe(tmp_path)
    indent = line[: len(line) - len(line.lstrip())]
    _mutate(root, rel, line, f"{indent}# {line.lstrip()}")
    problems = no_core.check(root)
    assert len(problems) == 1 and problems[0].startswith(f"MISSING: {label}"), problems


@pytest.mark.parametrize(
    ("rel", "old", "new", "label"),
    [
        pytest.param(
            NO_EGRESS, "=|/bin/false\n", "=core\n", "kernel.core_pattern", id="core_pattern"
        ),
        pytest.param(
            NO_EGRESS,
            "fs.suid_dumpable=0",
            "fs.suid_dumpable=2",
            "fs.suid_dumpable",
            id="suid_dumpable",
        ),
        pytest.param(
            CHROOT,
            '"DefaultLimitCORE", value: "0"',
            '"DefaultLimitCORE", value: "infinity"',
            "DefaultLimitCORE",
            id="DefaultLimitCORE",
        ),
        pytest.param(
            SANDBOXD_UNIT,
            "LimitCORE=0\n",
            "LimitCORE=infinity\n",
            "sandboxd LimitCORE",
            id="sandboxd-LimitCORE",
        ),
        # systemd applies a unit's last assignment: a later override is another value.
        pytest.param(
            SANDBOXD_UNIT,
            "LimitCORE=0\n",
            "LimitCORE=0\nLimitCORE=infinity\n",
            "sandboxd LimitCORE",
            id="sandboxd-LimitCORE-overridden",
        ),
        pytest.param(
            NO_EGRESS,
            "fs.suid_dumpable=0\n",
            "fs.suid_dumpable=0\n      kernel.core_pattern=core\n",
            "kernel.core_pattern",
            id="core_pattern-overridden",
        ),
    ],
)
def test_another_value_for_a_no_core_control_fails(
    tmp_path: Path, rel: str, old: str, new: str, label: str
) -> None:
    root = _recipe(tmp_path)
    _mutate(root, rel, old, new)
    problems = no_core.check(root)
    assert len(problems) == 1 and problems[0].startswith(f"DIFFERS: {label}"), problems


@pytest.mark.parametrize(
    ("rel", "line"),
    [
        pytest.param(
            SECURITY_MAIN,
            "      ansible.builtin.include_tasks: no-egress.yml\n",
            id="no-egress-tasks",
        ),
        pytest.param(
            SECURITY_MAIN,
            "      ansible.builtin.include_tasks: chroot-hardening.yml\n",
            id="chroot-tasks",
        ),
        pytest.param(PLAYBOOK, "        name: security\n", id="security-role"),
        pytest.param(PLAYBOOK, "        name: sandbox-node\n", id="sandbox-node-role"),
        pytest.param(
            SANDBOX_TASKS,
            "    - {src: chutes-sandboxd@.service, dest: /etc/systemd/system/chutes-sandboxd@.service}\n",
            id="sandboxd-unit-install",
        ),
        pytest.param(INVENTORY, "    sandbox_node: true\n", id="sandbox-class"),
    ],
)
def test_dropping_a_play_that_carries_the_controls_fails(
    tmp_path: Path, rel: str, line: str
) -> None:
    root = _recipe(tmp_path)
    _mutate(root, rel, line, "")
    problems = no_core.check(root)
    assert len(problems) == 1 and problems[0].startswith("MISSING: "), problems


def test_a_disabled_sandbox_class_fails(tmp_path: Path) -> None:
    root = _recipe(tmp_path)
    _mutate(root, INVENTORY, "sandbox_node: true", "sandbox_node: false")
    problems = no_core.check(root)
    assert len(problems) == 1 and problems[0].startswith("DIFFERS: inventory"), problems


@pytest.mark.parametrize("rel", sorted(RECIPE))
def test_a_missing_recipe_file_fails_never_skips(tmp_path: Path, rel: str) -> None:
    root = _recipe(tmp_path)
    (root / rel).unlink()
    problems = no_core.check(root)
    assert problems and all(p.startswith(f"MISSING file: {rel}") for p in problems), problems


def test_a_root_without_the_recipe_fails(tmp_path: Path) -> None:
    assert len(no_core.check(tmp_path)) == len(no_core.REQUIREMENTS)
    proc = subprocess.run([*TOOL, "--sek8s", str(tmp_path)], capture_output=True, text=True)
    assert proc.returncode == 1 and "ok: " not in proc.stdout


def test_check_sh_runs_it_with_its_sek8s_input() -> None:
    """scripts/check.sh runs the check in its ``--sek8s`` block (the same input as the shared
    copies); without ``--sek8s`` it reports the check as not run."""
    text = (REPO_ROOT / "scripts/check.sh").read_text()
    block = re.search(r'^if \[ -n "\$SEK8S" \]; then\n(.*?)^else\n(.*?)^fi\n', text, re.M | re.S)
    assert block is not None
    assert re.search(
        r'^  run "[^"]+" "\$\{HARBOR\[@\]\}" python tools/check_runner_td_no_core\.py'
        r' --sek8s "\$SEK8S"$',
        block.group(1),
        re.M,
    ), block.group(1)
    assert "not run: runner-TD no-core controls" in block.group(2)
