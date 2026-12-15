"""The runner TD's no-core-dump controls in the sandbox runtime's measured guest image recipe
(sek8s).

    python tools/check_runner_td_no_core.py --sek8s <sek8s root>

The retired VM unit's ``LimitCORE=0`` kept a crash from writing the runner's memory to a core
file (SL-17: no model key in crash dumps or files, tmpfs included). The runner TD is the sandbox
runtime's sandbox-class guest (``ansible/guest/inventory.sandbox-tdx-gcp.yml`` with
``playbooks/cpu-tee-vm.yml``), which disables core dumps for the whole TD. This check requires
the recipe at the given sek8s root to carry the four controls:

- ``kernel.core_pattern=|/bin/false`` and ``fs.suid_dumpable=0`` (the security role's sysctl
  drop-in, ``no-egress.yml``);
- ``DefaultLimitCORE=0`` (the security role's ``system.conf`` hardening, ``chroot-hardening.yml``);
- ``LimitCORE=0`` in sandboxd's unit (the sandbox-node role);

and the plays that put them into the image: the inventory enables the sandbox class, the
playbook includes the security and sandbox-node roles, the security role includes both task
files and the sandbox-node role installs sandboxd's unit. Each requirement needs at least one
uncommented match, and every match must hold the required value. A missing file or match, or
another value, fails; it never skips. scripts/check.sh runs it with its ``--sek8s`` input.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import NamedTuple

GUEST = "ansible/guest"
SECURITY = f"{GUEST}/roles/security/tasks"
SANDBOX_NODE = f"{GUEST}/roles/sandbox-node"


class Requirement(NamedTuple):
    label: str
    path: str  # relative to the sek8s root
    pattern: str  # one group: the value of each uncommented matching line
    value: str


REQUIREMENTS = [
    # The four no-core controls.
    Requirement(
        "kernel.core_pattern=|/bin/false",
        f"{SECURITY}/no-egress.yml",
        r"^\s*kernel\.core_pattern\s*=\s*(.*?)\s*$",
        "|/bin/false",
    ),
    Requirement(
        "fs.suid_dumpable=0",
        f"{SECURITY}/no-egress.yml",
        r"^\s*fs\.suid_dumpable\s*=\s*(.*?)\s*$",
        "0",
    ),
    Requirement(
        "DefaultLimitCORE=0",
        f"{SECURITY}/chroot-hardening.yml",
        r'^\s*-\s*\{\s*key:\s*"DefaultLimitCORE"\s*,\s*value:\s*"([^"]*)"\s*\}\s*$',
        "0",
    ),
    Requirement(
        "sandboxd LimitCORE=0",
        f"{SANDBOX_NODE}/files/chutes-sandboxd@.service",
        r"^\s*LimitCORE\s*=\s*(.*?)\s*$",
        "0",
    ),
    # The plays that carry them into the measured sandbox-class image.
    Requirement(
        "inventory sandbox_node: true",
        f"{GUEST}/inventory.sandbox-tdx-gcp.yml",
        r"^\s*sandbox_node:\s*(.*?)\s*$",
        "true",
    ),
    Requirement(
        "playbook includes the security role",
        f"{GUEST}/playbooks/cpu-tee-vm.yml",
        r"^\s*name:\s*(security)\s*$",
        "security",
    ),
    Requirement(
        "playbook includes the sandbox-node role",
        f"{GUEST}/playbooks/cpu-tee-vm.yml",
        r"^\s*name:\s*(sandbox-node)\s*$",
        "sandbox-node",
    ),
    Requirement(
        "security role includes no-egress.yml",
        f"{SECURITY}/main.yml",
        r"^\s*ansible\.builtin\.include_tasks:\s*(no-egress\.yml)\s*$",
        "no-egress.yml",
    ),
    Requirement(
        "security role includes chroot-hardening.yml",
        f"{SECURITY}/main.yml",
        r"^\s*ansible\.builtin\.include_tasks:\s*(chroot-hardening\.yml)\s*$",
        "chroot-hardening.yml",
    ),
    Requirement(
        "sandbox-node role installs sandboxd's unit",
        f"{SANDBOX_NODE}/tasks/main.yml",
        r"^\s*-\s*\{\s*src:\s*(chutes-sandboxd@\.service)\s*,"
        r"\s*dest:\s*/etc/systemd/system/chutes-sandboxd@\.service\s*\}\s*$",
        "chutes-sandboxd@.service",
    ),
]


def check(sek8s: Path) -> list[str]:
    """One line per unmet requirement; empty when the recipe carries every control."""
    problems = []
    for req in REQUIREMENTS:
        path = sek8s / req.path
        if not path.is_file():
            problems.append(f"MISSING file: {req.path} ({req.label})")
            continue
        pattern = re.compile(req.pattern)
        values = [
            match.group(1)
            for line in path.read_text().splitlines()
            if not line.lstrip().startswith("#") and (match := pattern.match(line))
        ]
        if not values:
            problems.append(f"MISSING: {req.label} in {req.path}")
        elif any(value != req.value for value in values):
            problems.append(f"DIFFERS: {req.label} in {req.path}: {values}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sek8s", required=True)
    args = ap.parse_args(argv)
    problems = check(Path(args.sek8s))
    for problem in problems:
        print(problem)
    if problems:
        return 1
    for req in REQUIREMENTS:
        print(f"ok: {req.label} ({req.path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
