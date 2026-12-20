"""The owned build tree's step in a generated swebench-verified tree's grader_ready
(``recipes.owned_build_tree``, ``recipes.OWNED_BUILD_TREE_STEP``): which tasks take it, and that no
other render changes.

Fixtures (tests/fixtures/swebench-verified/): ``identities.tsv``, the 500 task rows' repo, version,
environment_setup_commit and base_commit (their tests/config.json in the generated archive
eb020d48); ``build-tree-owner.txt``, the 32 tasks whose task images carry the build tree owned by
ids outside a grader sandbox's user namespace (each image's layer headers read); and
``renders-baseline.tsv``, each task's grader_ready (three forms) and agent_ready renders as the
recipes made them before the step, by recipe id, version and the sha256 of the overlay's bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from chutes_sandboxes_builder.recipes import (
    OWNED_BUILD_TREE,
    OWNED_BUILD_TREE_STEP,
    Grade41Parser,
    Overlay,
    agent_ready,
    grader_ready,
    owned_build_tree,
    swebench_sanitize,
)
from chutes_sandboxes_builder.recipes.swebench_offline import identity_from_config

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "swebench-verified"
ZERO = "0" * 64


def _rows() -> list[dict[str, str]]:
    lines = (FIXTURES / "identities.tsv").read_text().splitlines()
    head = lines[0].split("\t")
    return [dict(zip(head, line.split("\t"), strict=True)) for line in lines[1:]]


def _owned() -> set[str]:
    return set((FIXTURES / "build-tree-owner.txt").read_text().split())


def _renders(row: dict[str, str]) -> dict[str, Overlay]:
    """The fixture's four renders of one task, in the fixture's forms."""
    task = row["task_id"]
    base = f"sandbox/tasks/swebench-verified/{task}/base@sha256:{ZERO}"
    identity = identity_from_config(row)
    return {
        "grader_ready.plain": grader_ready(
            "swebench-verified", base, ".", identity, prefetch=Grade41Parser()
        ),
        "grader_ready.reference": grader_ready(
            "swebench-verified",
            base,
            ".",
            identity,
            prefetch=Grade41Parser(),
            context=(("gold.patch", b"diff"),),
        ),
        "grader_ready.wheelhouse_2": grader_ready(
            "swebench-verified", base, ".", identity, prefetch=Grade41Parser(), wheelhouse_2=True
        ),
        "agent_ready": agent_ready(
            "swebench-verified", base, task, None, context=swebench_sanitize.context(row)
        ),
    }


def _old() -> dict[tuple[str, str], tuple[str, int, str]]:
    lines = (FIXTURES / "renders-baseline.tsv").read_text().splitlines()[1:]
    out = {}
    for line in lines:
        task, form, recipe, version, digest = line.split("\t")
        out[(task, form)] = (recipe, int(version), digest)
    return out


def _sha(overlay: Overlay) -> str:
    return hashlib.sha256(overlay.bytes).hexdigest()


def test_the_rule_names_exactly_the_tasks_whose_images_carry_the_owned_tree() -> None:
    rows = _rows()
    owned = _owned()
    assert len(rows) == 500 and len(owned) == 32
    assert {r["task_id"] for r in rows if owned_build_tree(identity_from_config(r))} == owned
    assert all(r["repo"] == "matplotlib/matplotlib" for r in rows if r["task_id"] in owned)


@pytest.mark.parametrize(
    ("repo", "version", "owned"),
    [
        ("matplotlib/matplotlib", "3.4", True),
        ("matplotlib/matplotlib", "3.7", True),
        ("matplotlib/matplotlib", "3.10", True),
        ("matplotlib/matplotlib", "4.0", True),
        ("matplotlib/matplotlib", "3.3", False),
        ("matplotlib/matplotlib", "3.1", False),
        ("matplotlib/matplotlib", "3", False),
        ("matplotlib/matplotlib", "3.4rc1", False),
        ("mwaskom/seaborn", "3.4", False),
    ],
)
def test_the_rule_reads_the_repository_and_the_dotted_version(repo, version, owned) -> None:
    identity = {"repo": repo, "version": version, "environment_setup_commit": "a" * 40}
    assert owned_build_tree(identity) is owned
    assert owned_build_tree(None) is False


def test_the_step_renders_for_the_rules_tasks_only_and_changes_nothing_else() -> None:
    """For the 32, every grader_ready form is the baseline's with the step after its FROM line,
    its version three on (4-6 for 1-3); every other render (the other 468 tasks' grader_ready, all
    500 tasks' agent_ready) is the baseline's byte for byte."""
    old = _old()
    owned = _owned()
    assert len(old) == 2000
    seen = 0
    for row in _rows():
        task = row["task_id"]
        for form, overlay in _renders(row).items():
            recipe, version, digest = old[(task, form)]
            seen += 1
            if task in owned and form.startswith("grader_ready."):
                head = overlay.dockerfile.split("\n", 1)[0] + "\n"
                assert overlay.dockerfile.startswith(head + OWNED_BUILD_TREE_STEP)
                assert overlay.dockerfile.count(OWNED_BUILD_TREE_STEP) == 1
                assert (overlay.recipe_id, overlay.recipe_version) == (recipe, version + 3)
                without = Overlay(
                    overlay.recipe_id,
                    version,
                    overlay.dockerfile.replace(OWNED_BUILD_TREE_STEP, "", 1),
                    dict(overlay.build_args),
                    overlay.context,
                )
                assert _sha(without) == digest and _sha(overlay) != digest
            else:
                assert OWNED_BUILD_TREE not in overlay.dockerfile
                assert (overlay.recipe_id, overlay.recipe_version, _sha(overlay)) == (
                    recipe,
                    version,
                    digest,
                )
    assert seen == 2000


def test_the_step_gives_the_tree_to_root_and_fails_without_it() -> None:
    """One RUN line: the tree must exist (a matching image without it fails its build), every
    entry under it becomes root:root (symbolic links themselves, not their targets), and nothing
    under /testbed may then be owned by an id above 65535 (find's own failure fails the step)."""
    assert OWNED_BUILD_TREE_STEP.startswith("RUN set -eux; ")
    assert OWNED_BUILD_TREE_STEP.endswith("\n") and OWNED_BUILD_TREE_STEP.count("\n") == 1
    assert f"test -d {OWNED_BUILD_TREE};" in OWNED_BUILD_TREE_STEP
    assert f"chown -R -h root:root {OWNED_BUILD_TREE};" in OWNED_BUILD_TREE_STEP
    assert OWNED_BUILD_TREE_STEP.endswith(
        'left=$(find /testbed \\( -uid +65535 -o -gid +65535 \\) -print -quit); test -z "$left"\n'
    )
    # the pinned trees' recipe (not a generated tree) never takes it
    identity = {"repo": "matplotlib/matplotlib", "version": "3.5"}
    identity["environment_setup_commit"] = "b" * 40
    pinned = grader_ready("swebench-verified", f"x/base@sha256:{ZERO}", ".", identity)
    assert pinned.recipe_id == "grader_ready.swebench" and OWNED_BUILD_TREE not in pinned.dockerfile
