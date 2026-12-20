"""SWE-bench Pro V2's and Terminal-Bench 2.1's build recipes through the batch pipeline's local
executor (no network, no buildah): Pro V2's agent_ready and grader_ready
(the /testbed link, the build-time prefetch, the bind-mounted patches, the leak check on its test
patch) and TB 2.1's agent_ready."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
from chutes_sandboxes_builder import recipes
from chutes_sandboxes_builder.batch import SET_VARIANTS, BatchSpec, run_batch
from chutes_sandboxes_builder.batch import tests_index as leak_index
from chutes_sandboxes_builder.leakcheck import check_archive
from chutes_sandboxes_builder.recipes import swebench_pro
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes.catalog import load_catalog
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.oci_archive import make_oci_archive
from tests.fakes.registry import FakeRegistry

PRO = "swebench-pro-v2"
TB21 = "terminal-bench-2-1"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
TEST_PATCH = (
    "diff --git a/test/user.js b/test/user.js\n--- a/test/user.js\n+++ b/test/user.js\n"
    "@@ -1 +1,2 @@\n describe('User')\n+it('should toggle caches', () => { hidden(); })\n"
)
GOLD_PATCH = (
    "diff --git a/src/user.js b/src/user.js\n--- a/src/user.js\n+++ b/src/user.js\n"
    "@@ -1 +1 @@\n-old()\n+fixed()\n"
)
GO_GOLD = (
    "diff --git a/go.mod b/go.mod\n--- a/go.mod\n+++ b/go.mod\n@@ -1 +1,2 @@\n module x\n"
    "+require example.com/new v1.2.3\n"
)
TEST_SH = (
    "#!/bin/bash\nset -uo pipefail\ncd /app 2>/dev/null || cd /testbed\n"
    "git apply --verbose /tests/test_patch.patch\nbash /tests/run_script.sh > /tmp/o\n"
) + "# padding so the file is indexed by content\n" * 8
NPM_RUN = (
    "#!/bin/bash\nprepare_test_environment() {\n  cp install/package.json .\n"
    "  npm install --production=false\n  npm install lodash underscore async\n"
    "  redis-server --daemonize yes\n}\nrun_all_tests() { npx mocha test/user.js; }\n"
)
GO_RUN = (
    "#!/bin/bash\n    go get github.com/d4l3k/messagediff@v1.2.2-0.20190829033028-7e0a312ae40b"
    " >/dev/null 2>&1 || true\ngo test -v ./models\n"
)
APT_TEST_SH = (
    "#!/bin/bash\n(apt-get update -qq && apt-get install -y -qq linux-libc-dev libudev-dev)"
    " >/dev/null 2>&1 || true\n"
) + TEST_SH
PLAIN_RUN = "#!/bin/bash\npytest -v tests/unit\n"


def _task(root: Path, task_id: str, *, run: str, test_sh: str = TEST_SH, gold: str = GOLD_PATCH):
    task = root / task_id
    for sub in ("environment", "solution", "tests"):
        (task / sub).mkdir(parents=True)
    image = f"ghcr.io/scaleapi/swe-bench_pro-v2:{task_id}"
    (task / "task.toml").write_text(
        'schema_version = "1.4"\n[verifier]\nnetwork_mode = "public"\ntimeout_sec = 3000.0\n'
        '[agent]\nnetwork_mode = "no-network"\ntimeout_sec = 3000.0\n'
        f'[environment]\nnetwork_mode = "public"\ndocker_image = "{image}"\n'
    )
    (task / "environment" / "Dockerfile").write_text(f"FROM {image}\n")
    (task / "solution" / "gold_patch.diff").write_text(gold)
    (task / "solution" / "solve.sh").write_text(
        "#!/bin/bash\ngit apply /solution/gold_patch.diff\n"
    )
    (task / "tests" / "test.sh").write_text(test_sh)
    (task / "tests" / "run_script.sh").write_text(run)
    (task / "tests" / "parser.py").write_text("import json\n" + "# parser\n" * 40)
    (task / "tests" / "config.json").write_text(json.dumps({"fail_to_pass": "[]"}))
    (task / "tests" / "test_patch.patch").write_text(TEST_PATCH)
    return task


TASKS = {
    "instance_NodeBB__NodeBB-4327a09d-vnan": {"run": NPM_RUN},
    "instance_future-architect__vuls-d18e7a75": {"run": GO_RUN, "gold": GO_GOLD},
    "instance_gravitational__teleport-73cc189b": {"run": PLAIN_RUN, "test_sh": APT_TEST_SH},
    "instance_ansible__ansible-189fcb37": {"run": PLAIN_RUN},
}


def _pro_upstream(tmp_path: Path, tasks=None) -> tuple[dict, Path]:
    repo = tmp_path / "pro-upstream"
    root = repo / "v2" / "tasks"
    for task_id, kw in (tasks or TASKS).items():
        _task(root, task_id, **kw)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    catalog = copy.deepcopy(load_catalog())
    shell = copy.deepcopy(next(s for s in catalog["sets"] if s["set_id"] == "swebench-verified"))
    listed = [
        {"task_id": t, "image": None, "grader_image": None, "evidence": None}
        for t in (tasks or TASKS)
    ]
    shell.update(set_id=PRO, tasks=listed, excluded_tasks=[], status="in_progress")
    shell["excluded"] = {"multi_step": None, "separate_verifier": None, "other": 0}
    shell["source"] = {"kind": "git", "name": f"file://{repo}", "pin": commit, "path": "v2/tasks"}
    catalog["sets"].append(shell)
    return catalog, root


def _spec(tmp_path: Path, catalog: dict, tasks, variants) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=PRO,
        tasks=list(tasks),
        variants=list(variants),
        catalog=catalog,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-11-05T00:00:00Z",
    )


def _files(ex: FakeBuildExecutor, task_id: str, variant: str) -> str:
    tag = f"sandbox/tasks/{PRO}/{task_id.lower()}/{variant}"
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    (call,) = [c for c in builds if c[c.index("--tag") + 1] == tag]
    return Path(call[call.index("--file") + 1]).read_text()


# ---------------------------------------------------------------------- the plan


def test_the_variant_paths_and_recipes_of_the_new_sets() -> None:
    assert SET_VARIANTS[PRO] == ("base", "agent_ready", "grader_ready")
    assert SET_VARIANTS[TB21] == ("base", "agent_ready", "openshell_ready")
    base = "sandbox/x/base@sha256:" + "0" * 64
    tb2, tb21 = recipes.agent_ready("terminal-bench-2", base), recipes.agent_ready(TB21, base)
    # The TB sets keep the apt lists, under their own recipe id.
    assert (
        (tb21.recipe_id, tb21.bytes)
        == (tb2.recipe_id, tb2.bytes)
        == (
            "agent_ready.terminal_bench",
            tb2.bytes,
        )
    )
    assert tb2.recipe_version == tb21.recipe_version == 1
    assert tb2.dockerfile == f"FROM {base}\n" + recipes._TMUX_KEEP_LISTS
    # swebench-verified keeps version 2, the tested tmux line alone.
    verified = recipes.agent_ready("swebench-verified", base)
    assert (verified.recipe_id, verified.recipe_version) == ("agent_ready.harbor", 2)
    assert verified.dockerfile == f"FROM {base}\n" + recipes._TMUX
    pro = recipes.agent_ready(PRO, base)
    assert pro.recipe_id == "agent_ready.swebench_pro" and pro.recipe_version == 2
    assert pro.dockerfile == f"FROM {base}\n" + swebench_pro.TESTBED_LINK + recipes._TMUX
    with pytest.raises(ValueError, match="prefetch plan"):
        recipes.grader_ready(PRO, base)
    with pytest.raises(ValueError, match="reference and test patches"):
        recipes.grader_ready(PRO, base, prefetch=swebench_pro.Prefetch(go_modules=True))


# apt-get, stubbed. It records each call, answers `update` with
# APT_UPDATE_RC (default 0) and `install` with APT_FIRST_RC, or with APT_T_RC when the call names
# a target release (-t).
APT_STUB = """#!/bin/sh
echo "$*" >> "$APT_LOG"
[ "$1" = update ] && exit "${APT_UPDATE_RC:-0}"
for a in "$@"; do [ "$a" = -t ] && exit "$APT_T_RC"; done
exit "$APT_FIRST_RC"
"""
# The build runs the line with the image's /bin/sh: dash on the Debian and Ubuntu bases (and
# here); bash where an image links /bin/sh to it.
TMUX_SHELLS = ("/bin/sh", "/bin/bash")


def _tmux_script(tmp_path: Path) -> str:
    """The overlay's tmux RUN line, with its two absolute paths (os-release, apt's lists) moved
    under tmp_path."""
    (line,) = [x for x in recipes._TMUX.splitlines() if x.startswith("RUN ")]
    script = line.removeprefix("RUN ")
    assert script.count("/etc/os-release") == 1 and script.count("/var/lib/apt/lists/*") == 1
    script = script.replace("/etc/os-release", str(tmp_path / "os-release"))
    return script.replace("/var/lib/apt/lists/*", f"{tmp_path}/lists/*")


def _run_apt_tmux(tmp_path: Path, shell: str, os_release: str | None, **rcs: int):
    script = _tmux_script(tmp_path)
    if os_release is not None:
        (tmp_path / "os-release").write_text(os_release)
    (tmp_path / "lists").mkdir()
    (tmp_path / "lists" / "Packages").write_text("x")
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "apt-get").write_text(APT_STUB)
    (stubs / "apt-get").chmod(0o755)
    log = tmp_path / "apt.log"
    env = {"PATH": f"{stubs}:/usr/bin:/bin", "APT_LOG": str(log)}
    env.update({k.upper(): str(v) for k, v in rcs.items()})
    done = subprocess.run([shell, "-c", script], env=env, capture_output=True, text=True)
    return done, log.read_text().splitlines()


@pytest.mark.parametrize("shell", TMUX_SHELLS)
@pytest.mark.parametrize(
    ("os_release", "first_rc", "t_rc", "rc", "installs"),
    [
        # the first install works: no second install, as before the fallback
        ("VERSION_CODENAME=bookworm\n", 0, 0, 0, [""]),
        ("ID=ubuntu\nVERSION_CODENAME=jammy\n", 0, 0, 0, [""]),
        # bullseye's archived security pool (apt-get exit 100): the second from bullseye
        ("VERSION_CODENAME=bullseye\n", 100, 0, 0, ["", "-t bullseye "]),
        ("ID=ubuntu\nVERSION_CODENAME=jammy\n", 100, 0, 0, ["", "-t jammy "]),
        # both fail: the step fails with apt's status
        ("VERSION_CODENAME=bullseye\n", 100, 100, 100, ["", "-t bullseye "]),
        # an image that names no release: no second install, and the step fails
        ('NAME="x"\n', 100, 0, 1, [""]),
        # an image with no os-release: no second install, the step fails
        (None, 100, 0, None, [""]),
    ],
)
def test_the_tmux_install_is_sent_once_more_from_the_images_own_release(
    tmp_path, shell, os_release, first_rc, t_rc, rc, installs
) -> None:
    """The overlay's tmux line run by the image's shell as the build runs it, with apt-get stubbed
    on PATH. ``rc`` None: any failing status (the shell's own for a missing file)."""
    done, calls = _run_apt_tmux(tmp_path, shell, os_release, apt_first_rc=first_rc, apt_t_rc=t_rc)
    if rc is None:
        assert done.returncode != 0, done.stderr
    else:
        assert done.returncode == rc, done.stderr
    assert calls[0] == "update"
    assert calls[1:] == [f"install -y --no-install-recommends {t}tmux asciinema" for t in installs]
    # apt's lists are removed only after an install that worked
    assert (tmp_path / "lists" / "Packages").exists() == (done.returncode != 0)


@pytest.mark.parametrize("shell", TMUX_SHELLS)
def test_a_failed_apt_update_still_fails_the_tmux_step_with_no_install(tmp_path, shell) -> None:
    """The fallback covers the install only; an apt-get update that fails still ends the step with
    its status before any install, as in version 1."""
    done, calls = _run_apt_tmux(
        tmp_path,
        shell,
        "VERSION_CODENAME=bullseye\n",
        apt_update_rc=100,
        apt_first_rc=0,
        apt_t_rc=0,
    )
    assert done.returncode == 100, done.stderr
    assert calls == ["update"]
    assert (tmp_path / "lists" / "Packages").exists()


@pytest.mark.parametrize("shell", TMUX_SHELLS)
@pytest.mark.parametrize(
    ("manager", "call"),
    [
        ("apk", "apk add --no-cache tmux asciinema"),
        ("dnf", "dnf install -y tmux asciinema"),
        ("yum", "yum install -y tmux asciinema"),
        (None, None),
    ],
)
def test_the_tmux_install_on_images_without_apt_is_unchanged(
    tmp_path, shell, manager, call
) -> None:
    """On an image with no apt-get (Alpine, Fedora, older RHEL) the line takes its own manager's
    branch, which version 2 left as it was: one install call, no second one and no os-release read
    (the file is absent here); with no manager at all the step fails as before. PATH holds only the
    stubs, so no apt-get of the host is found."""
    script = _tmux_script(tmp_path)
    stubs = tmp_path / "bin"
    stubs.mkdir()
    log = tmp_path / "pm.log"
    if manager is not None:
        (stubs / manager).write_text(f'#!/bin/sh\necho "{manager} $*" >> "$PM_LOG"\n')
        (stubs / manager).chmod(0o755)
    env = {"PATH": str(stubs), "PM_LOG": str(log)}
    done = subprocess.run([shell, "-c", script], env=env, capture_output=True, text=True)
    if manager is None:
        assert done.returncode == 1 and "no package manager for tmux" in done.stderr
        assert not log.exists()
    else:
        assert done.returncode == 0, done.stderr
        assert log.read_text().splitlines() == [call]
    assert "os-release" not in done.stderr


def test_the_prefetch_plan_reads_each_kind_from_the_tasks_own_files(tmp_path) -> None:
    root = tmp_path / "t"
    plans = {}
    for task_id, kw in TASKS.items():
        plans[task_id] = swebench_pro.prefetch_plan(_task(root, task_id, **kw))
    npm, go, apt, plain = plans.values()
    assert npm == swebench_pro.Prefetch(
        npm=(
            "cp install/package.json .",
            "npm install --production=false",
            "npm install lodash underscore async",
        )
    )
    assert go == swebench_pro.Prefetch(
        go_modules=True,
        go_get=("github.com/d4l3k/messagediff@v1.2.2-0.20190829033028-7e0a312ae40b",),
    )
    assert apt == swebench_pro.Prefetch(apt=("linux-libc-dev", "libudev-dev"))
    assert plain == swebench_pro.Prefetch() and not plain.needs_patches and plain.kinds == ()
    assert (npm.kinds, go.kinds, apt.kinds) == (("npm",), ("go",), ("apt",))
    # A go.mod change in the test patch counts as one in the reference.
    test_go = _task(root, "instance_x__go-test", run=PLAIN_RUN)
    (test_go / swebench_pro.TEST_PATCH).write_text(GO_GOLD)
    assert swebench_pro.prefetch_plan(test_go).go_modules


@pytest.mark.parametrize(
    ("test_sh", "run", "found"),
    [
        # Scale's env-fix(goproxy) lines at 66f92766 (flipt, vuls, teleport).
        (
            "# env-fix(goproxy): allow the verifier to fetch modules\n"
            'export GOPROXY="https://proxy.golang.org,direct" GOSUMDB=off GONOSUMCHECK=1\n'
            "( cd /app 2>/dev/null || cd /testbed; go work sync >/dev/null 2>&1; "
            "go mod tidy >/dev/null 2>&1 ) || true\n",
            PLAIN_RUN,
            ("tests/test.sh:2", "tests/test.sh:3"),
        ),
        (
            'export GOPROXY="https://proxy.golang.org,direct" GOFLAGS="-mod=mod" GOSUMDB=off\n',
            PLAIN_RUN,
            ("tests/test.sh:1",),
        ),
        ("export GOFLAGS='-mod=mod'\n", PLAIN_RUN, ("tests/test.sh:1",)),
        ("export GOPROXY=direct\n", PLAIN_RUN, ("tests/test.sh:1",)),
        (TEST_SH, "#!/bin/bash\ngo mod tidy\ngo test ./...\n", ("tests/run_script.sh:2",)),
        # Offline settings, comments and a fixed `go get` (prefetched) resolve nothing online.
        ("export GOPROXY=off GOFLAGS=-mod=vendor\n# go mod tidy\n", PLAIN_RUN, ()),
        ("export GOPROXY=file:///root/go/pkg/mod/cache/download\n", GO_RUN, ()),
        (APT_TEST_SH, NPM_RUN, ()),
    ],
)
def test_online_grading_lines_find_go_resolution_at_grading(tmp_path, test_sh, run, found):
    """A task whose grading resolves Go modules online for whatever patch it grades (6 Pro V2 tasks
    at the pin) is found from its own files; its grader prefetches the module graphs (grader_ready
    version 2, below)."""
    task = _task(tmp_path, "instance_x__go-1", run=run, test_sh=test_sh)
    assert swebench_pro.online_grading_lines(task) == found


@pytest.mark.parametrize(
    ("run", "test_sh", "message"),
    [
        ("npm install $(cat deps)\n", TEST_SH, "unknown dependency line"),
        ("yarn install --frozen-lockfile\n", TEST_SH, "unknown dependency line"),
        ("go get github.com/x/y\n", TEST_SH, "unknown go fetch line"),
        ("go mod download\n", TEST_SH, "unknown go fetch line"),
        (PLAIN_RUN, "apt-get install -y $PKGS\n", "apt-get install of"),
    ],
)
def test_a_fetch_line_of_an_unknown_form_is_refused_for_review(tmp_path, run, test_sh, message):
    task = _task(tmp_path, "instance_x__y-1", run=run, test_sh=test_sh)
    with pytest.raises(swebench_pro.PrefetchRefused, match=message):
        swebench_pro.prefetch_plan(task)


def test_the_grader_overlay_per_kind_and_its_recipe_covers_the_patches(tmp_path) -> None:
    root = tmp_path / "t"
    base = "sandbox/x/base@sha256:" + "0" * 64
    npm_task = _task(root, "instance_NodeBB__a", **TASKS["instance_NodeBB__NodeBB-4327a09d-vnan"])
    plan = swebench_pro.prefetch_plan(npm_task)
    files = swebench_pro.context_files(npm_task)
    overlay = recipes.grader_ready(PRO, base, prefetch=plan, context=files)
    text = overlay.dockerfile
    assert overlay.recipe_id == "grader_ready.swebench_pro" and overlay.recipe_version == 1
    lines = text.splitlines()
    assert lines[0] == f"FROM {base}" and lines[1] == swebench_pro.TESTBED_LINK.strip()
    assert lines[2] == "ENV npm_config_cache=/opt/chutes/npm-cache"
    assert lines[3].startswith("RUN --mount=type=bind,target=/opt/chutes/prefetch set -eux; ")
    assert "cp install/package.json .; npm install --production=false; npm install lodash" in text
    assert lines[4].startswith("ENV npm_config_offline=true ")  # after the networked RUN
    assert 'rm -rf "$W"' in lines[3] and TEST_PATCH not in text and GOLD_PATCH not in text
    assert dict(overlay.context) == {
        "gold.patch": GOLD_PATCH.encode(),
        "test.patch": TEST_PATCH.encode(),
    }
    changed = dict(files) | {"gold.patch": b"another reference\n"}
    other = recipes.grader_ready(PRO, base, prefetch=plan, context=tuple(sorted(changed.items())))
    assert other.dockerfile == overlay.dockerfile and other.bytes != overlay.bytes
    go = recipes.grader_ready(
        PRO,
        base,
        prefetch=swebench_pro.Prefetch(go_modules=True, go_get=("a.b/c@v1",)),
        context=files,
    ).dockerfile
    assert "; go mod download; go get a.b/c@v1; cd /; " in go and "npm_config" not in go
    apt = recipes.grader_ready(PRO, base, prefetch=swebench_pro.Prefetch(apt=("libudev-dev",)))
    assert "apt-get install -y --no-install-recommends libudev-dev;" in apt.dockerfile
    assert "RUN set -eux; if command -v apt-get >/dev/null; then apt-get update;" in apt.dockerfile
    assert "--mount" not in apt.dockerfile and apt.context == ()
    plain = recipes.grader_ready(PRO, base, prefetch=swebench_pro.Prefetch(), context=files)
    assert plain.dockerfile == f"FROM {base}\n" + swebench_pro.TESTBED_LINK
    assert plain.context == ()


# ------------------------------------------------------------------ grader_ready version 2

BASE = "sandbox/x/base@sha256:" + "0" * 64
# grader_ready.swebench_pro version 1's bytes for BASE and each TASKS fixture (its prefetch_plan
# and context_files), computed once with version 1's own module: a task neither online-Go nor
# node-gyp renders them byte for byte.
PRO_V1_45BB78E5 = {
    "instance_NodeBB__NodeBB-4327a09d-vnan": (
        "828f9fe004033bfcea24efcccac6ffed7d5627c6dfcf1d86ca211e6355a73ecd"
    ),
    "instance_future-architect__vuls-d18e7a75": (
        "bb4680844419e3a8ef3396972c6ab8c86a301c5ec5f55aebf52ac09cfabb64ed"
    ),
    "instance_gravitational__teleport-73cc189b": (
        "b2c20da2e988a1783fecfd941c70d9ed458c2217deb8d7e773248b4dd82bd274"
    ),
    "instance_ansible__ansible-189fcb37": (
        "6dc2a64e042c8c5596889779f89d5c812e8ef6940ee06f311453f11067f985be"
    ),
}
# Scale's env-fix(goproxy) lines (flipt's form at 66f92766), before the task's own lines.
GO_ONLINE_TEST_SH = (
    "#!/bin/bash\n# env-fix(goproxy): allow the verifier to fetch modules\n"
    'export GOPROXY="https://proxy.golang.org,direct" GOSUMDB=off GONOSUMCHECK=1\n'
    "( cd /app 2>/dev/null || cd /testbed; go work sync >/dev/null 2>&1; "
    "go mod tidy >/dev/null 2>&1 ) || true\n"
) + TEST_SH.removeprefix("#!/bin/bash\n")
TUTANOTA = next(iter(swebench_pro.NODE_GYP_HEADER_TASKS))


@pytest.mark.parametrize("task_id", sorted(PRO_V1_45BB78E5))
def test_a_task_neither_online_go_nor_node_gyp_is_version_1_byte_for_byte(tmp_path, task_id):
    task = _task(tmp_path, task_id, **TASKS[task_id])
    plan = swebench_pro.prefetch_plan(task)
    assert (plan.go_graph, plan.node_gyp, plan.version) == (False, False, 1)
    overlay = recipes.grader_ready(
        PRO, BASE, prefetch=plan, context=swebench_pro.context_files(task)
    )
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.swebench_pro", 1)
    assert hashlib.sha256(overlay.bytes).hexdigest() == PRO_V1_45BB78E5[task_id]


@pytest.mark.parametrize(
    "gold",
    [GO_GOLD, GOLD_PATCH],  # the reference changes go.mod, or no go file: both graphs either way
    ids=["go-mod-change", "no-go-mod-change"],
)
def test_an_online_go_task_prefetches_both_module_graphs(tmp_path, gold) -> None:
    """The graph of the repository as it is, then of a fresh copy with the reference and test
    patches applied, with test.sh's proxy and -mod=mod and the checksum database on (the build
    does not set GOSUMDB=off); the patches are bind-mounted only."""
    task = _task(
        tmp_path, "instance_flipt-io__flipt-1", run=PLAIN_RUN, test_sh=GO_ONLINE_TEST_SH, gold=gold
    )
    plan = swebench_pro.prefetch_plan(task)
    assert (plan.go_graph, plan.node_gyp, plan.version) == (True, False, 2)
    assert plan.needs_patches and plan.kinds == ("go",) and (plan.npm, plan.go_get) == ((), ())
    files = swebench_pro.context_files(task)
    overlay = recipes.grader_ready(PRO, BASE, prefetch=plan, context=files)
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.swebench_pro", 2)
    assert dict(overlay.context) == {"gold.patch": gold.encode(), "test.patch": TEST_PATCH.encode()}
    lines = overlay.dockerfile.splitlines()
    assert lines[:2] == [f"FROM {BASE}", swebench_pro.TESTBED_LINK.strip()] and len(lines) == 3
    run_line = lines[2]
    assert run_line.startswith("RUN --mount=type=bind,target=/opt/chutes/prefetch set -eux; ")
    assert (
        "; export GOPROXY=https://proxy.golang.org,direct GOFLAGS=-mod=mod; "
        "unset GOSUMDB GONOSUMDB; " in run_line
    )
    assert "GOSUMDB=off" not in run_line and "GONOSUMCHECK" not in run_line
    assert run_line.count('cp -a "$R/." "$W/"') == 2 and run_line.count('mkdir "$W"') == 1
    first, second = run_line.split('; mkdir "$W"; ')
    assert first.index("unset GOSUMDB") < first.index('cp -a "$R/." "$W/"')
    for copy_steps in (first, second):  # each copy: both downloads, go mod tidy, go work sync
        assert copy_steps.count("go mod download all") == 2
        assert copy_steps.count("go mod tidy") == 1 and "go work sync" in copy_steps
        assert copy_steps.count("go list -e -deps -test") == 2
    assert "/opt/chutes/prefetch/gold.patch" not in first and "test.patch" not in first
    assert second.count("git apply --whitespace=nowarn /opt/chutes/prefetch/gold.patch") == 1
    assert second.count("git apply --whitespace=nowarn /opt/chutes/prefetch/test.patch") == 1
    assert second.index("gold.patch") < second.index("test.patch") < second.index("go mod download")
    assert first.endswith('cd /; rm -rf "$W"') and second.endswith('cd /; rm -rf "$W"')
    assert "go get" not in run_line
    assert "go mod download;" not in run_line  # version 1's step is not used
    assert gold not in overlay.dockerfile and TEST_PATCH not in overlay.dockerfile
    assert "npm_config" not in overlay.dockerfile and "node-gyp" not in overlay.dockerfile


@pytest.mark.parametrize("run", [NPM_RUN, GO_RUN], ids=["npm", "go-get"])
def test_a_module_graph_prefetch_with_npm_or_go_get_lines_is_refused(tmp_path, run) -> None:
    task = _task(tmp_path, "instance_x__go-online-1", run=run, test_sh=GO_ONLINE_TEST_SH)
    with pytest.raises(
        swebench_pro.PrefetchRefused, match="module-graph prefetch with npm or go get lines"
    ):
        swebench_pro.prefetch_plan(task)


def test_the_node_gyp_task_is_version_1_then_the_header_prefetch(tmp_path) -> None:
    assert set(swebench_pro.NODE_GYP_HEADER_TASKS) == {
        "instance_tutao__tutanota-f373ac3808deefce8183dad8d16729839cc330c1-"
        "v2939aa9f4356f0dc9f523ee5ce19d09e08ab979b"
    }
    task = _task(tmp_path, TUTANOTA, run=NPM_RUN)
    plan = swebench_pro.prefetch_plan(task)
    assert (plan.go_graph, plan.node_gyp, plan.version) == (False, True, 2)
    files = swebench_pro.context_files(task)
    v2 = recipes.grader_ready(PRO, BASE, prefetch=plan, context=files)
    v1 = recipes.grader_ready(
        PRO, BASE, prefetch=dataclasses.replace(plan, node_gyp=False), context=files
    )
    assert (v2.recipe_version, v1.recipe_version) == (2, 1)
    assert v2.dockerfile == v1.dockerfile + swebench_pro._NODE_GYP_HEADERS
    assert v2.dockerfile.endswith(
        "\nRUN set -eux; cd /app; node_modules/.bin/node-gyp install; "
        'test -f "/root/.cache/node-gyp/$(node -p process.versions.node)/include/node/node.h"\n'
    )
    assert v2.context == v1.context == files
    # The task id selects it, whatever the directory's name (the batch passes its task id).
    other = _task(tmp_path / "o", "instance_x__renamed-1", run=NPM_RUN)
    assert swebench_pro.prefetch_plan(other, TUTANOTA).node_gyp
    assert not swebench_pro.prefetch_plan(task, "instance_x__renamed-1").node_gyp


# ------------------------------------------------------------------ the batch


def test_pro_v2_builds_both_variants_from_one_base_with_patches_mounted_only(tmp_path) -> None:
    catalog, _ = _pro_upstream(tmp_path)
    ex = FakeBuildExecutor()
    spec = _spec(tmp_path, catalog, TASKS, ["agent_ready", "grader_ready"])
    outcomes = run_batch(spec, ex)
    assert [(o.task_id, o.variant, o.status) for o in outcomes] == [
        (t, v, "built") for t in TASKS for v in ("agent_ready", "grader_ready")
    ], outcomes
    npm_id, go_id, apt_id, plain_id = TASKS
    base = _files(ex, npm_id, "base")
    assert base.startswith("FROM ghcr.io/scaleapi/swe-bench_pro-v2@sha256:")  # the tag's digest
    assert "TESTBED" not in base and swebench_pro.TESTBED_LINK in _files(ex, npm_id, "agent_ready")
    npm = _files(ex, npm_id, "grader_ready")
    assert "npm install --production=false" in npm and "npm_config_offline=true" in npm
    assert "go mod download; go get github.com/d4l3k/messagediff@" in _files(
        ex, go_id, "grader_ready"
    )
    assert "linux-libc-dev libudev-dev" in _files(ex, apt_id, "grader_ready")
    assert "--mount" not in _files(ex, plain_id, "grader_ready")
    # The patches are the bind-mounted context of the grader builds that need them, and in no
    # layer: the leak check (which reads the test patch's text) passed on every archive.
    for task_id in (npm_id, go_id):
        mounted = ex.mounted[f"sandbox/tasks/{PRO}/{task_id.lower()}/grader_ready"]
        assert mounted["test.patch"] == TEST_PATCH.encode()
    assert not [tag for tag in ex.mounted if tag.endswith(("/agent_ready", "/base"))]
    records = sorted((tmp_path / "out").glob("*.record.json"))
    assert len(records) == 8
    record = json.loads((tmp_path / "out" / f"{npm_id}.grader_ready.record.json").read_text())
    assert record["source"]["path"] == f"v2/tasks/{npm_id}"
    assert record["image"]["repository"] == f"sandbox/tasks/{PRO}/{npm_id.lower()}/grader_ready"


def test_a_refused_prefetch_refuses_grader_ready_only(tmp_path) -> None:
    catalog, _ = _pro_upstream(
        tmp_path, {"instance_odd__odd-1": {"run": "npm ci --legacy-peer-deps $X\n"}}
    )
    ex = FakeBuildExecutor()
    spec = _spec(tmp_path, catalog, ["instance_odd__odd-1"], ["agent_ready", "grader_ready"])
    outcomes = run_batch(spec, ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "refused"),
    ]
    assert outcomes[1].message.startswith("build_failed: prefetch: run_script.sh")


def test_the_leak_check_reads_pro_v2s_test_patch_on_both_sides(tmp_path) -> None:
    catalog, root = _pro_upstream(tmp_path, {"instance_a__b-1": {"run": PLAIN_RUN}})
    task = root / "instance_a__b-1"
    index = leak_index(PRO, task)
    assert index.test_patch == TEST_PATCH.encode()
    leaky = tmp_path / "leaky.oci.tar"
    make_oci_archive(leaky, [{"app/notes.txt": b"x" + TEST_PATCH.encode() + b"y"}])
    assert check_archive(leaky, index) == ["layer 0: test-patch text in /app/notes.txt"]
    (task / swebench_pro.TEST_PATCH).unlink()
    with pytest.raises(Exception, match="test_patch.patch"):
        leak_index(PRO, task)
    # The trusted side refuses a Pro V2 artifact whose materialized tests/ lacks the patch.
    built_catalog, _ = _pro_upstream(tmp_path / "ok", {"instance_a__b-1": {"run": PLAIN_RUN}})
    spec = _spec(tmp_path / "ok", built_catalog, ["instance_a__b-1"], ["agent_ready"])
    (outcome,) = run_batch(spec, FakeBuildExecutor())
    assert outcome.status == "built"
    tests = tmp_path / "tests-without-patch"
    tests.mkdir()
    (tests / "test.sh").write_text(TEST_SH)
    with pytest.raises(ArtifactRefused, match="test_patch.patch"):
        verify_artifact(
            catalog=built_catalog,
            set_id=PRO,
            task_id="instance_a__b-1",
            variant="agent_ready",
            archive=Path(outcome.archive),
            record_path=Path(outcome.record),
            tests_dir=tests,
        )
