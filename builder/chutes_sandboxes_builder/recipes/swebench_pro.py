"""SWE-bench Pro V2's overlays ("Prefetch at build").

The set is scaleapi/SWE-bench_Pro-os at 66f92766 ``v2/tasks`` (MIT), 642 Harbor task directories.
Each task declares ``[environment] docker_image = ghcr.io/scaleapi/swe-bench_pro-v2:<id>``, whose
repository is at ``/app`` (a few at ``/testbed``); ``solution/solve.sh`` applies
``solution/gold_patch.diff``; ``tests/test.sh`` resets the test files, applies
``tests/test_patch.patch`` and runs ``tests/run_script.sh`` and ``tests/parser.py``.

Its locked protocol maps onto ``patch_transfer`` (the verifier never runs in the agent's sandbox:
the agent's diff is graded in a clean grader TD from ``grader_ready``) with the agent phase's plan
R ``[]`` and the grader offline (``grading_hosts`` ``[]``). Two things make that work on these
images:

* **/testbed.** ``patch_transfer`` records the agent's baseline and diff, and applies the diff in
  the grader, in ``/testbed`` (``chutes_sandboxes.harbor``). Both overlays link ``/testbed`` to
  ``/app`` when the image has no ``/testbed``, so the same repository is meant on both sides and
  test.sh's own ``cd /app || cd /testbed`` is unchanged.
* **Prefetch** (grader_ready only). Scale's verifier phase keeps network access; ours is offline.
  What a grading of this task fetches is fetched while the grader image is built, with network,
  in a throwaway copy of the repository with the reference and test patches applied (the oracle
  grading's state). Only caches stay in the image; the copy, the patches and the commands' work
  tree do not (the patches reach the build through a read-only bind mount of the overlay's build
  context, so they are in no layer and in no history line). The kinds, read from the task's own
  files with strict patterns (any other form is refused for review, ``build_failed``):

  - **npm**: run_script.sh's dependency lines (``cp install/package.json .``, ``npm install
    [args]``; NodeBB) run in the copy against ``npm_config_cache=/opt/chutes/npm-cache``; the
    image then sets ``npm_config_offline=true``, so grading's same lines install from that cache.
  - **go**: when the reference or test patch changes a ``go.mod`` or ``go.sum``, ``go mod
    download`` in the patched copy fills the image's module cache (and a newer toolchain the
    patched go.mod names); run_script.sh's ``go get <module>@<version>`` lines run there too.
  - **apt**: packages test.sh or run_script.sh installs with ``apt-get install`` (teleport's
    ``linux-libc-dev libudev-dev``, whose failure test.sh ignores) are installed in the image,
    where the image has apt-get (where it has none, that line installs nothing at grading).

The prefetch holds what the *reference* solution's grading fetches. ``online_grading_lines`` finds
the tasks whose grading resolves Go modules online for whatever patch it grades: a test.sh or
run_script.sh line that points ``GOPROXY`` at a proxy or ``direct``, sets ``GOFLAGS`` with
``-mod=mod``, or runs ``go mod tidy`` or ``go work sync`` (Scale's ``env-fix(goproxy)``; 6 tasks at
66f92766). Version 1 excluded them through ``catalog/exclusions.json``. **Version 2** ("listed with
all modules fetched at build and the limit stated") prefetches their **module graphs** instead
(``go_graph``): twice, in a copy of the repository as it is and in a fresh copy with the reference
and test patches applied (``go mod download all`` rewrites go.sum/go.work.sum, so the passes cannot
share a copy), ``go mod download all``, ``go list -e -deps -test`` over every module of the build
(every workspace module under go.work), ``go work sync`` where there is a workspace, ``go mod
tidy``, and both downloads again, with test.sh's proxy (``GOPROXY=https://proxy.golang.org,direct``,
``GOFLAGS=-mod=mod`` outside a workspace) but, unlike test.sh's ``GOSUMDB=off``, Go's checksum
database on: a module that go.sum does not already pin is verified against sum.golang.org when the
build fetches it, so the cache the offline grading trusts holds only verified modules. With that
cache the grading's ``go mod tidy``, ``go work sync`` and builds succeed offline and give the
go.mod/go.sum a networked run gives. **The limit, stated in the set note:** a patch that adds a
module outside the prefetched graphs (a new import's module, or another version) fails offline,
where Scale's networked verifier would fetch it. The catalog inputs' network-facts check requires
that a reviewed Go-modules fact, where one still excludes such a task, cites the task's own lines.
Otherwise a model patch that adds a dependency the reference does not is graded offline without it,
which is the offline grader's rule, not Scale's.

Version 2 also covers ``NODE_GYP_HEADER_TASKS``: a task whose grading compiles native Node modules,
for which node-gyp downloads the running Node's headers from nodejs.org; they are fetched at build into
node-gyp's own cache (``node-gyp install``), and the test is unchanged. Every other task renders
version 1 byte for byte.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

SET_ID = "swebench-pro-v2"
CONTEXT_TARGET = "/opt/chutes/prefetch"
NPM_CACHE = "/opt/chutes/npm-cache"
GOLD_PATCH = "solution/gold_patch.diff"
TEST_PATCH = "tests/test_patch.patch"
CONTEXT_FILES = {"gold.patch": GOLD_PATCH, "test.patch": TEST_PATCH}

# /testbed for patch_transfer: a link to /app when the image has no /testbed of its own.
TESTBED_LINK = (
    "RUN set -eux; if [ ! -e /testbed ] && [ -d /app/.git ]; then ln -s /app /testbed; fi; "
    "test -d /testbed/.git\n"
)

_NPM_LINE = re.compile(r"cp install/package\.json \.|npm install(?: [A-Za-z0-9@=._/^~-]+)*")
_GO_SPEC = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]*@[A-Za-z0-9][A-Za-z0-9._+~-]*")
_GO_GET = re.compile(
    r"\s*go get ((?:\S+ )*?\S+)(?:\s+>\s*/dev/null)?(?:\s+2>&1)?(?:\s+\|\| true)?\s*"
)
_APT = re.compile(r"apt-get install\s+([^)|&;]*)")
_APT_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*")
_APT_OPTION = re.compile(r"-[A-Za-z]+|--[a-z-]+")
_GO_FILES = frozenset({"go.mod", "go.sum"})
# A grading line that resolves Go modules online for whatever the graded patch imports (module
# docstring): GOPROXY naming a proxy or direct (not off, not a file:// cache), GOFLAGS with
# -mod=mod, go mod tidy, go work sync.
_ONLINE = (
    re.compile(r"\bGOPROXY=[\"']?(?!off\b|file://)[^\s\"']*(?:https?://|\bdirect\b)"),
    re.compile(r"\bGOFLAGS=[\"']?[^\"'\n]*-mod=mod\b"),
    re.compile(r"\bgo mod tidy\b"),
    re.compile(r"\bgo work sync\b"),
)


# Version 2's node-gyp header prefetch (module docstring), by task id with its observed failure
# (offline, node-gyp asks nodejs.org for the Node 18.20.8 headers and the
# two native modules fail to build; with the headers in node-gyp's cache 10 of 10 tests pass).
NODE_GYP_HEADER_TASKS = {
    "instance_tutao__tutanota-f373ac3808deefce8183dad8d16729839cc330c1-"
    "v2939aa9f4356f0dc9f523ee5ce19d09e08ab979b": "node-gyp headers from nodejs.org at grading",
}
# Version 2's module-graph prefetch (module docstring): test.sh's own Go environment, then the
# graph commands, run in each copy.
_GO_GRAPH_ENV = (
    "export GOPROXY=https://proxy.golang.org,direct GOFLAGS=-mod=mod; unset GOSUMDB GONOSUMDB",
    'if [ -f "$R/go.work" ]; then GOFLAGS=; fi',
)
_GO_GRAPH = (
    "go mod download all",
    "go list -e -deps -test $(go list -m -f '{{.Dir}}/...') >/dev/null",
    "if [ -f go.work ]; then go work sync; fi",
    "go mod tidy",
    "go mod download all",
    "go list -e -deps -test $(go list -m -f '{{.Dir}}/...') >/dev/null",
)
_NODE_GYP_HEADERS = (
    "RUN set -eux; cd /app; node_modules/.bin/node-gyp install; "
    'test -f "/root/.cache/node-gyp/$(node -p process.versions.node)/include/node/node.h"\n'
)


class PrefetchRefused(ValueError):
    """A task file whose fetch lines take a form this recipe does not know (for review)."""


@dataclass(frozen=True)
class Prefetch:
    npm: tuple[str, ...] = ()
    go_modules: bool = False
    go_get: tuple[str, ...] = ()
    apt: tuple[str, ...] = ()
    go_graph: bool = False  # version 2: grading resolves Go modules online; the graphs prefetched
    node_gyp: bool = False  # version 2: NODE_GYP_HEADER_TASKS

    @property
    def needs_patches(self) -> bool:
        return bool(self.npm or self.go_modules or self.go_get or self.go_graph)

    @property
    def version(self) -> int:
        """grader_ready.swebench_pro's version: 2 for a module-graph or node-gyp prefetch."""
        return 2 if self.go_graph or self.node_gyp else 1

    @property
    def kinds(self) -> tuple[str, ...]:
        found = []
        if self.npm:
            found.append("npm")
        if self.go_modules or self.go_get or self.go_graph:
            found.append("go")
        if self.apt:
            found.append("apt")
        return tuple(found)


def _lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()]


def _patch_paths(patch: str) -> set[str]:
    paths = set()
    for line in patch.splitlines():
        match = re.match(r"(?:\+\+\+ b/|--- a/|rename (?:from|to) )(\S+)", line)
        if match:
            paths.add(match.group(1))
    return paths


def prefetch_plan(task_dir: Path, task_id: str | None = None) -> Prefetch:
    """What a grading of the task at ``task_dir`` fetches, from its own files (module docstring).
    ``task_id`` (default: the directory's name) selects ``NODE_GYP_HEADER_TASKS``."""
    tests = task_dir / "tests"
    run_script = (tests / "run_script.sh").read_text(encoding="utf-8")
    test_sh = (tests / "test.sh").read_text(encoding="utf-8")
    npm: list[str] = []
    go_get: list[str] = []
    for line in _lines(run_script):
        if line.startswith("#"):
            continue
        if re.search(r"\b(npm|yarn|pnpm) (install|ci|i|add)\b", line) or line.startswith(
            "cp install/package.json"
        ):
            if not _NPM_LINE.fullmatch(line):
                raise PrefetchRefused(f"run_script.sh: unknown dependency line {line[:120]!r}")
            npm.append(line)
        if re.search(r"\bgo (get|mod download|install)\b", line):
            match = _GO_GET.fullmatch(line)
            specs = match.group(1).split() if match else []
            if not specs or not all(_GO_SPEC.fullmatch(spec) for spec in specs):
                raise PrefetchRefused(f"run_script.sh: unknown go fetch line {line[:120]!r}")
            go_get.extend(spec for spec in specs if spec not in go_get)
    if npm and not any(line.startswith("npm ") for line in npm):
        npm = []  # a package.json copy alone fetches nothing
    apt: list[str] = []
    for text in (test_sh, run_script):
        for line in _lines(text):
            if line.startswith("#"):
                continue
            for match in _APT.finditer(line):
                for token in match.group(1).split():
                    if _APT_OPTION.fullmatch(token):
                        continue
                    if not _APT_PACKAGE.fullmatch(token):
                        raise PrefetchRefused(f"apt-get install of {token[:60]!r}")
                    if token not in apt:
                        apt.append(token)
    changed = set()
    for name in CONTEXT_FILES.values():
        changed |= _patch_paths((task_dir / name).read_text(encoding="utf-8", errors="replace"))
    go_modules = any(path.rsplit("/", 1)[-1] in _GO_FILES for path in changed)
    go_graph = bool(online_grading_lines(task_dir))
    if go_graph and (npm or go_get):
        raise PrefetchRefused(
            "a module-graph prefetch with npm or go get lines is not a reviewed form"
        )
    node_gyp = (task_id if task_id is not None else task_dir.name) in NODE_GYP_HEADER_TASKS
    return Prefetch(tuple(npm), go_modules, tuple(go_get), tuple(apt), go_graph, node_gyp)


def online_grading_lines(task_dir: Path) -> tuple[str, ...]:
    """``<file>:<line>`` of each test.sh or run_script.sh line of the task at ``task_dir`` that
    resolves Go modules online at grading (module docstring); empty when grading needs nothing
    the prefetch does not hold. Such a task's grader prefetches the module graphs (version 2,
    ``go_graph``); a reviewed Go-modules fact may still exclude it."""
    found = []
    for name in ("test.sh", "run_script.sh"):
        text = (task_dir / "tests" / name).read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            code = line.strip()
            if code.startswith("#"):
                continue
            if any(pattern.search(code) for pattern in _ONLINE):
                found.append(f"tests/{name}:{number}")
    return tuple(found)


def context_files(task_dir: Path) -> tuple[tuple[str, bytes], ...]:
    """The grader build's bind-mounted context: the reference and test patches, by name."""
    return tuple(
        (name, (task_dir / path).read_bytes()) for name, path in sorted(CONTEXT_FILES.items())
    )


def _apply(name: str) -> str:
    path = f"{CONTEXT_TARGET}/{name}"
    return (
        f"if ! git apply --whitespace=nowarn {path}; then patch --batch --fuzz=5 -p1 -i {path}; fi"
    )


def grader_steps(prefetch: Prefetch) -> str:
    """The grader overlay's lines after ``FROM`` (module docstring)."""
    body = TESTBED_LINK
    if prefetch.apt:
        # Only where the image has apt-get: elsewhere (teleport's Alpine images) the task's own
        # `apt-get install ... || true` is a no-op at grading too, so there is nothing to fetch.
        body += (
            "RUN set -eux; if command -v apt-get >/dev/null; then apt-get update; "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
            f"{' '.join(prefetch.apt)}; rm -rf /var/lib/apt/lists/*; fi\n"
        )
    if prefetch.npm:
        body += f"ENV npm_config_cache={NPM_CACHE}\n"
    if prefetch.go_graph:
        # Version 2's module graphs (module docstring): the repository as it is, then patched.
        steps = [
            "set -eux",
            'R=/app; [ -d "$R/.git" ] || R=/testbed',
            *_GO_GRAPH_ENV,
            'W="$(mktemp -d /tmp/chutes-prefetch.XXXXXX)"',
            'cp -a "$R/." "$W/"',
            'cd "$W"',
            *_GO_GRAPH,
            "cd /",
            'rm -rf "$W"',
            'mkdir "$W"',
            'cp -a "$R/." "$W/"',
            'cd "$W"',
            _apply("gold.patch"),
            _apply("test.patch"),
            *_GO_GRAPH,
            "cd /",
            'rm -rf "$W"',
        ]
        body += f"RUN --mount=type=bind,target={CONTEXT_TARGET} " + "; ".join(steps) + "\n"
    elif prefetch.needs_patches:
        steps = [
            "set -eux",
            'R=/app; [ -d "$R/.git" ] || R=/testbed',
            'W="$(mktemp -d /tmp/chutes-prefetch.XXXXXX)"',
            'cp -a "$R/." "$W/"',
            'cd "$W"',
            _apply("gold.patch"),
            _apply("test.patch"),
            *prefetch.npm,
        ]
        if prefetch.go_modules:
            steps.append("go mod download")
        if prefetch.go_get:
            steps.append("go get " + " ".join(prefetch.go_get))
        steps += ["cd /", 'rm -rf "$W"']
        body += f"RUN --mount=type=bind,target={CONTEXT_TARGET} " + "; ".join(steps) + "\n"
    if prefetch.npm:
        body += (
            "ENV npm_config_offline=true npm_config_audit=false npm_config_fund=false "
            "npm_config_update_notifier=false\n"
        )
    if prefetch.node_gyp:
        body += _NODE_GYP_HEADERS
    return body


def context_manifest(files: tuple[tuple[str, bytes], ...]) -> bytes:
    """The context's names and sha256s, part of the recipe's bytes (so of its build key)."""
    lines = [f"{name} {hashlib.sha256(data).hexdigest()}" for name, data in files]
    return ("# build context\n" + "".join(f"# {line}\n" for line in lines)).encode()
