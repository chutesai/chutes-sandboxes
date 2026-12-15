"""SWE-bench Multilingual's grader_ready (``grader_ready.swebench_multilingual`` v1).

The set is harbor-datasets 19fb29e2 ``datasets/swebench_multilingual``: 300 Harbor task directories in
SWE-bench Verified's template. Each task's ``environment/Dockerfile`` builds FROM
``swebench/sweb.eval.x86_64.<id>`` (the repository at ``/testbed``, a git repo) and adds curl, uv
0.7.13 and /logs. ``tests/test.sh`` embeds SWE-bench 4.1.0's eval script (reset the test files, apply
the test patch from a heredoc, the repository's pre-test build, the test commands between the
``>>>>> Start/End Test Output`` markers), then writes ``parser.py`` (inline metadata ``swebench==4.1.0``,
``datasets==2.16.1``) one directory above the eval's last working directory and runs ``uv run
parser.py`` there.

The set is graded ``patch_transfer`` (as SWE-bench Verified): the agent's diff is applied in a clean
grader TD from ``grader_ready``, and grading is offline. ``agent_ready`` is Verified's
``agent_ready.harbor`` (the base and tmux). This module's ``grader_ready`` is the base and:

1. **The parser's uv environment.** A script with the parser's metadata and imports runs once with
   ``uv run`` from ``/`` at build, so uv's cache holds the environment, its wheels and uv's managed
   CPython (no image ships a Python >= 3.11 for the parser); then ``UV_OFFLINE=1``. A task whose
   test.sh runs the parser from ``/testbed`` (``Plan.parser_path``; the 5 micropython tasks) gets a
   new environment from the same cache offline at grading (measured: 76 packages installed in
   2.5 s, no download), since the step never writes into ``/testbed``.
2. **A warm-up prefetch** (``Plan.warmup``) for a task whose grading resolves dependencies when it
   runs. It runs at build, with network, in a throwaway copy of ``/testbed`` (``/testbed``'s working
   state is the agent's baseline and stays as the base has it; the one file put there is Lucene's
   git-ignored wrapper jar, below), and only the tools' caches stay
   (``~/.m2``, ``~/.gradle`` with the wrapper distribution, cargo's registry, the npm and composer
   caches); the copy and anything the warm-up left in /tmp are removed in the same step. The task's
   files reach the build only through a read-only bind mount of the overlay's build context
   (``context_files``), so the test patch, the eval script and the gold-derived manifest patch are in
   no layer and no history line. The kinds, read from the task's own files (``warmup_plan``):

   - ``eval``: the grading uses Maven or Gradle (test-time plugin, provider and distribution
     resolution), or a dependency-install line (``npm install``, ``composer update``, ...), or the
     gold patch adds dependencies to a manifest. The eval script runs once in the copy, as test.sh
     runs it, with the test patch from ``tests/config.json`` (``test.patch``) and, where the gold
     patch changes a manifest (package.json, composer.json, Cargo.toml, pom.xml, build.gradle*,
     go.mod), those manifest sections of the gold patch only (``deps.patch``: whole manifest
     sections, so a section can also name a file the gold patch adds, as axios-5316's ``browser``
     mapping does; never a code file). Its exit status is not used (the base fails its FAIL_TO_PASS tests). It
     runs twice, each time in a fresh copy: with the test patch, then without it, since a test patch
     that needs the gold code to compile stops the first pass before the tests run (gson-2024's
     surefire JUnit provider is resolved only by the second pass).
   - ``cargo``: the grading uses cargo and nothing above. ``cargo fetch`` for the host target, in a
     copy without ``target/``, with the test patch and any ``deps.patch``.
   - ``gomod``: the grading runs ``go test`` (or build, run, vet) and nothing above. ``go mod
     download`` in a copy, with the test patch and any ``deps.patch``: the module cache gets every
     module the main module's go.mod needs, no build output. caddy-4943's image lacks modules its
     base commit's go.mod requires (cel-go v0.12.4, smallstep/certificates v0.21.0, ...): offline
     reward 0 (proxy.golang.org lookups), with network 1.

   **Integrity:** no build output of the gold tree enters the image (the gold code is never applied),
   and the project's own artifacts in ``~/.m2`` (its groupId, from ``/testbed/pom.xml``) equal the base
   image's: they are saved before the warm-up, put back after it (a pre-test ``mvn install`` replaces
   them in ``~/.m2``) and compared by sha256 manifest; any difference fails the build, and so does a
   root pom whose groupId cannot be read (``POM_GROUP_AWK``).

   **Lucene's Gradle wrapper jar** (``gradle`` plans): Lucene's ``gradlew`` downloads
   ``gradle/wrapper/gradle-wrapper.jar`` from raw.githubusercontent.com whenever the file is missing
   (its version and sha256 are tracked next to it; the jar itself is git-ignored and absent from the
   images), into the repository, not into a cache. The warm-up's own ``gradlew`` run fetches it into the
   copy; the step then puts that file at the same git-ignored path in ``/testbed``, only where
   ``/testbed`` names its sha256 and lacks the jar, and only when the file's sha256 equals the tracked
   one, the path is git-ignored and ``git status`` of ``/testbed`` (tracked and untracked, read without
   index refresh) is byte-equal before and after; anything else fails the build. This is the one write
   to ``/testbed``: an ignored file, so the agent's diff and its application are unchanged (the 9
   Lucene tasks grade 0 offline without it, 1 with it, and with network they contact only
   raw.githubusercontent.com:443).
3. **Offline tool settings** (``OFFLINE_SETTINGS``), per tool, only on a task whose grading uses the
   tool and only where the tool was measured to need one.

A test.sh, eval script or patch in a form this module does not know is refused (``WarmupRefused``, a
``ValueError``) for review, as Pro V2's ``PrefetchRefused``.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # the Overlay class lives in the package's __init__, which may import this module
    from chutes_sandboxes_builder.recipes import Overlay

SET_ID = "swebench-multilingual"
RECIPE_ID = "grader_ready.swebench_multilingual"
RECIPE_VERSION = 1
CONTEXT_TARGET = "/opt/chutes/prefetch"
EVAL_FILE = "eval.sh"
TEST_PATCH_FILE = "test.patch"
DEPS_PATCH_FILE = "deps.patch"
M2_REPOSITORY = "/root/.m2/repository"

# test.sh's parser block (adapters/swebench_multilingual utils.py get_test_script), byte for byte.
PARSER_DEPS = ("swebench==4.1.0", "datasets==2.16.1")
PARSER_HEADER = (
    "# /// script",
    '# requires-python = ">=3.11"',
    "# dependencies = [" + ", ".join(f'"{dep}"' for dep in PARSER_DEPS) + "]",
    "# ///",
)
# What parser.py imports from swebench (test.sh), so the build fails when they do not import.
PARSER_IMPORTS = (
    "from swebench.harness.test_spec.test_spec import make_test_spec",
    "from swebench.harness.constants import ResolvedStatus, EvalType, FAIL_ONLY_REPOS",
    "from swebench.harness.grading import get_logs_eval, get_eval_tests_report, "
    "get_resolution_status",
)

_HEREDOC_MARKER = "EOF_114329324912"
_TEST_PATCH_LINE = f"git apply --verbose --reject - <<'{_HEREDOC_MARKER}'"
_PROLOGUE = (
    "#!/bin/bash",
    "set -uxo pipefail",
    "cd /testbed",
    "git config --global --add safe.directory /testbed",
    "cd /testbed",
)
_EVAL_START = "set +x"
_EVAL_END = "exec 1>&3 2>&4"
_HEREDOC = re.compile(r"<<-?\s*'?([A-Za-z_][A-Za-z0-9_]*)'?\s*$")
_CD = re.compile(r"cd\s+(\S+)")

# Gold-patch manifests whose sections make ``deps.patch``, by file name.
MANIFEST_NAMES = frozenset(
    {
        "package.json",
        "composer.json",
        "Cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "go.mod",
    }
)
# The tool that installs a manifest's dependencies at grading, by manifest name.
_MANIFEST_TOOLS = {
    "package.json": ("npm", "yarn", "pnpm"),
    "composer.json": ("composer",),
    "Cargo.toml": ("cargo",),
    "pom.xml": ("maven",),
    "build.gradle": ("gradle",),
    "build.gradle.kts": ("gradle",),
    "go.mod": ("go",),
}

# Tools in the eval's command lines (heredoc bodies excluded). Maven and Gradle resolve test-time
# plugins, providers and distributions lazily; ``_FETCH_PATTERNS`` are dependency-install lines.
_TOOL_PATTERNS = {
    "maven": re.compile(r"(?<![\w./-])(?:mvn|mvnd|\./mvnw)(?=\s|$)"),
    "gradle": re.compile(r"(?<![\w./-])(?:\./gradlew|gradle)(?=\s|$)"),
    "cargo": re.compile(r"(?<![\w./-])cargo(?=\s)"),
    "go": re.compile(r"(?<![\w./-])go\s+(?:test|build|run|vet)(?=\s|$)"),
}
_FETCH_PATTERNS = {
    "npm": re.compile(r"(?<![\w./-])npm\s+(?:install|ci|i)(?=\s|$)"),
    "yarn": re.compile(r"(?<![\w./-])yarn(?:\s+(?:install|add)(?=\s|$)|\s*$)"),
    "pnpm": re.compile(r"(?<![\w./-])pnpm\s+(?:install|i|add)(?=\s|$)"),
    "composer": re.compile(r"(?<![\w./-])composer\s+(?:install|update|require)(?=\s|$)"),
    "go": re.compile(r"(?<![\w./-])go\s+(?:mod\s+download|get)(?=\s|$)"),
    "bundle": re.compile(r"(?<![\w./-])bundle\s+(?:install|update)(?=\s|$)"),
}

# Per tool, the image's offline setting as Dockerfile lines (module docstring, item 3): set on a task
# whose grading uses the tool, where the tool was measured to try the network
# before it uses its cache. composer: carbon-2813's offline `composer update; composer install` took
# 147 s without the setting (a networked attempt, then packagist from the cache) and 2.4 s with it,
# the same 37 package operations and reward 1 both ways. Maven, Gradle, cargo and npm failed fast
# offline and graded from their caches; they have no entry.
OFFLINE_SETTINGS: dict[str, str] = {"composer": "ENV COMPOSER_DISABLE_NETWORK=1\n"}
CARGO_FETCH = "cargo fetch --target \"$(rustc -vV | sed -n 's/^host: //p')\""
GO_DOWNLOAD = "go mod download"
WARMUP_TIMEOUT_SEC = 3000  # the tasks' verifier timeout


class WarmupRefused(ValueError):
    """A task file in a form this recipe does not know (for review)."""


@dataclass(frozen=True)
class Plan:
    """What the grader image of one task holds beyond the base (module docstring)."""

    parser_path: str = "/parser.py"  # where test.sh writes parser.py (uv's script path)
    tools: tuple[str, ...] = ()  # the tools the eval uses (``_TOOL_PATTERNS``, ``_FETCH_PATTERNS``)
    warmup: str = "none"  # "none", "eval", "cargo" or "gomod"
    deps_files: tuple[str, ...] = ()  # the gold patch's manifests in deps.patch

    @property
    def context_names(self) -> tuple[str, ...]:
        """The bind-mounted context's file names, sorted."""
        if self.warmup == "none":
            return ()
        names = [EVAL_FILE, TEST_PATCH_FILE]
        if self.deps_files:
            names.append(DEPS_PATCH_FILE)
        return tuple(sorted(names))

    @property
    def offline(self) -> tuple[str, ...]:
        """The tools whose offline setting the image carries."""
        return tuple(tool for tool in self.tools if tool in OFFLINE_SETTINGS)


@dataclass(frozen=True)
class _Eval:
    lines: tuple[str, ...]  # the eval script's lines after the prologue
    patch_at: int  # index (in ``lines``) of the test-patch heredoc's first line
    patch_end: int  # index of its terminator
    commands: tuple[str, ...]  # command lines outside heredoc bodies
    final_dir: str  # the working directory at the eval's end


def _eval_section(test_sh: str) -> tuple[list[str], list[str]]:
    lines = test_sh.split("\n")
    if lines.count(_EVAL_START) != 1:
        raise WarmupRefused("test.sh: not exactly one `set +x` before the eval script")
    start = lines.index(_EVAL_START) + 1
    try:
        end = lines.index(_EVAL_END, start)
    except ValueError:
        raise WarmupRefused("test.sh: the eval script has no end") from None
    return lines[start:end], lines[end:]


def _parse_eval(body: list[str], test_patch: str) -> _Eval:
    if tuple(body[: len(_PROLOGUE)]) != _PROLOGUE:
        raise WarmupRefused("test.sh: unknown eval prologue")
    lines = tuple(body[len(_PROLOGUE) :])
    commands: list[str] = []
    patch_at = patch_end = -1
    cwd = "/testbed"
    index = 0
    while index < len(lines):
        line = lines[index]
        heredoc = _HEREDOC.search(line)
        if line.strip().startswith("#") or not line.strip():
            index += 1
            continue
        commands.append(line)
        if "/testbed" in line:
            raise WarmupRefused(f"eval line names /testbed: {line[:120]!r}")
        cd = _CD.fullmatch(line.strip())
        if cd:
            cwd = posixpath.normpath(posixpath.join(cwd, cd.group(1)))
        if heredoc is None:
            index += 1
            continue
        try:
            close = lines.index(heredoc.group(1), index + 1)
        except ValueError:
            raise WarmupRefused(f"unterminated heredoc {heredoc.group(1)!r}") from None
        if line == _TEST_PATCH_LINE:
            if patch_at >= 0:
                raise WarmupRefused("more than one test-patch heredoc")
            # SWE-bench writes the patch, which ends in a newline, and then a newline before the
            # terminator: the heredoc's lines joined are the patch itself.
            if "\n".join(lines[index + 1 : close]) != test_patch:
                raise WarmupRefused("the test-patch heredoc differs from config.json's test_patch")
            patch_at, patch_end = index, close
        elif heredoc.group(1) == _HEREDOC_MARKER:
            raise WarmupRefused(f"unknown use of the test-patch marker: {line[:120]!r}")
        index = close + 1
    if patch_at < 0:
        raise WarmupRefused("no test-patch heredoc")
    return _Eval(lines, patch_at, patch_end, tuple(commands), cwd)


def _parser_path(tail: list[str], final_dir: str) -> str:
    """test.sh writes parser.py after a ``cd ..`` from the eval's last directory."""
    try:
        at = tail.index("cat > parser.py <<EOF")
    except ValueError:
        raise WarmupRefused("test.sh: no parser.py block") from None
    if tuple(tail[at + 1 : at + 1 + len(PARSER_HEADER)]) != PARSER_HEADER:
        raise WarmupRefused("test.sh: parser.py's metadata differs from this recipe's")
    moves = [line for line in tail[:at] if line.startswith("cd ")]
    if moves != ["cd .."]:
        raise WarmupRefused("test.sh: unknown directory change before parser.py")
    if '    uv run parser.py | tee -a "$LOG_FILE"' not in tail:
        raise WarmupRefused("test.sh: no `uv run parser.py` line")
    return posixpath.join(posixpath.dirname(final_dir), "parser.py")


def _sections(patch: str) -> list[str]:
    return [part for part in re.split(r"(?m)^(?=diff --git )", patch) if part]


def deps_patch(gold_patch: str) -> tuple[str, tuple[str, ...]]:
    """The gold patch's manifest sections (``MANIFEST_NAMES``) and their paths; ("", ()) when it
    changes none. A manifest that is created, deleted, renamed or binary is refused."""
    kept: list[str] = []
    paths: list[str] = []
    for section in _sections(gold_patch):
        header = re.match(r"diff --git a/(\S+) b/(\S+)\n", section)
        if header is None:
            continue
        path = header.group(2)
        if posixpath.basename(path) not in MANIFEST_NAMES:
            continue
        meta = section.split("\n@@", 1)[0]
        if header.group(1) != path or re.search(
            r"^(?:new file|deleted file|rename |copy |similarity|Binary files|GIT binary)",
            meta,
            re.M,
        ):
            raise WarmupRefused(f"gold patch: manifest {path} is not a plain modification")
        kept.append(section if section.endswith("\n") else section + "\n")
        paths.append(path)
    return "".join(kept), tuple(paths)


def _task_files(task_dir: Path) -> tuple[str, dict[str, object]]:
    try:
        # bytes, then text: a test patch keeps its carriage returns (gson-2479, jekyll-8771)
        test_sh = (task_dir / "tests" / "test.sh").read_bytes().decode("utf-8")
        config = json.loads((task_dir / "tests" / "config.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise WarmupRefused(f"task files unreadable: {type(exc).__name__}") from None
    if not isinstance(config, dict):
        raise WarmupRefused("tests/config.json is not an object")
    for key in ("test_patch", "patch"):
        if not isinstance(config.get(key), str) or not config[key]:
            raise WarmupRefused(f"tests/config.json has no {key}")
    return test_sh, config


def warmup_plan(task_dir: Path) -> Plan:
    """The grader plan of the task at ``task_dir``, from its tests/test.sh and tests/config.json
    only (module docstring)."""
    test_sh, config = _task_files(task_dir)
    body, tail = _eval_section(test_sh)
    parsed = _parse_eval(body, str(config["test_patch"]))
    parser_path = _parser_path(tail, parsed.final_dir)
    tools = [
        tool
        for tool, pattern in _TOOL_PATTERNS.items()
        if any(pattern.search(line) for line in parsed.commands)
    ]
    fetches = [
        tool
        for tool, pattern in _FETCH_PATTERNS.items()
        if any(pattern.search(line) for line in parsed.commands)
    ]
    tools += [tool for tool in fetches if tool not in tools]
    _, deps_files = deps_patch(str(config["patch"]))
    for path in deps_files:
        wanted = _MANIFEST_TOOLS[posixpath.basename(path)]
        if not any(tool in tools for tool in wanted):
            raise WarmupRefused(
                f"gold patch changes {path}, but the grading runs no {'/'.join(wanted)}"
            )
    if "maven" in tools or "gradle" in tools or fetches:
        warmup = "eval"
    elif "cargo" in tools:
        warmup = "cargo"
    elif "go" in tools:
        warmup = "gomod"
    elif deps_files:  # pragma: no cover - every manifest names a tool checked above
        raise WarmupRefused("a gold manifest change with no warm-up")
    else:
        warmup = "none"
    return Plan(parser_path, tuple(tools), warmup, deps_files)


def eval_script(task_dir: Path, plan: Plan) -> str:
    """The warm-up's script (``eval.sh``), run in the copy ``$W`` with the context at ``$C``: the
    eval script's lines up to its test patch, the test patch from the context (for ``eval`` only
    when ``CHUTES_TEST_PATCH`` is 1) and, after it, ``deps.patch`` when the plan has one; then, for
    ``eval``, the rest of the eval script as test.sh runs it, for ``cargo``, ``cargo fetch`` for
    the host target, and for ``gomod``, ``go mod download`` (their status is the script's)."""
    test_sh, config = _task_files(task_dir)
    body, _ = _eval_section(test_sh)
    parsed = _parse_eval(body, str(config["test_patch"]))
    test_patch = f'git apply --verbose --reject "$C/{TEST_PATCH_FILE}"'
    if plan.warmup == "eval":
        # the step's two passes: with the test patch (CHUTES_TEST_PATCH=1) and without it
        apply = [f'if [ "$CHUTES_TEST_PATCH" = 1 ]; then {test_patch}; fi']
        rest = list(parsed.lines[parsed.patch_end + 1 :])
    elif plan.warmup in ("cargo", "gomod"):
        apply = [test_patch]
        rest = [CARGO_FETCH if plan.warmup == "cargo" else GO_DOWNLOAD]
    else:
        raise ValueError("a plan without a warm-up has no eval script")
    if plan.deps_files:
        apply.append(f'git apply --verbose "$C/{DEPS_PATCH_FILE}"')
    lines = [*_PROLOGUE[:2], 'cd "$W"', *parsed.lines[: parsed.patch_at], *apply, *rest]
    return "\n".join(lines) + "\n"


def context_files(task_dir: Path, plan: Plan) -> tuple[tuple[str, bytes], ...]:
    """The grader build's bind-mounted context for ``plan``, by name (sorted); empty without a
    warm-up."""
    if plan.warmup == "none":
        return ()
    _, config = _task_files(task_dir)
    files = {
        TEST_PATCH_FILE: str(config["test_patch"]).encode(),
        EVAL_FILE: eval_script(task_dir, plan).encode(),
    }
    if plan.deps_files:
        patch, paths = deps_patch(str(config["patch"]))
        if paths != plan.deps_files:
            raise WarmupRefused("the gold manifests differ from the plan's")
        files[DEPS_PATCH_FILE] = patch.encode()
    return tuple(sorted(files.items()))


def _quote(text: str) -> str:
    if "'" in text or "\n" in text:
        raise ValueError("a recipe line is one line without a single quote")
    return f"'{text}'"


def _parser_step() -> str:
    script = (*PARSER_HEADER, *PARSER_IMPORTS, 'print("chutes: parser environment ready")')
    return (
        "RUN set -eux; export PATH=/root/.local/bin:$PATH; command -v uv; "
        f"printf '%s\\n' {' '.join(_quote(line) for line in script)} > /parser.py; "
        "cd /; uv run parser.py; rm -f /parser.py\n"
    )


# The warm-up step's shell, joined with "; " (module docstring, item 2). ``$C`` is the bind-mounted
# context, ``$W`` the throwaway copy, ``$S`` the step's own state (removed at the end).
_STATE = (
    "set -eux",
    f"C={CONTEXT_TARGET}",
    'S="$(mktemp -d /tmp/chutes-warmup-state.XXXXXX)"',
    'ls -A /tmp | sort > "$S/tmp.before"',
    'W="$(mktemp -d /tmp/chutes-warmup.XXXXXX)"',
)
# The project's groupId: the root pom's own ``project/groupId``, else ``project/parent/groupId``.
# The awk program reads the pom by element depth (comments removed first), so a ``<modules>`` or
# ``<parent>`` block before the project's own groupId (javaparser) does not hide it. The text of
# ``POM_GROUP_AWK`` goes into a single-quoted shell word (no single quote in it).
POM_GROUP_AWK = (
    r'BEGIN{RS="\001"} {s=$0; '
    r'while((i=index(s,"<!--"))>0){j=index(substr(s,i+4),"-->"); '
    r"if(!j){s=substr(s,1,i-1); break} s=substr(s,1,i-1) substr(s,i+j+6)} "
    r'n=split(s,p,"<"); d=0; own=""; par=""; top=""; '
    r'for(k=2;k<=n;k++){split(p[k],a,">"); t=a[1]; '
    r"if(t~/^[?!]/) continue; "
    r"if(t~/^\//){d--; continue} "
    r'm=t; sub(/[ \t\r\n\/].*/,"",m); '
    r"if(d==1) top=m; "
    r'if(d==1 && m=="groupId" && own=="") own=a[2]; '
    r'if(d==2 && top=="parent" && m=="groupId" && par=="") par=a[2]; '
    r"if(t!~/\/$/) d++} "
    r'g=(own!="")?own:par; gsub(/[ \t\r\n]/,"",g); print g}'
)
# ... as a path under ~/.m2/repository; a root pom whose groupId is not found fails the build.
_M2_SAVE = (
    f"M={M2_REPOSITORY}",
    "G=",
    "if [ -f /testbed/pom.xml ]; then "
    f"G=\"$(awk '{POM_GROUP_AWK}' /testbed/pom.xml | tr . /)\"; "
    '[ -n "$G" ] || { echo "chutes: no groupId in /testbed/pom.xml" >&2; exit 1; }; fi',
    'echo "chutes: project group in ~/.m2: ${G:-none}"',
    'if [ -n "$G" ] && [ -d "$M/$G" ]; then tar -C "$M" -cf "$S/group.tar" "$G"; fi',
    'if [ -n "$G" ] && [ -d "$M/$G" ]; then (cd "$M" && find "$G" -type f -print0 | sort -z '
    '| xargs -0r sha256sum) > "$S/group.before"; else : > "$S/group.before"; fi',
)
_M2_CHECK = (
    'if [ -n "$G" ]; then rm -rf "${M:?}/$G"; fi',
    'if [ -s "$S/group.tar" ]; then tar -C "$M" -xf "$S/group.tar"; fi',
    'if [ -n "$G" ] && [ -d "$M/$G" ]; then (cd "$M" && find "$G" -type f -print0 | sort -z '
    '| xargs -0r sha256sum) > "$S/group.after"; else : > "$S/group.after"; fi',
    'cmp "$S/group.before" "$S/group.after" || { echo "chutes: the project\'s ~/.m2 artifacts '
    "differ from the base image's\" >&2; exit 1; }",
)
# Lucene's git-ignored Gradle wrapper jar from the warm-up's copy (module docstring, item 2).
WRAPPER_JAR = "gradle/wrapper/gradle-wrapper.jar"
_GIT_STATUS = "git -C /testbed --no-optional-locks status --porcelain --untracked-files=all"
_WRAPPER = (
    f"J={WRAPPER_JAR}",
    'if [ -f "/testbed/$J.sha256" ] && [ ! -e "/testbed/$J" ]; then '
    'git -C /testbed check-ignore -q "$J" '
    '|| { echo "chutes: $J is not git-ignored" >&2; exit 1; }; '
    f'{_GIT_STATUS} > "$S/status.before"; '
    'echo "$(cat "/testbed/$J.sha256")  $W/$J" | sha256sum -c - '
    '|| { echo "chutes: the warm-up left no $J with the tracked sha256" >&2; exit 1; }; '
    'cp "$W/$J" "/testbed/$J"; '
    f'{_GIT_STATUS} > "$S/status.after"; '
    'cmp "$S/status.before" "$S/status.after" '
    '|| { echo "chutes: /testbed\'s git status changed" >&2; exit 1; }; fi',
)
_STOP_DAEMONS = (
    "if command -v mvnd >/dev/null; then mvnd --stop || true; fi",
    'if [ -x "$W/gradlew" ]; then (cd "$W" && ./gradlew --stop) || true; fi',
)
_CLEAN = (
    "cd /",
    'rm -rf "$W"',
    'ls -A /tmp | sort | comm -13 "$S/tmp.before" - | grep -v -x "$(basename "$S")" '
    '| while read -r entry; do rm -rf "/tmp/$entry"; done',
    'rm -rf "$S"',
)


def _warmup_step(plan: Plan) -> str:
    if plan.warmup == "eval":
        # Two passes, each in a fresh copy: with the test patch, then without it. A test patch that
        # does not compile without the gold code stops the first pass before the tests run, so
        # what the test run resolves (Maven's surefire providers) is fetched by the second.
        passes = (
            'for P in 1 0; do rm -rf "$W"; mkdir "$W"; cp -a /testbed/. "$W/"; '
            f'W="$W" C="$C" CHUTES_TEST_PATCH="$P" timeout {WARMUP_TIMEOUT_SEC} bash "$C/{EVAL_FILE}" '
            '|| echo "chutes: the warm-up eval (test patch $P) exited $?"; '
            + "; ".join(_STOP_DAEMONS)
            + "; done"
        )
        wrapper = _WRAPPER if "gradle" in plan.tools else ()
        steps = (*_STATE, *_M2_SAVE, passes, *_M2_CHECK, *wrapper, *_CLEAN)
    elif plan.warmup == "cargo":
        steps = (
            *_STATE,
            '(cd /testbed && tar -cf - --exclude=./target .) | tar -xf - -C "$W"',
            f'W="$W" C="$C" timeout {WARMUP_TIMEOUT_SEC} bash "$C/{EVAL_FILE}"',
            *_CLEAN,
        )
    elif plan.warmup == "gomod":
        steps = (
            *_STATE,
            'cp -a /testbed/. "$W/"',
            f'W="$W" C="$C" timeout {WARMUP_TIMEOUT_SEC} bash "$C/{EVAL_FILE}"',
            *_CLEAN,
        )
    else:
        raise ValueError(f"no warm-up step for {plan.warmup!r}")
    return f"RUN --mount=type=bind,target={CONTEXT_TARGET} " + "; ".join(steps) + "\n"


def grader_steps(plan: Plan) -> str:
    """The grader overlay's lines after ``FROM`` (module docstring)."""
    if plan.warmup not in ("none", "eval", "cargo", "gomod"):
        raise ValueError(f"unknown warm-up {plan.warmup!r}")
    body = _parser_step()
    if plan.warmup != "none":
        body += _warmup_step(plan)
    body += "".join(OFFLINE_SETTINGS[tool] for tool in plan.offline)
    return body + "ENV UV_OFFLINE=1\n"


def grader_ready(base_ref: str, plan: Plan, context: tuple[tuple[str, bytes], ...] = ()) -> Overlay:
    """``grader_ready.swebench_multilingual`` version 1: FROM the task's base digest, the parser's
    environment, the plan's warm-up with ``context`` (``context_files``) bind-mounted, and the
    offline settings."""
    from chutes_sandboxes_builder.recipes import Overlay

    if "@sha256:" not in base_ref:
        raise ValueError("overlays build FROM a base digest")
    names = tuple(sorted(name for name, _ in context))
    if names != plan.context_names:
        raise ValueError(
            f"the {SET_ID} warm-up needs context {list(plan.context_names)}, got {list(names)}"
        )
    return Overlay(
        RECIPE_ID,
        RECIPE_VERSION,
        f"FROM {base_ref}\n" + grader_steps(plan),
        context=tuple(sorted(context)),
    )
