#!/bin/bash
# agent_ready sanitize step for one swebench-verified task image (run as root at build time):
#   swebench_sanitize.sh <base_commit> <distribution name> [<import name>]
# The agent image keeps no git history after the task's base commit and no copy of the task's
# own package outside /testbed.
#
# 1. Git, as SWE-bench 4.1.0's repository script (make_repo_script_list_py) does after its reset:
#    the tags whose commit is newer than the base commit are deleted, every other ref outside the
#    checked-out branch and the kept tags is deleted (remote-tracking refs, stash, other branches),
#    ORIG_HEAD/FETCH_HEAD/MERGE_HEAD are removed, the reflogs expire and
#    `git gc --prune=now --aggressive` drops what is no longer reachable. The worktree and the
#    index are not touched.
# 2. Check over the whole object database (`git cat-file --batch-all-objects`), stronger than
#    4.1.0's `git log --all --since` check: no commit object newer than the base commit except
#    the image's own setup commit; the base commit and HEAD are unchanged. HEAD is the base, or
#    the setup commit the environment build makes on it (`git commit --allow-empty -am`): its only
#    parent is the base, it adds and deletes no file, and it changes file content only in the
#    root packaging files the build's install steps edit (setup.py, setup.cfg, pyproject.toml,
#    tox.ini); mode changes anywhere are its own. Any other HEAD is refused with its
#    `%H %ae %an %s` and the paths it changes. The SANITIZE line names the packaging files whose
#    content the setup commit changes (`setup_content`).
# 3. The package, over the whole filesystem but /testbed, /proc, /sys, /dev and /run: every
#    installed copy of <distribution> (a *.dist-info, *.egg-info directory or file, or *.egg
#    whose Name normalises to it) that is not the testbed environment's own install of /testbed is
#    removed with what it owns; a copy vendored inside another package (``*/_vendor/<import
#    name>``, e.g. pip's requests) is removed too; conda's package cache is cleaned
#    (`conda clean --all --yes`, before the removal) and pip's and uv's caches are removed. When
#    conda no longer runs once the copies are removed (its base environment imports the package,
#    as conda imports requests), the image's `conda activate testbed` line in /root/.bashrc is
#    replaced by a static activation: the environment changes that line made, captured from the
#    real activation before the removal (`conda_static_activation` in the SANITIZE line); any
#    other way conda breaks stops the step.
# 4. Check: pip still runs (version, list, show, freeze, check) wherever its vendored copy was
#    removed (pip's install command needs its network modules and fails there: the agent sandbox
#    is offline), except where pip no longer starts only because that vendored copy is gone (a pip
#    that imports it at start-up, such as pip 24.0 and its requests): that pip is recorded
#    non-functional (`pip_nonfunctional`) and any other pip failure stops the step; the testbed
#    environment still activates and imports the package from /testbed.
# Prints one line `SANITIZE <json>` (counts, removed paths, vendored copies, non-functional pips)
# for the build record.
# Exit 0, or 1 with the failing check on stderr.
set -euo pipefail
BASE=${1:?base commit}; DIST=${2:?distribution}
TESTBED=${SANITIZE_TESTBED:-/testbed}
CONDA=${SANITIZE_CONDA:-/opt/miniconda3}
SCAN_ROOTS=${SANITIZE_SCAN_ROOTS:-/}
CACHES=${SANITIZE_CACHES:-/root/.cache/pip /root/.cache/uv}
PY=${SANITIZE_PY:-$CONDA/bin/python}
cd "$TESTBED"
git cat-file -e "$BASE^{commit}"
HEAD_BEFORE=$(git rev-parse HEAD)
TREE_BEFORE=$(git rev-parse HEAD^{tree})
BRANCH=$(git symbolic-ref -q HEAD || true)
BASE_TS=$(git show -s --format=%ct "$BASE")
SETUP=""; SETUP_CONTENT=""
if [ "$HEAD_BEFORE" != "$(git rev-parse "$BASE")" ]; then
  HEAD_ID=$(git show -s --format='%H %ae %an %s' HEAD)
  [ "$(git show -s --format='%P' HEAD)" = "$(git rev-parse "$BASE")" ] \
    || { echo "HEAD is neither the base nor a setup commit on it: $HEAD_ID" >&2; exit 1; }
  # The environment build's setup commit: no file added or deleted, content changed only in the
  # root packaging files its install steps edit, mode changes anywhere (raw: ":old new a b S\tpath").
  RAW=$(git diff --raw --no-renames --no-abbrev "$BASE" HEAD)
  OTHER=$(printf '%s\n' "$RAW" | awk -F'\t' 'NF >= 2 { split($1, m, " ");
    if (m[5] == "M" && m[3] == m[4]) next;
    if (m[5] == "M" && ($2 == "setup.py" || $2 == "setup.cfg" || $2 == "pyproject.toml" || $2 == "tox.ini")) next;
    print m[5] ":" $2 }')
  [ -z "$OTHER" ] || {
    echo "HEAD is not a setup commit on the base: $HEAD_ID; it changes $(printf '%s\n' "$OTHER" | head -5 | tr '\n' ' ')" >&2
    exit 1
  }
  SETUP=$HEAD_BEFORE
  SETUP_CONTENT=$(printf '%s\n' "$RAW" | awk -F'\t' 'NF >= 2 { split($1, m, " "); if (m[3] != m[4]) print $2 }')
fi
setup_content=$("$PY" -c 'import json,sys; print(json.dumps([l for l in sys.stdin.read().splitlines() if l]))' <<<"$SETUP_CONTENT")
tags_deleted=0; refs_deleted=0
while read -r ref; do
  [ -n "$ref" ] || continue
  case "$ref" in
    refs/tags/*)
      ts=$(git log -1 --format=%ct "$ref^{commit}" 2>/dev/null || echo 9999999999)
      if [ "$ts" -gt "$BASE_TS" ]; then git update-ref -d "$ref"; tags_deleted=$((tags_deleted+1)); fi ;;
    "$BRANCH") ;;
    *) git update-ref -d "$ref"; refs_deleted=$((refs_deleted+1)) ;;
  esac
done < <(git for-each-ref --format='%(refname)')
git remote | while read -r r; do git remote remove "$r"; done
rm -f .git/ORIG_HEAD .git/FETCH_HEAD .git/MERGE_HEAD .git/CHERRY_PICK_HEAD
git reflog expire --expire=now --all
git gc --prune=now --aggressive --quiet
# Check 2: every commit object in the database.
newer=$(git cat-file --batch-all-objects --batch-check='%(objecttype) %(objectname)' \
  | awk '$1=="commit"{print $2}' \
  | while read -r c; do t=$(git show -s --format=%ct "$c"); [ "$t" -gt "$BASE_TS" ] && echo "$c"; done || true)
for c in $newer; do
  [ "$c" = "$SETUP" ] || { echo "a commit newer than the base remains: $c" >&2; exit 1; }
done
[ "$(git rev-parse HEAD)" = "$HEAD_BEFORE" ] && [ "$(git rev-parse HEAD^{tree})" = "$TREE_BEFORE" ] \
  || { echo "HEAD changed" >&2; exit 1; }
[ "$(git log --all --oneline --since="@$((BASE_TS+1))" | wc -l)" -le "$([ -n "$SETUP" ] && echo 1 || echo 0)" ] \
  || { echo "git log --all shows commits after the base" >&2; exit 1; }
commits=$(git rev-list --all | wc -l)
# Step 3: the testbed activation as /root/.bashrc's line makes it, captured while conda still
# runs (the variables it changes; PATH as the prefix it adds), for a static activation if the
# removal below leaves conda unable to run.
BASHRC=${SANITIZE_BASHRC:-/root/.bashrc}
ACTIVATE_LINE="source $CONDA/etc/profile.d/conda.sh && conda activate testbed"
STATIC=""
if [ -x "$CONDA/bin/conda" ] && [ -f "$CONDA/etc/profile.d/conda.sh" ] && [ -d "$CONDA/envs/testbed" ]; then
  STATIC=$("$PY" - "$ACTIVATE_LINE" <<'PYEOF'
import shlex, subprocess, sys
def env_after(command):
    out = subprocess.run(["bash", "-c", command + " && env -0"], capture_output=True, check=True)
    return dict(i.split("=", 1) for i in out.stdout.decode().split("\0") if "=" in i)
before, after = env_after("true"), env_after(sys.argv[1])
lines = []
for key in sorted(after):
    value = after[key]
    if key in ("_", "SHLVL", "PWD", "OLDPWD") or before.get(key) == value:
        continue
    if key == "PATH" and before.get("PATH") and value.endswith(":" + before["PATH"]):
        lines.append("export PATH=" + shlex.quote(value[: -len(before["PATH"])]) + '"$PATH"')
    else:
        lines.append("export " + key + "=" + shlex.quote(value))
lines += ["unset " + key for key in sorted(before) if key not in after and key != "_"]
print("\n".join(lines))
PYEOF
) || STATIC=""
fi
if [ -x "$CONDA/bin/conda" ]; then "$CONDA/bin/conda" clean --all --yes >/dev/null; fi
# The copies of the package.
report=$("$PY" - "$DIST" "$TESTBED" "${3:-}" $SCAN_ROOTS <<'PYEOF'
import json, os, re, shutil, sys
dist, testbed, module, roots = sys.argv[1], os.path.realpath(sys.argv[2]), sys.argv[3], sys.argv[4:]
norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()
want = norm(dist)
mod = module or want.replace("-", "_")
SKIP = ("/proc", "/sys", "/dev", "/run")
removed, kept, vendored, pythons = [], [], [], set()
def meta_text(path):
    for f in (os.path.join(path, "METADATA"), os.path.join(path, "PKG-INFO"),
              os.path.join(path, "EGG-INFO", "PKG-INFO"), path):
        if os.path.isfile(f):
            try:
                return open(f, encoding="utf-8", errors="replace").read()
            except OSError:
                return ""
    return ""
def meta(path):
    text = meta_text(path)
    n = re.search(r"^Name:\s*(.+)$", text, re.M); v = re.search(r"^Version:\s*(.+)$", text, re.M)
    return (n.group(1).strip() if n else None), (v.group(1).strip() if v else None)
def editable_of_testbed(info):
    # direct_url.json (PEP 610) or an egg-info inside /testbed: the testbed's own install
    real = os.path.realpath(info)
    if real.startswith(testbed + os.sep):
        return True
    try:
        du = json.load(open(os.path.join(info, "direct_url.json")))
        url = du.get("url", "")
        return url.startswith("file://") and os.path.realpath(url[7:]) == testbed
    except (OSError, ValueError):
        return False
def owned_files(info):
    """What the installed copy owns: each RECORD path's top-level entry in its site-packages (a
    package directory is removed whole, __pycache__ included), RECORD paths outside it (scripts)
    one by one, top_level.txt's names, and the import name beside a distutils egg-info file."""
    site = os.path.dirname(info)
    rec = os.path.join(info, "RECORD")
    if os.path.isfile(rec):
        for line in open(rec, encoding="utf-8", errors="replace"):
            p = line.rsplit(",", 2)[0]
            if not p:
                continue
            if p.startswith(".."):
                yield os.path.normpath(os.path.join(site, p))
            else:
                first = p.split("/", 1)[0]
                if first != os.path.basename(info):
                    yield os.path.join(site, first)
    top = os.path.join(info, "top_level.txt")
    if os.path.isfile(top):
        for t in open(top).read().split():
            yield os.path.join(site, t)
    if os.path.isfile(info):
        yield os.path.join(site, mod)
        yield os.path.join(site, mod + ".py")
def remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path, ignore_errors=True)
    elif os.path.lexists(path):
        os.unlink(path)
def python_of(site):
    # <prefix>/lib/pythonX.Y/site-packages -> <prefix>/bin/python
    prefix = os.path.dirname(os.path.dirname(os.path.dirname(site)))
    exe = os.path.join(prefix, "bin", "python")
    return exe if os.access(exe, os.X_OK) else None
for root in roots:
    for dirpath, dirnames, filenames in os.walk(root):
        real = os.path.realpath(dirpath)
        if real.startswith(testbed) or real.startswith(SKIP):
            dirnames[:] = []
            continue
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if d.endswith((".dist-info", ".egg-info", ".egg")):
                name, version = meta(full)
                if name and norm(name) == want:
                    if editable_of_testbed(full):
                        kept.append({"path": full, "version": version, "why": "testbed install"})
                    else:
                        if not d.endswith(".egg"):
                            for f in set(owned_files(full)):
                                remove(f)
                        remove(full)
                        removed.append({"path": full, "version": version})
                    dirnames.remove(d)
            elif d == mod and os.path.basename(dirpath) == "_vendor":
                # a copy vendored inside another package (pip/_vendor/requests): a released copy
                # newer than the base commit, which the agent could read; removed
                remove(full)
                vendored.append(full)
                site = os.path.dirname(os.path.dirname(dirpath))
                exe = python_of(site)
                if exe:
                    pythons.add(exe)
                dirnames.remove(d)
        for f in filenames:
            if f.endswith(".egg-info"):
                full = os.path.join(dirpath, f)
                name, version = meta(full)
                if name and norm(name) == want and not editable_of_testbed(full):
                    for o in set(owned_files(full)):
                        remove(o)
                    remove(full)
                    removed.append({"path": full, "version": version})
print(json.dumps({"removed": removed, "kept": kept, "vendored_removed": vendored,
                  "pip_checked": sorted(pythons)}))
PYEOF
)
# conda itself may no longer run: its base environment may depend on the package (psf/requests:
# conda imports requests). Then /root/.bashrc's activation line becomes the static activation;
# without a captured activation, or without that exact line, the step stops.
conda_static=0
# (from /, so that the task's own checkout in /testbed, the working directory, cannot stand in for
# the removed copy when conda imports it)
if [ -x "$CONDA/bin/conda" ] && ! (cd / && "$PY" -c 'import conda.exceptions') >/dev/null 2>&1; then
  removed_paths=$("$PY" -c 'import json,sys; print(" ".join(c["path"] for c in json.load(sys.stdin)["removed"]))' <<<"$report")
  if [ -z "$STATIC" ] || [ "$(grep -cxF "$ACTIVATE_LINE" "$BASHRC" 2>/dev/null)" != 1 ]; then
    echo "conda no longer runs once the copies of $DIST are removed ($removed_paths): its base environment depends on them" >&2
    exit 1
  fi
  "$PY" - "$BASHRC" "$ACTIVATE_LINE" "$STATIC" <<'PYEOF'
import sys
path, line, static = sys.argv[1:4]
text = open(path).read().split("\n")
block = ["# The testbed environment, activated statically: conda no longer runs in this image."]
open(path, "w").write("\n".join(sum(([*block, static] if l == line else [l] for l in text), [])))
PYEOF
  conda_static=1
fi
for c in $CACHES; do rm -rf -- "$c"; done
# Step 4: pip still runs (version, list, show, freeze, check) in every environment whose
# vendored copy was removed (an install needs pip's network modules, which the offline agent
# sandbox cannot use anyway), from /testbed as an agent runs it. A command that fails only because
# pip can no longer import that vendored copy (the error names pip._vendor.<import name>, or in
# Python 2 the bare import name), or because pip imported the task's own checkout from /testbed
# and that broke it, makes that environment's pip non-functional: recorded with the command and
# the reason, and its remaining commands are not run. Any other failure stops the step with the
# tail of pip's error output. The testbed environment still activates and imports the package
# from /testbed.
# The vendored copy's import name, as step 3 found it (pip/_vendor/<import name>).
VENDORED=$("$PY" -c 'import json,sys; v=json.load(sys.stdin)["vendored_removed"]; print(v[0].rsplit("/",1)[1] if v else "")' <<<"$report")
# The reason a failed pip command's error output gives, or nothing for any other failure.
PIP_CLASSIFY=$(cat <<'PYEOF'
import re, sys
mod, testbed, path = sys.argv[1:4]
text = open(path, errors="replace").read()
errors = [l.strip() for l in text.splitlines() if re.match(r"^\s*[A-Za-z_.]*(Error|Exception)\b", l)]
last = errors[-1] if errors else ""
m = re.escape(mod)
forms = (
    r"ModuleNotFoundError: No module named 'pip\._vendor\.%s(\.[\w.]+)?'$" % m,
    r"ImportError: No module named '?(pip\._vendor\.)?%s(\.[\w.]+)?'?$" % m,
    r"ImportError: cannot import name '?%s'?( from 'pip\._vendor'.*)?$" % m,
)
if mod and any(re.match(f, last) for f in forms):
    print("vendored %s removed" % mod)
elif mod and ('File "%s/%s/' % (testbed.rstrip("/"), mod)) in text:
    print("pip imports the task's checkout of %s" % mod)
PYEOF
)
PIP_ERR=$(mktemp)
nonfunctional=()
for py in $("$PY" -c 'import json,sys; print(" ".join(json.load(sys.stdin)["pip_checked"]))' <<<"$report"); do
  for c in "--version" "list" "show pip" "freeze" "check"; do
    r=0
    # shellcheck disable=SC2086
    "$py" -m pip $c >/dev/null 2>"$PIP_ERR" || r=$?
    [ "$r" = 0 ] && continue
    [ "$c" = check ] && [ "$r" = 1 ] && continue
    reason=$("$PY" -c "$PIP_CLASSIFY" "$VENDORED" "$TESTBED" "$PIP_ERR")
    if [ -n "$reason" ]; then
      nonfunctional+=("$("$PY" -c 'import json,sys; print(json.dumps({"python": sys.argv[1], "command": sys.argv[2], "reason": sys.argv[3]}))' "$py" "$c" "$reason")")
      break
    fi
    echo "pip $c fails in $py ($r):" >&2
    tail -n 15 "$PIP_ERR" >&2
    exit 1
  done
done
rm -f "$PIP_ERR"
pip_nonfunctional=$("$PY" -c 'import json,sys; print(json.dumps([json.loads(a) for a in sys.argv[1:]]))' ${nonfunctional[@]+"${nonfunctional[@]}"})
if [ -z "${SANITIZE_SKIP_IMPORT:-}" ]; then
  MOD=${3:-}
  if [ -n "$MOD" ]; then
    if [ "$conda_static" = 1 ]; then
      where=$(bash -c "source $BASHRC && python -c 'import $MOD, os; print(os.path.realpath($MOD.__file__))'")
    else
      where=$(bash -c "source $CONDA/bin/activate && conda activate testbed && python -c 'import $MOD, os; print(os.path.realpath($MOD.__file__))'")
    fi
    case "$where" in "$TESTBED"/*) ;; *) echo "the testbed imports $MOD from $where" >&2; exit 1 ;; esac
  fi
fi
printf 'SANITIZE {"base":"%s","base_ts":%s,"head":"%s","setup_commit":"%s","setup_content":%s,"tags_deleted":%s,"refs_deleted":%s,"commits_reachable":%s,"package":%s,"pip_nonfunctional":%s,"conda_static_activation":%s}\n' \
  "$BASE" "$BASE_TS" "$HEAD_BEFORE" "$SETUP" "$setup_content" "$tags_deleted" "$refs_deleted" "$commits" "$report" "$pip_nonfunctional" "$conda_static"
