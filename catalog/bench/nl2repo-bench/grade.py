"""NL2Repo-Bench grading in the grader (written into every task's tests/chutes/ by
catalog/bench_nl2repo.py; Python 3.7+, standard library only).

The platform applied the agent's diff in /testbed (a link to /workspace). This script then follows
upstream's post-processor (openhands/post_processor.py at 781a1da): it deletes the submission's
packaging files (``remove_package_files``), the files that would load the submission's code into
the grading's Python or pytest processes before the hidden tests do (``remove_hook_files``:
conftest.py, sitecustomize and usercustomize modules, .pth files, pytest's own configuration files
and distribution metadata, at any depth) and its copies of the hidden paths, restores the grading
image's /workspace files from /tests/workspace (hidden paths always; any other file only where the
submission has none, as upstream's ``COPY workspace /workspace`` over the image did; so where the
image has a file of a hook name, the image's file is the one graded), runs the task's commands in
bash in /workspace with ``PYTHONPATH=/workspace`` (upstream ran them without a shell, which broke 7
tasks' commands), counts the passed test cases of the hidden test files only (the counter plugin;
upstream summed every "N passed" line of the output), and writes /logs/verifier/reward.json:
{"reward": min(passed / test_case_count, 1), "passed": n, "count": c}.

The counter (/tests/chutes/plugin/chutes_nl2repo_count.py) is imported by pytest under a per-run
random module name from a private per-run directory placed first on PYTHONPATH for pytest commands
only, so no submission file can stand in for it; it writes into another per-run random directory,
whose path it takes from the environment and removes from it at configure. The counter still runs
in the same process as the code the hidden tests import, as upstream's output parsing did.
"""

import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

TESTS = "/tests"
WORKSPACE = "/workspace"
OUT = "/logs/verifier"
# The record of the counter's files, copied from the private count directory after the commands.
COUNT_RECORD = os.path.join(OUT, "chutes-count")
PLUGIN_SOURCE = os.path.join(TESTS, "chutes", "plugin", "chutes_nl2repo_count.py")
PLUGIN_PREFIX = "chutes_nl2repo_count_"
OUTPUT_MAX = 4 * 1024 * 1024
# Names that make Python or pytest run a file's code before the hidden tests import anything:
# pytest's conftest.py and its own configuration files (``addopts = -p <module>``; pytest.ini is
# one of the packaging files), the site module's sitecustomize and usercustomize (a module, a
# package, compiled or not) and .pth files, and distribution metadata (a ``pytest11`` entry point
# in a *.dist-info or *.egg-info directory on the path is a plugin pytest loads).
HOOK_FILES = frozenset({"conftest.py", ".pytest.ini", "pytest.toml", ".pytest.toml"})
HOOK_MODULES = frozenset({"sitecustomize", "usercustomize"})
HOOK_DIR_SUFFIXES = (".dist-info", ".egg-info")


def log(handle, text):
    handle.write(text.encode("utf-8", "replace"))
    handle.flush()


def safe_parent(root, rel):
    """Make every directory above ``rel`` a real directory inside ``root`` (a submission's
    symlink or file in the way is removed), so deletes and restores stay inside the workspace."""
    current = root
    for part in rel.split("/")[:-1]:
        current = os.path.join(current, part)
        if os.path.islink(current) or (os.path.lexists(current) and not os.path.isdir(current)):
            os.unlink(current)
        if not os.path.isdir(current):
            os.mkdir(current)


def remove_package_files(root, names):
    removed = []
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath == root and ".git" in dirnames:
            dirnames.remove(".git")
        for name in filenames:
            if name in names:
                path = os.path.join(dirpath, name)
                os.unlink(path)
                removed.append(os.path.relpath(path, root))
    return sorted(removed)


def is_hook_file(name):
    return name in HOOK_FILES or name.endswith(".pth") or name.split(".", 1)[0] in HOOK_MODULES


def is_hook_dir(name):
    return name in HOOK_MODULES or name.endswith(HOOK_DIR_SUFFIXES)


def remove_hook_files(root):
    """Delete the submission's hook files and directories (``HOOK_FILES``, ``HOOK_MODULES``,
    ``*.pth``, ``HOOK_DIR_SUFFIXES``) at any depth (``.git`` excluded); a link of such a name is
    removed, never followed. Run before ``restore``: where the grading image's /workspace has a
    file at such a path, ``restore`` puts the image's file there (it is always restored), so the
    image's own conftest.py files and the like are graded, and the submission's are not."""
    removed = []
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath == root and ".git" in dirnames:
            dirnames.remove(".git")
        for name in sorted(dirnames):
            path = os.path.join(dirpath, name)
            if is_hook_dir(name) or (os.path.islink(path) and is_hook_file(name)):
                if os.path.islink(path):
                    os.unlink(path)
                else:
                    shutil.rmtree(path)
                dirnames.remove(name)
                removed.append(os.path.relpath(path, root))
        for name in filenames:
            if is_hook_file(name) or is_hook_dir(name):
                path = os.path.join(dirpath, name)
                os.unlink(path)
                removed.append(os.path.relpath(path, root))
    return sorted(removed)


def remove_paths(root, paths):
    removed = []
    for rel in paths:
        safe_parent(root, rel)
        path = os.path.join(root, rel)
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
            removed.append(rel)
        elif os.path.isdir(path):
            shutil.rmtree(path)
            removed.append(rel)
    return removed


def under(rel, paths):
    return any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in paths)


def parent_in_the_way(root, rel):
    current = root
    for part in rel.split("/")[:-1]:
        current = os.path.join(current, part)
        if os.path.islink(current) or (os.path.lexists(current) and not os.path.isdir(current)):
            return True
    return False


def restore(source, root, files, hidden):
    """Hidden paths are always restored; any other file only where the submission has none (and
    has no file or link in the way). Files get the current time (the task tree's are 0)."""
    restored, kept = [], []
    for rel in files:
        if under(rel, hidden):
            safe_parent(root, rel)
        elif parent_in_the_way(root, rel):
            kept.append(rel)
            continue
        else:
            safe_parent(root, rel)
        dst = os.path.join(root, rel)
        if os.path.lexists(dst):
            kept.append(rel)
            continue
        shutil.copyfile(os.path.join(source, rel), dst)
        shutil.copymode(os.path.join(source, rel), dst)
        restored.append(rel)
    return restored, kept


def run(command, env, deadline, output):
    start = time.time()
    remaining = deadline - start
    if remaining <= 0:
        return {"command": command, "skipped": "deadline"}
    log(output, f"\n>>> {command}\n")
    proc = subprocess.Popen(
        ["bash", "-c", command],
        cwd=WORKSPACE,
        env=env,
        stdout=output,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    timed_out = False
    try:
        rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        rc = proc.wait()
    return {
        "command": command,
        "exit_code": rc,
        "timed_out": timed_out,
        "seconds": round(time.time() - start, 1),
    }


def private_dir():
    """A new directory with a random name (128 bits) in the system temp directory, mode 0700."""
    path = os.path.join(tempfile.gettempdir(), secrets.token_hex(16))
    os.mkdir(path, 0o700)
    return path


def prepare_counter(source=None):
    """The counter's per-run state: (module name, the directory it is imported from, the directory
    it writes to). The plugin's bytes are copied under a random module name into a directory of its
    own, so no file the submission names can be imported in its place."""
    module = PLUGIN_PREFIX + secrets.token_hex(8)
    plugin_dir = private_dir()
    shutil.copyfile(source or PLUGIN_SOURCE, os.path.join(plugin_dir, module + ".py"))
    return module, plugin_dir, private_dir()


def counter_env(env, index, module, plugin_dir, count_dir):
    """A pytest command's environment: the counter's directory first on PYTHONPATH, ``-p <module>``
    in PYTEST_ADDOPTS, and the session number and count directory (the plugin removes all of these
    but PYTHONPATH from the environment at configure)."""
    out = dict(env)
    out["PYTHONPATH"] = plugin_dir + (":" + out["PYTHONPATH"] if out.get("PYTHONPATH") else "")
    out["PYTEST_ADDOPTS"] = (out.get("PYTEST_ADDOPTS", "") + " -p " + module).strip()
    out["CHUTES_NL2REPO_SESSION"] = str(index)
    out["CHUTES_NL2REPO_COUNT_DIR"] = count_dir
    return out


def count(hidden_tests, count_dir):
    """Passed cases per pytest session whose file is a hidden test file (by real path). Each line is
    one passed case's report; node ids are not merged, since a collector may give several cases the
    same id (docopt-ng's testcases.docopt), and pytest's "N passed" counts each."""
    wanted = {os.path.realpath(os.path.join(WORKSPACE, rel)) for rel in hidden_tests}
    total, sessions = 0, {}
    if not os.path.isdir(count_dir):
        return 0, sessions
    for name in sorted(os.listdir(count_dir)):
        hidden, other = 0, 0
        with open(os.path.join(count_dir, name), encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t", 1)
                if len(parts) != 2:
                    continue
                if parts[0] in wanted:
                    hidden += 1
                else:
                    other += 1
        sessions[name] = {"hidden_passed": hidden, "other_passed": other}
        total += hidden
    return total, sessions


def main():
    started = time.time()
    with open(os.path.join(TESTS, "meta.json"), encoding="utf-8") as handle:
        meta = json.load(handle)
    deadline = started + meta["deadline_sec"]
    os.makedirs(OUT, exist_ok=True)
    if os.path.isdir(COUNT_RECORD):
        shutil.rmtree(COUNT_RECORD)
    module, plugin_dir, count_dir = prepare_counter()
    report = {"task_id": meta["task_id"]}
    report["removed_package_files"] = remove_package_files(WORKSPACE, set(meta["package_files"]))
    report["removed_hook_files"] = remove_hook_files(WORKSPACE)
    report["removed_hidden"] = remove_paths(WORKSPACE, meta["hidden"])
    restored, kept = restore(
        os.path.join(TESTS, "workspace"), WORKSPACE, meta["restore"], meta["hidden"]
    )
    report["restored"] = len(restored)
    report["kept_from_submission"] = kept
    env = dict(os.environ)
    env.update(meta.get("env") or {})
    env["PYTHONPATH"] = WORKSPACE + (":" + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    results = []
    with open(os.path.join(OUT, "output.txt"), "wb") as output:
        for index, command in enumerate(meta["commands"]):
            cmd_env = dict(env)
            if "pytest" in command.lower():
                cmd_env = counter_env(env, index, module, plugin_dir, count_dir)
            results.append(run(command, cmd_env, deadline, output))
    size = os.path.getsize(os.path.join(OUT, "output.txt"))
    if size > OUTPUT_MAX:
        with open(os.path.join(OUT, "output.txt"), "rb") as handle:
            handle.seek(size - OUTPUT_MAX)
            tail = handle.read()
        with open(os.path.join(OUT, "output.txt"), "wb") as handle:
            handle.write(b"[... cut ...]\n" + tail)
    passed, sessions = count(meta["hidden_tests"], count_dir)
    shutil.copytree(count_dir, COUNT_RECORD, symlinks=True)
    shutil.rmtree(count_dir, ignore_errors=True)
    shutil.rmtree(plugin_dir, ignore_errors=True)
    total = int(meta["test_case_count"])
    reward = min(passed / total, 1) if total > 0 else 0
    report.update(
        {
            "commands": results,
            "sessions": sessions,
            "passed": passed,
            "count": total,
            "reward": reward,
        }
    )
    report["seconds"] = round(time.time() - started, 1)
    with open(os.path.join(OUT, "grade.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=1, sort_keys=True)
    with open(os.path.join(OUT, "reward.json"), "w", encoding="utf-8") as handle:
        json.dump({"reward": reward, "passed": passed, "count": total}, handle, sort_keys=True)
    print(json.dumps({"reward": reward, "passed": passed, "count": total}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
