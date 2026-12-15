"""NL2Repo-Bench's pass counter (written into every task's tests/chutes/plugin/ by
catalog/bench_nl2repo.py; Python 3.7+, pytest 4+). For each test command grade.py copies it under a
per-run random module name into a private directory placed first on PYTHONPATH, and loads it with
``-p <that name>``.

It is active only in the session grade.py started (CHUTES_NL2REPO_SESSION; at configure it removes
that variable, the count directory's CHUTES_NL2REPO_COUNT_DIR and its own ``-p`` option from the
environment, so pytest sessions that the tests start themselves do not count and the tests do not
read where it writes), and appends one line per passed test case (call phase, not an unexpected
pass): the real path of its file and its node id. grade.py keeps the hidden test files' cases."""

import os

_STATE = {}


def pytest_configure(config):
    session = os.environ.pop("CHUTES_NL2REPO_SESSION", None)
    out = os.environ.pop("CHUTES_NL2REPO_COUNT_DIR", None)
    option = "-p " + __name__
    addopts = os.environ.get("PYTEST_ADDOPTS", "")
    if option in addopts:
        rest = addopts.replace(option, "").strip()
        if rest:
            os.environ["PYTEST_ADDOPTS"] = rest
        else:
            os.environ.pop("PYTEST_ADDOPTS", None)
    if not session or not out or hasattr(config, "workerinput"):
        return
    root = getattr(config, "rootpath", None) or config.rootdir
    _STATE["root"] = str(root)
    _STATE["file"] = open(os.path.join(out, f"session-{session}.txt"), "a", encoding="utf-8")


def pytest_runtest_logreport(report):
    handle = _STATE.get("file")
    if handle is None or report.when != "call" or not report.passed or hasattr(report, "wasxfail"):
        return
    path = report.nodeid.split("::", 1)[0]
    handle.write(os.path.realpath(os.path.join(_STATE["root"], path)) + "\t" + report.nodeid + "\n")
    handle.flush()
