"""grader_ready version 3, the SWE-bench parser's own fetches recorded at build and served offline
in the parser's environment only (fakes for swebench and the network; uv itself for the environment
reuse)."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import requests
from chutes_sandboxes_builder.recipes import swebench_offline

from tests.conftest import REPO_ROOT

COMMIT = "419a78300f7cd27611196e1e464d50fd0385ff27"
RAW = f"https://raw.githubusercontent.com/django/django/{COMMIT}/tests/requirements/"
DJANGO = {"repo": "django/django", "version": "3.0", "environment_setup_commit": COMMIT}
PYTEST = {
    "repo": "pytest-dev/pytest",
    "version": "5.0",
    "environment_setup_commit": "c2f762460f4c42547de906d53ea498dd499ea837",
}
# test.sh's parser reads the whole row (tests/config.json); the build reads only the identity.
DJANGO_DATUM = {
    **DJANGO,
    "instance_id": "django__django-11087",
    "base_commit": "8180ffba21bf10f4be905cb0d4890dc2bcff2788",
    "test_patch": "diff --git a/tests/delete/tests.py b/tests/delete/tests.py\n+x\n",
    "FAIL_TO_PASS": '["test_only_referenced_fields_selected (delete.tests.DeletionTests)"]',
    "PASS_TO_PASS": "[]",
}
# swebench 4.0.3's fetch in make_test_spec (test_spec/python.py get_requirements_by_commit,
# reached through make_env_script_list_py for a "requirements.txt" spec), reduced.
FAKE_SWEBENCH = """
import os
import posixpath

import requests

SWE_BENCH_URL_RAW = "https://raw.githubusercontent.com/"
MAP_REPO_TO_REQS_PATHS = {"django/django": ["tests/requirements/py3.txt"]}
PACKAGES = {("django/django", "3.0"): "requirements.txt", ("pytest-dev/pytest", "5.0"): "pip"}


def make_test_spec(instance):
    if PACKAGES[(instance["repo"], instance["version"])] != "requirements.txt":
        return None
    repo, commit = instance["repo"], instance["environment_setup_commit"]
    for req_path in MAP_REPO_TO_REQS_PATHS[repo]:
        reqs = requests.get(posixpath.join(SWE_BENCH_URL_RAW, repo, commit, req_path))
        if reqs.status_code == 200:
            break
    else:
        raise ValueError("no requirements file")
    req_dir = "/".join(req_path.split("/")[:-1])
    lines = []
    for line in reqs.text.split("\\n"):
        if line.strip().startswith("-r"):
            url = os.path.join(SWE_BENCH_URL_RAW, repo, commit, req_dir, line[2:].strip())
            extra = requests.get(url)
            if extra.status_code == 200:
                lines.extend(extra.text.split("\\n"))
        else:
            lines.append(line)
    return lines
"""
# The build's network: the requirements file (with an -r include, as flask's) and the
# include's 404, which swebench skips: a recorded non-200 status is served as recorded.
NETWORK = {
    RAW + "py3.txt": (200, "-r py3-extra.txt\nasgiref\nargon2-cffi >= 16.1.0\n# café\n".encode()),
    RAW + "py3-extra.txt": (404, b"404: Not Found"),
}
# Run by another interpreter, offline (name resolution fails, as in the grader): with a site
# directory, that directory is processed as the parser environment's site-packages is at start.
GRADE = """
import json, socket, sys

def offline(*args, **kwargs):
    raise socket.gaierror(-2, "Name or service not known (offline grader)")

socket.getaddrinfo = offline
site_dir, spec_dir, datum, unrecorded = sys.argv[1:5]
if site_dir:
    import site
    site.addsitedir(site_dir)
sys.path.insert(0, spec_dir)
import requests
import fake_swebench
out = {}
try:
    out["spec"] = fake_swebench.make_test_spec(json.loads(datum))
except requests.exceptions.ConnectionError:
    out["spec"] = "ConnectionError"
try:
    requests.get(unrecorded)
    out["unrecorded"] = "served"
except requests.exceptions.ConnectionError:
    out["unrecorded"] = "ConnectionError"
print(json.dumps(out))
"""


@pytest.fixture
def fake_swebench(tmp_path):
    """The reduced swebench as a module file: imported here, and by the grading interpreter."""
    directory = tmp_path / "spec"
    directory.mkdir()
    (directory / "fake_swebench.py").write_text(FAKE_SWEBENCH)
    spec = importlib.util.spec_from_file_location(
        "g3_fake_swebench", directory / "fake_swebench.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, directory


@pytest.fixture
def network(monkeypatch):
    """The networked build: the fake transport answers NETWORK and nothing else."""
    asked: list[str] = []

    def send(self, request, *args, **kwargs):
        asked.append(request.url)
        status, body = NETWORK[request.url]
        response = requests.models.Response()
        response.status_code, response._content, response.encoding = status, body, "utf-8"
        response.url, response.request = request.url, request
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return asked


def _grade(tmp_path: Path, site: Path | None, spec_dir: Path) -> dict:
    script = tmp_path / "grade.py"
    script.write_text(GRADE)
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(script),
            str(site or ""),
            str(spec_dir),
            json.dumps(DJANGO_DATUM),
            f"https://raw.githubusercontent.com/django/django/{COMMIT}/setup.py",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def test_a_django_shaped_instance_is_recorded_at_build_and_served_offline(
    tmp_path, fake_swebench, network
) -> None:
    """The build records make_test_spec's fetches for the identity (status and body); offline,
    the interpreter whose site-packages holds the hook gets exactly those responses, and the
    parser's result equals the networked one; an unrecorded URL is not served, and an
    interpreter without the hook fails as before."""
    spec, spec_dir = fake_swebench
    store, site = tmp_path / "store", tmp_path / "site"
    site.mkdir()
    recorded = swebench_offline.build(DJANGO, spec.make_test_spec, str(store), str(site))
    assert network == [RAW + "py3.txt", RAW + "py3-extra.txt"]
    assert [(r["method"], r["url"], r["status"], r["encoding"]) for r in recorded] == [
        ("GET", RAW + "py3.txt", 200, "utf-8"),
        ("GET", RAW + "py3-extra.txt", 404, "utf-8"),
    ]
    assert [base64.b64decode(r["body"]) for r in recorded] == [NETWORK[u][1] for u in network]
    assert json.loads((store / "responses.json").read_text()) == recorded
    assert sorted(p.name for p in site.iterdir()) == [
        "chutes_swebench_offline.pth",
        "chutes_swebench_offline.py",
    ]
    assert (site / "chutes_swebench_offline.pth").read_text() == (
        f"import chutes_swebench_offline; chutes_swebench_offline.serve({str(store)!r})\n"
    )
    networked = spec.make_test_spec(DJANGO_DATUM)
    assert networked == ["asgiref", "argon2-cffi >= 16.1.0", "# café", ""]

    graded = _grade(tmp_path, site, spec_dir)
    assert graded == {"spec": networked, "unrecorded": "ConnectionError"}
    without_hook = _grade(tmp_path, None, spec_dir)
    assert without_hook == {"spec": "ConnectionError", "unrecorded": "ConnectionError"}


def test_a_non_fetching_instance_is_unchanged(tmp_path, fake_swebench, network) -> None:
    """Nothing fetched: no store and nothing installed, so the parser grades as before."""
    spec, _ = fake_swebench
    site = tmp_path / "site"
    site.mkdir()
    store = tmp_path / "store"
    assert swebench_offline.build(PYTEST, spec.make_test_spec, str(store), str(site)) == []
    assert network == [] and not store.exists() and list(site.iterdir()) == []


def test_the_hook_is_never_installed_in_a_base_interpreter(tmp_path, monkeypatch) -> None:
    """Without a site directory, the hook goes into the running interpreter's own
    site-packages only when that interpreter is a virtual environment (the parser's)."""
    monkeypatch.setattr(sys, "base_prefix", sys.prefix)
    with pytest.raises(SystemExit, match="not in a virtual environment"):
        swebench_offline.install([], str(tmp_path / "store"))
    assert not (tmp_path / "store").exists()


def test_uv_reuses_the_warmed_parser_environment_and_only_it_has_the_hook(tmp_path) -> None:
    """uv itself (the uv this check runs under): the build's ``uv run parser.py`` in ``/``
    creates the environment that test.sh's later ``uv run parser.py`` (same path and metadata,
    another body, offline) selects, with the hook loaded at its start; a script of another
    name, and an interpreter outside uv's environment, do not have it."""
    uv = os.environ.get("UV") or shutil.which("uv")
    assert uv, "uv is the mechanism under test"
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("UV_", "VIRTUAL_ENV", "CONDA_", "PYTHON"))
    }
    env.update(
        UV_CACHE_DIR=str(tmp_path / "uv-cache"),
        UV_NO_INDEX="1",
        UV_FIND_LINKS=str(REPO_ROOT / "tests/fixtures/wheelhouse"),
        UV_OFFLINE="1",
        UV_PYTHON=sys.executable,
        UV_PYTHON_DOWNLOADS="never",
        UV_NO_CONFIG="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    root = tmp_path / "root"  # the image's /
    root.mkdir()
    header = '# /// script\n# requires-python = ">=3.11"\n# dependencies = ["packaging"]\n# ///\n'
    module_dir = Path(swebench_offline.__file__).parent
    store = tmp_path / "store"
    (root / "parser.py").write_text(
        header + f"import sys\nsys.path.insert(0, {str(module_dir)!r})\n"
        "import swebench_offline\n"
        f"swebench_offline.install([], {str(store)!r})\n"
    )

    def uv_run(name: str) -> dict:
        proc = subprocess.run(
            [uv, "run", "-q", name], cwd=root, env=env, capture_output=True, text=True
        )
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    uv_run("parser.py")  # the build
    probe = header + (
        "import json, sys, sysconfig\n"
        "hook = sys.modules.get('chutes_swebench_offline')\n"
        "print(json.dumps({'prefix': sys.prefix, 'purelib': sysconfig.get_paths()['purelib'],"
        " 'hook': hook.__file__ if hook else None}))\n"
    )
    (root / "parser.py").write_text(probe)  # test.sh writes its own parser.py
    graded = uv_run("parser.py")
    assert Path(graded["prefix"]).name.startswith("parser-")
    assert graded["hook"] == os.path.join(graded["purelib"], "chutes_swebench_offline.py")
    (root / "other.py").write_text(probe)
    other = uv_run("other.py")
    assert other["hook"] is None and other["prefix"] != graded["prefix"]
    plain = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, check=True
    )
    assert json.loads(plain.stdout)["hook"] is None
    hooks = sorted((tmp_path / "uv-cache").rglob("chutes_swebench_offline.pth"))
    assert hooks == [Path(graded["purelib"]) / "chutes_swebench_offline.pth"]


def test_the_affected_tasks_are_listed_by_a_dry_run(tmp_path, fake_swebench) -> None:
    """The swebench-verified task ids whose make_test_spec fetches (so only their grader_ready
    images are rebuilt), with the network blocked."""
    spec, _ = fake_swebench
    for task_id, config in (
        ("django__django-11087", DJANGO_DATUM),
        ("pytest-dev__pytest-5809", {**PYTEST, "test_patch": "x"}),
    ):
        (tmp_path / "tasks" / task_id / "tests").mkdir(parents=True)
        (tmp_path / "tasks" / task_id / "tests" / "config.json").write_text(json.dumps(config))
    assert swebench_offline.fetching(DJANGO, spec.make_test_spec) == [RAW + "py3.txt"]
    assert swebench_offline.fetching_tasks(tmp_path / "tasks", spec.make_test_spec) == [
        "django__django-11087"
    ]


def test_the_identity_is_repo_version_and_environment_setup_commit_only() -> None:
    assert swebench_offline.identity_from_config(DJANGO_DATUM) == DJANGO
    for bad in ({**DJANGO, "repo": "django/django'; curl x"}, {**DJANGO, "version": None}):
        with pytest.raises(ValueError):
            swebench_offline.identity_from_config(bad)
    instance = swebench_offline.instance(DJANGO)
    assert {k: instance[k] for k in DJANGO} == DJANGO and instance["test_patch"] == ""
