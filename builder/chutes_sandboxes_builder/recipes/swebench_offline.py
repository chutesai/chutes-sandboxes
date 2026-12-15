# /// script
# requires-python = ">=3.11"
# dependencies = ["swebench==4.0.3", "datasets==2.16.1", "fastcore<1.11"]
# ///
"""grader_ready version 3 (DISPOSITIONS_W2_IMPL_7 G3-1): the SWE-bench parser's own fetches,
served offline in the parser's environment only.

test.sh grades with ``cd / && uv run parser.py``. The parser's ``make_test_spec`` fetches the
repository's requirements or environment file from raw.githubusercontent.com at the task's
``environment_setup_commit`` (swebench 4.0.3 ``get_requirements_by_commit`` and
``get_environment_yml_by_commit``: several paths, ``-r`` includes), and the grader is offline.

The script header above is test.sh's parser metadata, byte for byte; the module imports only
the standard library at import time. It has three roles:

* **Build** (``record``): written to ``/parser.py`` and run there as
  ``cd / && uv run parser.py record <repo> <version> <environment_setup_commit>`` during the
  networked grader_ready build. uv keys a script's environment by the script's absolute path
  (``~/.cache/uv/environments-v2/parser-<digest>``), so this run creates the environment that
  test.sh's ``/parser.py`` reuses at grading. ``make_test_spec`` runs for the task's identity
  with every ``requests`` response recorded (method, URL, status, encoding, body). When anything
  was fetched, the responses go to ``/opt/chutes/swebench-offline/`` and this file is installed,
  with a ``.pth`` that calls ``serve``, into that environment's own site-packages; when nothing
  was fetched, nothing is written.
* **Grading** (``serve``, run by the ``.pth`` when the parser environment's interpreter starts):
  a request for exactly a recorded method and URL gets the recorded status and body; every
  other request passes through unchanged (offline, it fails as before). The store is only read.
* **Listing** (``list``): ``uv run swebench_offline.py list <tasks-dir>`` prints the ids of the
  swebench-verified task trees (``<task>/tests/config.json``) whose ``make_test_spec`` fetches,
  found by a dry run with the network blocked: the tasks whose grader_ready images need
  version 3.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sys
import sysconfig
from collections.abc import Callable
from pathlib import Path
from typing import Any

STORE = "/opt/chutes/swebench-offline"
RESPONSES = "responses.json"
MODULE = "chutes_swebench_offline"  # the installed copy's name in the parser's site-packages
IDENTITY = {
    "repo": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*"),
    "version": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
    "environment_setup_commit": re.compile(r"[0-9a-f]{40}"),
}

MakeTestSpec = Callable[[dict[str, Any]], Any]


def identity_from_config(config: Any) -> dict[str, str]:
    """The instance identity ``make_test_spec``'s fetches depend on, from a task's
    ``tests/config.json`` (a SWE-bench Verified row): repo, version and
    environment_setup_commit, nothing else. Each value is checked against a strict pattern."""
    if not isinstance(config, dict):
        raise ValueError("config.json is not an object")
    identity = {}
    for key, pattern in IDENTITY.items():
        value = config.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"config.json has no usable {key}")
        identity[key] = value
    return identity


def instance(identity: dict[str, str]) -> dict[str, str]:
    """A ``make_test_spec`` input that carries only the identity. The fetches read repo, version
    (through swebench's specs) and environment_setup_commit; the other required fields only
    shape the generated scripts, so they are placeholders."""
    return {
        "instance_id": "chutes-swebench-offline",
        "repo": identity["repo"],
        "version": identity["version"],
        "environment_setup_commit": identity["environment_setup_commit"],
        "base_commit": identity["environment_setup_commit"],
        "test_patch": "",
    }


def record(identity: dict[str, str], make_test_spec: MakeTestSpec) -> list[dict[str, Any]]:
    """Run ``make_test_spec`` for the identity with every response recorded (the build)."""
    import requests.adapters

    network = requests.adapters.HTTPAdapter.send
    recorded: list[dict[str, Any]] = []

    def send(self, request, *args, **kwargs):
        response = network(self, request, *args, **kwargs)
        recorded.append(
            {
                "method": request.method,
                "url": request.url,
                "status": response.status_code,
                "encoding": response.encoding,
                "body": base64.b64encode(response.content).decode("ascii"),
            }
        )
        return response

    requests.adapters.HTTPAdapter.send = send
    try:
        make_test_spec(instance(identity))
    finally:
        requests.adapters.HTTPAdapter.send = network
    return recorded


def install(
    recorded: list[dict[str, Any]], store: str = STORE, site_packages: str | None = None
) -> None:
    """Write the store, then install this file and its ``.pth`` into ``site_packages``: by
    default the running interpreter's own, which must be a virtual environment (the parser's
    uv environment), never a base interpreter."""
    if site_packages is None:
        if sys.prefix == sys.base_prefix:
            raise SystemExit("swebench-offline: not in a virtual environment; nothing installed")
        site_packages = sysconfig.get_paths()["purelib"]
    os.makedirs(store, exist_ok=True)
    with open(os.path.join(store, RESPONSES), "w", encoding="utf-8") as handle:
        json.dump(recorded, handle, indent=1, sort_keys=True)
    shutil.copyfile(__file__, os.path.join(site_packages, f"{MODULE}.py"))
    with open(os.path.join(site_packages, f"{MODULE}.pth"), "w", encoding="utf-8") as handle:
        handle.write(f"import {MODULE}; {MODULE}.serve({store!r})\n")


def build(
    identity: dict[str, str],
    make_test_spec: MakeTestSpec,
    store: str = STORE,
    site_packages: str | None = None,
) -> list[dict[str, Any]]:
    """Record the identity's fetches; install the store and the hook only when there are any."""
    recorded = record(identity, make_test_spec)
    if recorded:
        install(recorded, store, site_packages)
    return recorded


def serve(store: str = STORE) -> None:
    """Serve the recorded responses to this interpreter's ``requests`` (grading). The store is
    only read; a request that was not recorded goes to the original transport unchanged."""
    path = os.path.join(store, RESPONSES)
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as handle:
        recorded = {(entry["method"], entry["url"]): entry for entry in json.load(handle)}
    if not recorded:
        return
    import requests.adapters
    import requests.models

    passthrough = requests.adapters.HTTPAdapter.send

    def send(self, request, *args, **kwargs):
        entry = recorded.get((request.method, request.url))
        if entry is None:
            return passthrough(self, request, *args, **kwargs)
        response = requests.models.Response()
        response.status_code = entry["status"]
        response._content = base64.b64decode(entry["body"])
        response.encoding = entry["encoding"]
        response.url = request.url
        response.request = request
        return response

    requests.adapters.HTTPAdapter.send = send


def fetching(identity: dict[str, str], make_test_spec: MakeTestSpec) -> list[str]:
    """The URLs ``make_test_spec`` requests for the identity with the network blocked, as in an
    offline grader without the store (a dry run: it stops at the first)."""
    import requests.adapters
    import requests.exceptions

    network = requests.adapters.HTTPAdapter.send
    attempted: list[str] = []

    def blocked(self, request, *args, **kwargs):
        attempted.append(request.url)
        raise requests.exceptions.ConnectionError("swebench-offline: dry run, no network")

    requests.adapters.HTTPAdapter.send = blocked
    try:
        make_test_spec(instance(identity))
    except requests.exceptions.ConnectionError:
        pass
    finally:
        requests.adapters.HTTPAdapter.send = network
    return attempted


def fetching_tasks(tasks_dir: Path, make_test_spec: MakeTestSpec) -> list[str]:
    """The ids of the task trees under ``tasks_dir`` whose ``make_test_spec`` fetches."""
    ids = []
    for config in sorted(Path(tasks_dir).glob("*/tests/config.json")):
        identity = identity_from_config(json.loads(config.read_text(encoding="utf-8")))
        if fetching(identity, make_test_spec):
            ids.append(config.parent.parent.name)
    return ids


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "record":
        from swebench.harness.test_spec.test_spec import make_test_spec

        identity = identity_from_config(dict(zip(IDENTITY, argv[1:], strict=True)))
        recorded = build(identity, make_test_spec)
        print(f"swebench-offline: {len(recorded)} response(s) recorded")
        return 0
    if len(argv) == 2 and argv[0] == "list":
        from swebench.harness.test_spec.test_spec import make_test_spec

        for task_id in fetching_tasks(Path(argv[1]), make_test_spec):
            print(task_id)
        return 0
    print(
        "usage: swebench_offline.py record <repo> <version> <environment_setup_commit>\n"
        "       swebench_offline.py list <tasks-dir>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
