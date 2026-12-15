"""Section 3's Python block in INTEGRATE.md runs with the pinned classes (the direct config parses,
and the shared-box grading example compiles to the plans the guide states); section 11's minimal
example runs as written against the fake API."""

import re
from urllib.parse import urlsplit

from chutes_sandboxes import client as client_mod
from chutes_sandboxes.runtime import ChutesConfig, compile_plan
from tests.conftest import REPO_ROOT


def _section(number: int) -> str:
    text = (REPO_ROOT / "docs/INTEGRATE.md").read_text()
    (section,) = [s for s in text.split("\n## ")[1:] if s.startswith(f"{number}. ")]
    return section


def test_section_3s_python_block_builds_its_chutes_configs() -> None:
    (block,) = re.findall(r"```python\n(.*?)```", _section(3), flags=re.DOTALL)
    namespace: dict = {}
    exec(compile(block, "INTEGRATE.md", "exec"), namespace)  # noqa: S102 - our own doc snippet
    config = namespace["config"]
    assert isinstance(config, ChutesConfig)
    # The capacity wait is the client's setting (it wins over the variable).
    assert client_mod.capacity_wait(environ={"CHUTES_SANDBOX_CAPACITY_WAIT": "5"}) == 600.0
    plan = compile_plan(config, environ={})
    # setup_allow equals the allowlist, so networked task setup works pre-start.
    assert plan["setup"] == plan["agent"]
    assert [r["host"] for r in plan["agent"]["allow"]] == [
        "pypi.org",
        "*.pythonhosted.org",
        "pythonhosted.org",
    ]
    # VERIF04: the shared-box grading example. Its grading phase is exactly the test hosts, the
    # measured Terminal-Bench set, and the model's route is the agent's.
    graded = compile_plan(namespace["graded"], environ={})
    # Setup carries what verifiers' bash harness installs there, uv and the
    # program's packages from PyPI (section 3's harness bullet for python:3.12-slim).
    assert [(r["host"], r["ports"]) for r in graded["setup"]["allow"]] == [
        ("pypi.org", [80, 443]),
        ("files.pythonhosted.org", [80, 443]),
    ]
    assert 'setup_allow=["pypi.org", "files.pythonhosted.org"]' in _section(3)
    tests = [
        (urlsplit(url).hostname, [80 if url.startswith("http://") else 443])
        for url in namespace["TESTS"]
    ]
    grading = [(r["host"], r["ports"]) for r in graded["grading"]["allow"]]
    assert grading == tests
    agent = [(r["host"], r["ports"]) for r in graded["agent"]["allow"]]
    assert agent == [*grading, ("evals.example.com", [443])]


def test_the_bring_your_own_image_example_runs_as_written(
    chutes_env, tmp_path, capsys, monkeypatch
) -> None:
    """Section 11's minimal example: the tool's upload prints the reference, and the Python
    block creates a sandbox from it with no egress, runs a command in it and tears it down."""
    from chutes_sandboxes import images
    from tests.fakes.executor import ExecOutcome
    from tests.fakes.oci_archive import make_oci_archive

    section = _section(11)
    (steps,) = re.findall(r"```sh\n(.*?)```", section, flags=re.DOTALL)
    command = steps.splitlines()[2].split("  #", 1)[0].split()
    assert command[:3] == ["python", "-m", "chutes_sandboxes.images"]
    digest = make_oci_archive(tmp_path / command[4], [{"usr/local/bin/my-tool": b"echo 1.0\n"}])
    monkeypatch.setattr(images, "POLL_SECONDS", 0.0)
    monkeypatch.chdir(tmp_path)
    assert images.main(command[3:]) == 0
    reference = capsys.readouterr().out.strip()
    assert reference.startswith("sandbox/u/") and reference.endswith(f"@{digest}")

    ran: list[list[str]] = []

    async def hook(sbx, argv, cwd, env, timeout):
        ran.append(list(argv))
        return ExecOutcome(0, None, False, b"my-tool 1.0\n", b"", 1)

    chutes_env.exec_hook = hook
    (example,) = re.findall(r"```python\n(.*?)```", section, flags=re.DOTALL)
    assert example.count("<the reference the upload printed>") == 1
    example = example.replace("<the reference the upload printed>", reference)
    exec(compile(example, "INTEGRATE.md", "exec"), {"__name__": "example"})  # noqa: S102
    assert capsys.readouterr().out == "0 my-tool 1.0\n\n"
    assert ["my-tool", "--version"] in ran
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.create_body["image"] == reference and sandbox.deleted
    assert sandbox.plan["agent"]["allow"] == [] and sandbox.plan["setup"] is None  # allow=[]
