"""Section 3's settings for Terminal-Bench's own tests build a ChutesConfig whose plans are the ones
the guide states; section 11's example runs as written against the fake API."""

import re
import shlex
import textwrap
import tomllib
from urllib.parse import urlsplit

from chutes_sandboxes.runtime import ChutesConfig, compile_plan
from tests.conftest import REPO_ROOT


def _section(number: int) -> str:
    text = (REPO_ROOT / "docs/INTEGRATE.md").read_text()
    (section,) = [s for s in text.split("\n## ")[1:] if s.startswith(f"{number}. ")]
    return section


def test_section_3s_settings_for_terminal_benchs_tests_build_a_chutes_config() -> None:
    blocks = re.findall(r"```toml\n(.*?)```", _section(3), flags=re.DOTALL)
    (block,) = [block for block in blocks if "grading_allow" in block]
    settings = tomllib.loads(textwrap.dedent(block))["env"]["agent"]["runtime"]
    del settings["type"], settings["import_path"]  # verifiers 0.5's own
    plan = compile_plan(ChutesConfig(image="python:3.12-slim", **settings), environ={})
    # Setup reaches what verifiers' bash harness installs there. The grading phase is exactly the
    # test hosts, and the model's route is the agent's.
    assert [(r["host"], r["ports"]) for r in plan["setup"]["allow"]] == [
        ("pypi.org", [80, 443]),
        ("files.pythonhosted.org", [80, 443]),
    ]
    assert settings["grading_allow"] == settings["allow"]
    grading = [(r["host"], r["ports"]) for r in plan["grading"]["allow"]]
    assert grading == [
        (urlsplit(url).hostname, [80 if url.startswith("http://") else 443])
        for url in settings["grading_allow"]
    ]
    agent = [(r["host"], r["ports"]) for r in plan["agent"]["allow"]]
    assert agent == [*grading, ("evals.example.com", [443])]


def test_the_bring_your_own_image_example_runs_as_written(
    chutes_env, tmp_path, capsys, monkeypatch
) -> None:
    """Section 11's minimal example: the upload prints the reference, and ``run`` starts a sandbox
    from it with no egress, runs a command in it and deletes it."""
    from chutes_sandboxes import cli, images
    from tests.fakes.executor import ExecOutcome
    from tests.fakes.oci_archive import make_oci_archive

    (steps,) = re.findall(r"```sh\n(.*?)```", _section(11), flags=re.DOTALL)
    upload, run = steps.splitlines()[2:]
    program, *upload = shlex.split(upload.removeprefix("REFERENCE=$(").removesuffix(")"))
    assert program == "chutes-sandboxes"
    digest = make_oci_archive(tmp_path / upload[-1], [{"usr/local/bin/my-tool": b"echo 1.0\n"}])
    monkeypatch.setattr(images, "POLL_SECONDS", 0.0)
    monkeypatch.chdir(tmp_path)
    assert cli.main(upload) == 0
    reference = capsys.readouterr().out.strip()
    assert reference.startswith("sandbox/u/") and reference.endswith(f"@{digest}")

    ran: list[list[str]] = []

    async def hook(sbx, argv, cwd, env, timeout):
        ran.append(list(argv))
        return ExecOutcome(0, None, False, b"my-tool 1.0\n", b"", 1)

    chutes_env.exec_hook = hook
    program, *run = shlex.split(run.replace('"$REFERENCE"', reference))
    assert program == "chutes-sandboxes"
    assert cli.main(run) == 0
    assert capsys.readouterr().out == "my-tool 1.0\n"
    assert ["my-tool", "--version"] in ran
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.create_body["image"] == reference and sandbox.deleted
    assert sandbox.plan["agent"]["allow"] == [] and sandbox.plan["setup"] is None
