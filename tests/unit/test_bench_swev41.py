"""swebench-verified graded by SWE-bench 4.1.0, scored twice: catalog/bench_swev41.py's helpers and
the committed data (generated.json, test.sh, grade41.py). The generation itself needs swebench
4.1.0, which the test environments do not hold; it was run twice to equal bytes for the committed
generated.json."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "bench_swev41", REPO_ROOT / "catalog/bench_swev41.py"
)
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)
DATA = REPO_ROOT / "catalog/bench/swebench-verified"
TOML = """[metadata]
difficulty = "x"

[verifier]
# Overall time budget
timeout_sec = 3000

[agent]
timeout_sec = 3000

[environment]
build_timeout_sec = 1800.0
"""


def test_only_the_verifier_timeout_changes():
    out = gen.set_verifier_timeout(TOML, 4200)
    assert out == TOML.replace(
        "# Overall time budget\ntimeout_sec = 3000", "# Overall time budget\ntimeout_sec = 4200"
    )
    with pytest.raises(gen.GenerateError):
        gen.set_verifier_timeout("[agent]\ntimeout_sec = 1\n", 4200)


def test_record_hashes_read_the_wheel_record(tmp_path):
    info = tmp_path / "swebench-4.1.0.dist-info"
    info.mkdir()
    digest = hashlib.sha256(b"x").digest()
    b64 = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    (info / "RECORD").write_text(
        f"swebench/a.py,sha256={b64},1\nswebench-4.1.0.dist-info/RECORD,,\n"
    )
    assert gen.record_hashes(tmp_path) == {"swebench/a.py": digest.hex()}


def test_the_vendored_files_are_the_grading_closure():
    assert len(gen.VENDOR_FILES) == 35 and len(set(gen.VENDOR_FILES)) == 35
    assert "swebench/harness/grading.py" in gen.VENDOR_FILES
    assert not any(
        p.endswith(("run_evaluation.py", "docker_build.py", "__init__.py")) and p.count("/") == 1
        for p in gen.VENDOR_FILES
    )


def test_the_committed_manifest_names_this_generator_and_its_files():
    doc = json.loads((DATA / "generated.json").read_text())
    g = doc["generated"]
    assert g["schema"] == "chutes.sandbox-generated-tree.v1" and g["set_id"] == "swebench-verified"
    assert g["generator"] == {"module": gen.GENERATOR_MODULE, "version": gen.GENERATOR_VERSION}
    assert g["upstream"]["commit"] == gen.UPSTREAM_COMMIT
    assert g["upstream"]["swebench_wheel_sha256"] == gen.SWEBENCH_WHEEL_SHA256
    assert (
        g["upstream"]["test_sh_sha256"]
        == hashlib.sha256((DATA / "test.sh").read_bytes()).hexdigest()
    )
    assert (
        g["upstream"]["grade41_sha256"]
        == hashlib.sha256((DATA / "grade41.py").read_bytes()).hexdigest()
    )
    assert len(g["tasks"]) == 500 and len(doc["archive_sha256"]) == 64


def test_the_grader_script_reuses_the_parser_environment_and_scores_twice():
    from chutes_sandboxes_builder.recipes import swebench41_parser_header

    grade = (DATA / "grade41.py").read_text()
    # the grader_ready build's parser header, byte for byte: 4.1.0's grading imports, pinned,
    # and no swebench package (an installed copy's files would equal the vendored ones)
    header = swebench41_parser_header()
    assert grade.startswith(header) and "swebench" not in header
    for dep in ("datasets", "python-dotenv", "requests", "unidiff", "chardet", "fastcore"):
        assert f'#     "{dep}==' in header
    assert "RUNS = (1, 2)" in grade
    test_sh = (DATA / "test.sh").read_text()
    assert "EVAL_TIMEOUT=1800" in test_sh and "for k in 1 2" in test_sh
    assert "git clean" not in test_sh
    # each run gets a fresh eval script and grading a fresh /parser.py, or no grading (reward 0)
    assert test_sh.index("rm -f /eval.sh") < test_sh.index('cp "$GRADE/eval.sh" /eval.sh')
    assert test_sh.index("rm -rf /parser.py") < test_sh.index('cp "$GRADE/grade41.py" /parser.py')
    assert "parser-copy-failed" in test_sh
    # the grading files are copied, read-only and digested before the patch's code runs
    assert test_sh.index("BEFORE=$(digest)") < test_sh.index("for k in 1 2")
    assert test_sh.index('if [ "$(digest)" != "$BEFORE" ]') < test_sh.index("uv run parser.py")
    assert 'SWEV_TESTS_DIR="$GRADE"' in test_sh
    # both scoring runs go into the bound reward file; nothing the runs wrote stands
    assert '"scoring_run_' in grade and "reward.json" in grade
    assert test_sh.index('rm -f "$OUT/reward.json"') < test_sh.index("uv run parser.py")
