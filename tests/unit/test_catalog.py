"""The static task list (SL-13) and its checks."""

from __future__ import annotations

import copy
import hashlib
import json

import jsonschema
import pytest

from chutes_sandboxes.catalog import (
    CATALOG_PATH,
    PATCH_TRANSFER_LABEL,
    SHARED_LABEL,
    CatalogError,
    find_set,
    find_task,
    load_catalog,
    validate_catalog,
)
from tests.conftest import EARLIER_TASK_LIST, REPO_ROOT

EVIDENCE = {
    "kind": "model",
    "ref": "sandbox:sbx-0001",
    "reward_micros": 1_000_000,
    "observed_at": "2026-10-09T01:00:00Z",
}


@pytest.fixture
def doc() -> dict:
    return load_catalog()


@pytest.fixture
def x0() -> dict:
    """An earlier served catalog (``EARLIER_TASK_LIST``), from before every set was listed."""
    return json.loads(EARLIER_TASK_LIST.read_text())


def _set(doc: dict, set_id: str) -> dict:
    return next(s for s in doc["sets"] if s["set_id"] == set_id)


def test_catalog_validates(doc) -> None:
    validate_catalog(doc)


def test_candidate_sets_status_and_seeded_lists(doc) -> None:
    ids = {s["set_id"]: s for s in doc["sets"]}
    assert set(ids) >= {"swebench-verified", "terminal-bench-2"}
    assert {s["harness"] for s in doc["sets"]} == {"harbor"}
    assert all(s["status"] == "listed" for s in doc["sets"])  # every set is listed
    assert ids["swebench-verified"]["grading"] == {
        "mode": "patch_transfer",
        "label": PATCH_TRANSFER_LABEL,
    }
    assert ids["terminal-bench-2"]["grading"] == {"mode": "shared", "label": SHARED_LABEL}
    tb2_hosts = [
        {"host": "deb.debian.org", "ports": [80]},
        {"host": "archive.ubuntu.com", "ports": [80]},
        {"host": "security.ubuntu.com", "ports": [80]},
        {"host": "astral.sh", "ports": [443]},
        {"host": "releases.astral.sh", "ports": [443]},
        {"host": "github.com", "ports": [443]},
        {"host": "release-assets.githubusercontent.com", "ports": [443]},
        {"host": "pypi.org", "ports": [443]},
        {"host": "files.pythonhosted.org", "ports": [443]},
        {"host": "cloud.r-project.org", "ports": [443]},
        {"host": "data.rcsb.org", "ports": [443]},
        {"host": "www.rcsb.org", "ports": [443]},
        {"host": "download.pytorch.org", "ports": [443]},
        {"host": "download-r2.pytorch.org", "ports": [443]},
        {"host": "download.qemu.org", "ports": [443]},
        {"host": "huggingface.co", "ports": [443]},
        {"host": "cdn-lfs.huggingface.co", "ports": [443]},
        {"host": "cdn-lfs-us-1.huggingface.co", "ports": [443]},
        {"host": "cas-bridge.xethub.hf.co", "ports": [443]},
        {"host": "opam.ocaml.org", "ports": [443]},
        {"host": "pubchem.ncbi.nlm.nih.gov", "ports": [443]},
        {"host": "www.cs.toronto.edu", "ports": [80, 443]},
        {"host": "www.povray.org", "ports": [80, 443]},
        {"host": "codeload.github.com", "ports": [443]},
        {"host": "s3.amazonaws.com", "ports": [443]},
    ]
    assert ids["terminal-bench-2"]["recommended_allow"] == tb2_hosts
    assert ids["terminal-bench-2"]["grading_hosts"] == tb2_hosts
    assert ids["swebench-verified"]["recommended_allow"] == []
    assert all(s["grading_hosts"] == [] for s in doc["sets"] if s["set_id"] != "terminal-bench-2")


def test_listed_set_without_evidence_fails(doc) -> None:
    oracle = copy.deepcopy(_set(doc, "terminal-bench-2")["tasks"][0]["evidence"])
    assert oracle["kind"] == "oracle"
    for task in _set(doc, "terminal-bench-2")["tasks"]:
        task["evidence"] = None
    _set(doc, "terminal-bench-2")["status"] = "listed"
    with pytest.raises(CatalogError, match="a listed set needs a task with passing evidence"):
        validate_catalog(doc)
    _set(doc, "terminal-bench-2")["tasks"][0]["evidence"] = dict(oracle, reward_micros=999_999)
    with pytest.raises(CatalogError, match="a listed set needs a task with passing evidence"):
        validate_catalog(doc)
    _set(doc, "terminal-bench-2")["tasks"][0]["evidence"] = dict(oracle)
    validate_catalog(doc)
    _set(doc, "terminal-bench-2")["tasks"][0]["evidence"] = dict(EVIDENCE)
    validate_catalog(doc)


@pytest.mark.parametrize("reward", [0, 999_999])
def test_a_hosted_pass_model_evidence_passes_at_any_reward(doc, reward) -> None:
    """Model evidence in a list is a set's hosted pass, which proves the hosted path, not the model;
    it makes a listed set pass at any reward. Oracle evidence still has to reach the threshold
    (test_listed_set_without_evidence_fails)."""
    for task in _set(doc, "terminal-bench-2")["tasks"]:
        task["evidence"] = None
    _set(doc, "terminal-bench-2")["status"] = "listed"
    _set(doc, "terminal-bench-2")["tasks"][0]["evidence"] = dict(EVIDENCE, reward_micros=reward)
    validate_catalog(doc)


def test_task_without_pinned_commit_fails(doc) -> None:
    for bad in ("HEAD", "main", "", "abc"):
        broken = copy.deepcopy(doc)
        _set(broken, "terminal-bench-2")["source"]["pin"] = bad
        with pytest.raises(jsonschema.ValidationError):
            validate_catalog(broken)


def test_evidence_without_ref_fails(doc) -> None:
    ev = dict(EVIDENCE)
    del ev["ref"]
    _set(doc, "terminal-bench-2")["tasks"][0]["evidence"] = ev
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)


def test_grading_hosts_on_patch_transfer_fails(doc) -> None:
    s = _set(doc, "swebench-verified")
    s["recommended_allow"] = [{"host": "pypi.org", "ports": [443]}]
    s["grading_hosts"] = [{"host": "pypi.org", "ports": [443]}]
    with pytest.raises((CatalogError, jsonschema.ValidationError)):
        validate_catalog(doc)


def test_grading_host_outside_recommended_allow_fails(doc) -> None:
    s = _set(doc, "terminal-bench-2")
    s["recommended_allow"] = [{"host": "pypi.org", "ports": [443]}]
    s["grading_hosts"] = [{"host": "files.pythonhosted.org", "ports": [443]}]
    with pytest.raises(CatalogError):
        validate_catalog(doc)


@pytest.mark.parametrize("field", ["recommended_allow", "grading_hosts"])
def test_star_in_either_field_fails(doc, field) -> None:
    s = _set(doc, "terminal-bench-2")
    s["recommended_allow"] = [{"host": "pypi.org", "ports": [443]}]
    s[field] = [{"host": "*", "ports": [443]}]
    with pytest.raises((CatalogError, jsonschema.ValidationError)):
        validate_catalog(doc)


def test_shared_harbor_set_with_grading_hosts_passes(doc) -> None:
    s = _set(doc, "terminal-bench-2")
    s["recommended_allow"] = [{"host": "*.pythonhosted.org", "ports": [443]}]
    s["grading_hosts"] = [{"host": "files.pythonhosted.org", "ports": [443]}]
    validate_catalog(doc)


def test_platform_endpoint_in_recommended_allow_fails(doc) -> None:
    """Checked against the stack's document, given explicitly or configured."""
    from tests.fakes.fake_api import PLATFORM_ENDPOINTS

    _set(doc, "terminal-bench-2")["recommended_allow"] = [{"host": "metadata.google.internal"}]
    with pytest.raises(CatalogError, match="platform_endpoint"):
        validate_catalog(doc, platform=PLATFORM_ENDPOINTS)


def test_platform_endpoint_in_recommended_allow_fails_when_configured(
    doc, configured_platform
) -> None:
    _set(doc, "terminal-bench-2")["recommended_allow"] = [{"host": "metadata.google.internal"}]
    with pytest.raises(CatalogError, match="platform_endpoint"):
        validate_catalog(doc)


def test_wrong_label_fails(doc) -> None:
    _set(doc, "terminal-bench-2")["grading"]["label"] = "graded"
    with pytest.raises(CatalogError):
        validate_catalog(doc)


def test_find_set_and_task(doc) -> None:
    s = find_set(doc, "terminal-bench-2")
    assert find_task(s, "fix-git")["task_id"] == "fix-git"
    with pytest.raises(CatalogError):
        find_set(doc, "nope")
    with pytest.raises(CatalogError):
        find_task(s, "nope")


def test_catalog_file_is_formatted() -> None:
    text = CATALOG_PATH.read_text()
    assert text == json.dumps(json.loads(text), indent=2) + "\n"


# ------------------------------------------------------------------------ image identities

BUILD = {
    "repository": "sandbox/tasks/terminal-bench-2/regex-log/agent_ready",
    "manifest_digest": "sha256:" + "2" * 64,
    "build_record_sha256": "a" * 64,
    "upstream_reference": "docker.io/alexgshaw/regex-log:20251031",
}
IMPORT = {
    "repository": "sandbox/docker.io/swebench/swesmith.x86_64.oauthlib",
    "manifest_digest": "sha256:" + "3" * 64,
    "build_record_sha256": None,
    "upstream_reference": "docker.io/swebench/swesmith.x86_64.oauthlib:latest",
}


def test_image_source_forms() -> None:
    from chutes_sandboxes.catalog import create_fields, image_source

    assert image_source(BUILD) == ("build_ref", "a" * 64)
    assert image_source(IMPORT) == ("image", f"{IMPORT['repository']}@{IMPORT['manifest_digest']}")
    assert image_source(None) is None
    assert create_fields(("build_ref", "a" * 64)) == {"build_ref": "a" * 64}
    assert create_fields(image_source(IMPORT)) == {
        "image": IMPORT["repository"] + "@sha256:" + "3" * 64
    }
    with pytest.raises(ValueError):
        create_fields(("dict", "x"))


def test_every_listed_entry_of_the_installed_catalog_maps_to_its_exact_identity(doc) -> None:
    """Every listed build entry gives its own record sha (agent and grader), every import its
    repository@digest; a null entry gives None. Nothing ever yields the dict form."""
    from chutes_sandboxes.catalog import task_images

    seen = 0
    for item in doc["sets"]:
        for task in item["tasks"]:
            images = task_images(item, task["task_id"])
            for role, field in (("agent", "image"), ("grader", "grader_image")):
                entry = task.get(field)
                if entry is None:
                    assert images[role] is None
                elif entry["build_record_sha256"]:
                    assert images[role] == ("build_ref", entry["build_record_sha256"])
                    seen += 1
                else:
                    assert images[role] == (
                        "image",
                        f"{entry['repository']}@{entry['manifest_digest']}",
                    )
    assert seen >= 5  # 3 TB2 builds and pytest-5809's agent and grader at the pin


def test_listed_task_source_refuses_before_any_sandbox(x0) -> None:
    from chutes_sandboxes.catalog import listed_task_source
    from chutes_sandboxes.errors import ChutesRequestError

    tb2 = _set(x0, "terminal-bench-2")
    regex = next(t for t in tb2["tasks"] if t["task_id"] == "regex-log")
    assert listed_task_source(x0, "terminal-bench-2", "regex-log") == (
        "build_ref",
        regex["image"]["build_record_sha256"],
    )
    with pytest.raises(ChutesRequestError) as info:
        listed_task_source(x0, "terminal-bench-2", "not-a-task")
    assert info.value.error_code == "task_not_listed"
    with pytest.raises(ChutesRequestError) as info:
        listed_task_source(x0, "terminal-bench-2", "fix-git")  # listed, image null
    assert info.value.error_code == "image_build_required"
    with pytest.raises(ChutesRequestError) as info:
        listed_task_source(x0, "no-such-set", "regex-log")
    assert info.value.error_code == "task_not_listed"


def _with_entries(doc: dict, *entries: dict) -> dict:
    tb2 = _set(doc, "terminal-bench-2")
    for index, entry in enumerate(entries):
        tb2["tasks"].append(
            {"task_id": f"extra-{index}", "image": entry, "grader_image": None, "evidence": None}
        )
    return doc


def test_upstream_build_source_matches_normalised_references_of_builds_only(x0) -> None:
    from chutes_sandboxes.catalog import upstream_build_source

    x0 = _with_entries(x0, BUILD, IMPORT)
    assert upstream_build_source(x0, "alexgshaw/regex-log:20251031") == ("build_ref", "a" * 64)
    assert upstream_build_source(x0, "docker.io/alexgshaw/regex-log:20251031") == (
        "build_ref",
        "a" * 64,
    )
    assert upstream_build_source(x0, "python:3.12-slim") is None
    # An import's upstream reference is not a build: the image goes as given (the API resolves it).
    assert upstream_build_source(x0, "swebench/swesmith.x86_64.oauthlib") is None
    assert upstream_build_source(x0, "Not A Reference") is None


def test_two_listed_builds_with_one_upstream_reference_are_ambiguous(doc) -> None:
    from chutes_sandboxes.catalog import upstream_build_source
    from chutes_sandboxes.errors import ChutesRequestError

    other = dict(BUILD, build_record_sha256="b" * 64)
    doc = _with_entries(doc, BUILD, dict(BUILD), other)
    with pytest.raises(ChutesRequestError) as info:
        upstream_build_source(doc, "alexgshaw/regex-log:20251031")
    assert info.value.error_code == "image_ambiguous"


# ----------------------------------------------------------------- SL-13's evidence keys

REGEX_SHA = "a7e12b221dbff1afb08b89fb0ba3a7be69c4363d09fe47835d39cc1ad12db97b"


def _regex_entry(doc: dict) -> dict:
    return next(t for t in _set(doc, "terminal-bench-2")["tasks"] if t["task_id"] == "regex-log")


def _key(doc: dict, **changes) -> dict:
    image = _regex_entry(doc)["image"]
    key = {
        "task_id": "regex-log",
        "tree_sha256": "c" * 64,
        "agent_image": {
            "kind": "build",
            "repository": image["repository"],
            "manifest_digest": image["manifest_digest"],
            "build_record_sha256": image["build_record_sha256"],
        },
        "grader_image": None,
        "runtime": {
            "release_id": "r2",
            "measurement_name": "cpu-r2",
            "pin_set_sha256": "d" * 64,
            "tee_type": "tdx",
        },
        "plans": {"agent": "e" * 64, "grader": None},
        "runner": None,
        "bundle_sha256": None,
    }
    key.update(changes)
    return key


def _oracle(key: dict | None) -> dict:
    evidence = dict(EVIDENCE, kind="oracle", ref="sandbox:sbx-0002")
    if key is not None:
        evidence["key"] = key
    return evidence


def test_every_set_needs_excluded_tasks(doc) -> None:
    del _set(doc, "terminal-bench-2")["excluded_tasks"]
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)


def test_oracle_evidence_needs_its_key_and_only_oracle_evidence_carries_one(x0) -> None:
    assert _regex_entry(x0)["image"]["build_record_sha256"] == REGEX_SHA
    _regex_entry(x0)["evidence"] = _oracle(_key(x0))
    validate_catalog(x0)
    _regex_entry(x0)["evidence"] = _oracle(None)
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(x0)
    with pytest.raises(CatalogError, match="needs its key"):
        validate_catalog(x0, schema={"type": "object"})
    _regex_entry(x0)["evidence"] = dict(EVIDENCE, key=_key(x0))
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(x0)
    with pytest.raises(CatalogError, match="only oracle evidence"):
        validate_catalog(x0, schema={"type": "object"})


@pytest.mark.parametrize(
    "runtime",
    [
        {"release_id": "r2", "measurement_name": "cpu-r2", "pin_set_sha256": "d" * 64},
        {
            "release_id": "r2",
            "measurement_name": "cpu-r2",
            "pin_set_sha256": "d" * 64,
            "tee_type": "amd",
        },
        {
            "release_id": "r2",
            "measurement_name": "cpu-r2",
            "pin_set_sha256": "d" * 64,
            "tee_type": None,
        },
    ],
    ids=["no-tee", "unknown-tee", "null-tee"],
)
def test_the_key_runtime_names_its_tee(x0, runtime) -> None:
    """An evidence key's runtime carries the TEE of the TD it came from, ``tdx`` or ``sev-snp``, as
    the sandbox API's ``KeyRuntime`` requires; a key without it, or with another value, is refused
    by the schema. Both TEEs validate."""
    for tee in ("tdx", "sev-snp"):
        _regex_entry(x0)["evidence"] = _oracle(_key(x0, runtime=dict(runtime, tee_type=tee)))
        validate_catalog(x0)
    _regex_entry(x0)["evidence"] = _oracle(_key(x0, runtime=runtime))
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(x0)


def test_every_key_of_the_installed_list_is_a_tdx_key() -> None:
    """The one-time rewrite of ``catalog/sets.json``. Every evidence key came
    from a TDX TD and carries ``runtime.tee_type: "tdx"``; the file is still in the generator's
    form (``generate.sets_bytes``)."""
    raw = CATALOG_PATH.read_bytes()
    doc = json.loads(raw)
    keys = [
        task["evidence"]["key"]
        for item in doc["sets"]
        for task in item["tasks"]
        if task.get("evidence") and task["evidence"].get("key")
    ]
    assert len(keys) == 536
    assert {key["runtime"]["tee_type"] for key in keys} == {"tdx"}
    assert all(list(key["runtime"]) == sorted(key["runtime"]) for key in keys)
    assert (json.dumps(doc, indent=2) + "\n").encode() == raw


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"task_id": "fix-git"}, "names another task"),
        (
            {
                "agent_image": {
                    "kind": "build",
                    "repository": "sandbox/tasks/terminal-bench-2/regex-log/agent_ready",
                    "manifest_digest": "sha256:" + "2" * 64,
                    "build_record_sha256": "b" * 64,
                }
            },
            "agent image",
        ),
        (
            {
                "grader_image": {
                    "kind": "build",
                    "repository": "sandbox/tasks/terminal-bench-2/regex-log/grader_ready",
                    "manifest_digest": "sha256:" + "2" * 64,
                    "build_record_sha256": "b" * 64,
                }
            },
            "grader image",
        ),
    ],
)
def test_the_key_names_its_own_entry(doc, changes, message) -> None:
    """The sandbox API's start check: the key's task id and identities are the entry's own."""
    _regex_entry(doc)["evidence"] = _oracle(_key(doc, **changes))
    with pytest.raises(CatalogError, match=message):
        validate_catalog(doc)


def _excluded(task_id, reason="not_seeded", upstream=None, detail="x") -> dict:
    return {"task_id": task_id, "upstream_reference": upstream, "reason": reason, "detail": detail}


def test_excluded_tasks_rules(x0) -> None:
    tb2 = _set(x0, "terminal-bench-2")
    tb2["excluded_tasks"] = [_excluded("train-fasttext")]
    validate_catalog(x0)
    tb2["excluded"]["other"] = 1
    validate_catalog(x0)
    tb2["excluded"]["other"] = 2
    with pytest.raises(CatalogError, match="excluded.other"):
        validate_catalog(x0)
    tb2["excluded"]["other"] = None
    for bad, error in (
        (_excluded("regex-log"), CatalogError),  # listed and excluded
        (_excluded("a", upstream="docker.io/x/y:1"), jsonschema.ValidationError),
        (_excluded(None), jsonschema.ValidationError),
        (_excluded("a", reason="flaky"), jsonschema.ValidationError),
        (_excluded("a", detail="d" * 257), jsonschema.ValidationError),
    ):
        tb2["excluded_tasks"] = [bad]
        with pytest.raises(error):
            validate_catalog(x0)
    tb2["excluded_tasks"] = [_excluded(None, upstream="docker.io/x/y:1")]
    tb2["excluded_tasks"] += [_excluded("a"), _excluded(None, upstream="docker.io/x/y:2")]
    validate_catalog(x0)
    for again in (_excluded("a", detail="y"), _excluded(None, upstream="docker.io/x/y:1")):
        tb2["excluded_tasks"].append(again)
        with pytest.raises(CatalogError, match="is excluded twice"):
            validate_catalog(x0)
        tb2["excluded_tasks"].pop()
    tb2["excluded_tasks"] = [_excluded(None, upstream="docker.io/x/y:1")]
    validate_catalog(x0)


def test_the_exclusion_reasons_are_the_schemas() -> None:
    from chutes_sandboxes.catalog import EXCLUSION_REASONS, SCHEMA_PATH

    schema = json.loads(SCHEMA_PATH.read_text())
    assert tuple(schema["$defs"]["excluded_task"]["properties"]["reason"]["enum"]) == (
        EXCLUSION_REASONS
    )


def _sized(doc: dict, listed: int, excluded: int) -> dict:
    """swebench-verified (patch_transfer) with ``listed`` entries copied from its first, renamed
    and without evidence (``in_progress``), and ``excluded`` tasks ``not_seeded``."""
    item = _set(doc, "swebench-verified")
    template = copy.deepcopy(item["tasks"][0])
    template["evidence"] = None
    item["status"] = "in_progress"
    item["tasks"] = [{**copy.deepcopy(template), "task_id": f"pro-{n:04d}"} for n in range(listed)]
    item["excluded_tasks"] = [_excluded(f"x-{n:04d}") for n in range(excluded)]
    item["excluded"]["other"] = None
    return doc


def test_the_per_set_caps_hold_pro_v2_with_headroom(x0) -> None:
    """A set lists up to 1,000 tasks and excludes up to 1,000 (SWE-bench Pro V2's 642 fit, also all
    excluded before admission)."""
    from chutes_sandboxes.catalog import SCHEMA_PATH

    schema = json.loads(SCHEMA_PATH.read_text())
    node = schema["$defs"]["set"]["properties"]
    assert node["tasks"]["maxItems"] == node["excluded_tasks"]["maxItems"] == 1000
    for listed, excluded in ((642, 0), (0, 642), (1000, 1000)):
        validate_catalog(_sized(copy.deepcopy(x0), listed, excluded))
    for listed, excluded in ((1001, 0), (0, 1001)):
        with pytest.raises(jsonschema.ValidationError, match="is too long"):
            validate_catalog(_sized(copy.deepcopy(x0), listed, excluded))


def test_evidence_tree_per_set(tmp_path) -> None:
    """One function; a Harbor task directory's tree (the builder's). A set of another
    harness has none."""
    from chutes_sandboxes.catalog import evidence_tree
    from chutes_sandboxes.tree import tree_sha256

    task = tmp_path / "regex-log"
    (task / "tests").mkdir(parents=True)
    (task / "task.toml").write_text("version = '1.0'\n")
    (task / "tests" / "test.sh").write_text("echo ok\n")
    assert evidence_tree("harbor", "terminal-bench-2", task_dir=task) == tree_sha256(task)
    with pytest.raises(CatalogError, match="needs the task directory"):
        evidence_tree("harbor", "terminal-bench-2")
    with pytest.raises(CatalogError, match="has no evidence tree"):
        evidence_tree("qa", "gpqa", task_dir=task)


# ------------------------------------------------------- online grading and the precise reasons

# A task's grading network: {label: "online_grading", hosts, reason}.
ONLINE = [{"host": "httpbin.org", "ports": [80, 443]}, {"host": "www.google.com", "ports": [443]}]
REASON = "the tests call httpbin.org and www.google.com while they grade"
CANDIDATE = REPO_ROOT / "tests/fixtures/catalog/x1/candidate.json"


def _network(hosts=None, **changes) -> dict:
    return {
        "label": "online_grading",
        "hosts": copy.deepcopy(ONLINE if hosts is None else hosts),
        "reason": REASON,
        **changes,
    }


def _online(doc: dict, set_id: str = "swebench-verified", network=None) -> dict:
    """The set's first task with ``grading_network`` (``_network()`` unless ``network``)."""
    task = _set(doc, set_id)["tasks"][0]
    task["grading_network"] = _network() if network is None else network
    return task


def test_a_patch_transfer_task_may_carry_its_grading_network(doc) -> None:
    """The optional task object, independent of the set's R (swebench-verified's is []) and
    grading_hosts."""
    assert _set(doc, "swebench-verified")["recommended_allow"] == []
    _online(doc)
    validate_catalog(doc)
    sixteen = [{"host": f"h{n:02d}.example.com", "ports": [443]} for n in range(16)]
    _online(doc, network=_network(sixteen, reason="r" * 256))
    validate_catalog(doc)
    _online(doc, network=_network([{"host": "httpbin.org", "ports": [80, 443, 8080, 8443]}]))
    validate_catalog(doc)


SCHEMA = jsonschema.ValidationError


@pytest.mark.parametrize(
    ("network", "error", "needle"),
    [
        (ONLINE, SCHEMA, "is not of type 'object'"),
        ({k: v for k, v in _network().items() if k != "reason"}, SCHEMA, "'reason' is a required"),
        (_network(extra=1), SCHEMA, "Additional"),
        (_network(label="online"), SCHEMA, "'online_grading' was expected"),
        (_network(reason=""), SCHEMA, "should be non-empty"),
        (_network(reason="r" * 257), SCHEMA, "is too long"),
        (_network([]), SCHEMA, "should be non-empty"),
        (
            _network([{"host": f"h{n:02d}.example.com", "ports": [443]} for n in range(17)]),
            SCHEMA,
            "is too long",
        ),
        (_network([{"host": "*.example.com", "ports": [443]}]), SCHEMA, "does not match"),
        (_network([{"host": "*", "ports": [443]}]), SCHEMA, "does not match"),
        (_network([{"host": "localhost", "ports": [443]}]), SCHEMA, "does not match"),
        (_network([{"host": "httpbin.org"}]), SCHEMA, "'ports' is a required"),
        (_network([{"host": "httpbin.org", "ports": []}]), SCHEMA, "should be non-empty"),
        (
            _network([{"host": "httpbin.org", "ports": [80, 443, 8080, 8443, 9000]}]),
            SCHEMA,
            "is too long",
        ),
        (_network([{"host": "httpbin.org", "ports": [443], "path": "/"}]), SCHEMA, "Additional"),
        (_network([{"host": "10.0.0.1", "ports": [443]}]), CatalogError, "not_hostname"),
        (_network([{"host": "httpbin.org", "ports": [443, 80]}]), CatalogError, "ascending"),
        (
            _network(
                [{"host": "httpbin.org", "ports": [80]}, {"host": "httpbin.org", "ports": [443]}]
            ),
            CatalogError,
            "names a host twice",
        ),
        (_network(list(reversed(ONLINE))), CatalogError, "canonical order"),
    ],
    ids=[
        "list-form",
        "no-reason",
        "extra-key",
        "other-label",
        "empty-reason",
        "long-reason",
        "no-hosts",
        "17-hosts",
        "suffix-rule",
        "star",
        "one-label",
        "default-ports",
        "no-ports",
        "5-ports",
        "unknown-key",
        "ip-literal",
        "ports-descending",
        "host-twice",
        "unsorted",
    ],
)
def test_a_grading_network_outside_its_limits_is_refused(doc, network, error, needle) -> None:
    _online(doc, network=network)
    with pytest.raises(error, match=needle):
        validate_catalog(doc)


@pytest.mark.parametrize("set_id", ["terminal-bench-2"])
def test_a_grading_network_is_refused_on_any_other_sets_task(doc, set_id) -> None:
    """Shared-mode Harbor tasks never carry it: their graders are not a patch-transfer grader.
    The rule also holds without the JSON schema's check."""
    _online(doc, set_id)
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    with pytest.raises(CatalogError, match="patch-transfer Harbor set's task only"):
        validate_catalog(doc, schema={"type": "object"})


def test_a_grading_network_is_refused_on_a_set(doc) -> None:
    item = _set(doc, "swebench-verified")
    item["grading_network"] = _network()
    with pytest.raises(jsonschema.ValidationError, match="Additional"):
        validate_catalog(doc)


def _excluded_online(doc: dict, set_id: str = "swebench-verified", **changes) -> dict:
    """The set's one excluded entry, ``grading_needs_network`` with ``_network()`` (``changes``
    replace its fields)."""
    item = _set(doc, set_id)
    entry = {
        **_excluded("x-online", reason="grading_needs_network"),
        "grading_network": _network(),
        **changes,
    }
    item["excluded_tasks"] = [entry]
    item["excluded"]["other"] = None
    return entry


def test_an_excluded_grading_needs_network_entry_may_carry_its_grading_network(doc) -> None:
    """The signed hosts a re-admission oracle run of the task grades with, on its excluded entry
    when the reason is grading_needs_network; such an entry gives the task's grader plan
    (``grader_entry``)."""
    from chutes_sandboxes import plans
    from chutes_sandboxes.catalog import grader_entry

    entry = _excluded_online(doc)
    validate_catalog(doc)
    item = _set(doc, "swebench-verified")
    assert grader_entry(item, "x-online") is entry
    assert plans.grader_plan(entry)["agent"] == {"allow": ONLINE}
    _excluded_online(doc, grading_network=_network([{"host": "httpbin.org", "ports": [443]}]))
    validate_catalog(doc)


@pytest.mark.parametrize(
    ("changes", "error", "needle"),
    [
        ({"reason": "not_seeded"}, SCHEMA, "'grading_needs_network' was expected"),
        ({"reason": "oracle_failed"}, SCHEMA, "'grading_needs_network' was expected"),
        ({"task_id": None, "upstream_reference": "up-1"}, SCHEMA, "is not of type 'string'"),
        ({"grading_network": ONLINE}, SCHEMA, "is not of type 'object'"),
        ({"grading_network": _network(reason="")}, SCHEMA, "should be non-empty"),
        ({"grading_network": _network(list(reversed(ONLINE)))}, CatalogError, "canonical order"),
        (
            {"grading_network": _network([{"host": "10.0.0.1", "ports": [443]}])},
            CatalogError,
            "not_hostname",
        ),
    ],
    ids=[
        "not-seeded",
        "oracle-failed",
        "no-task-id",
        "list-form",
        "empty-reason",
        "unsorted",
        "ip",
    ],
)
def test_an_excluded_entrys_grading_network_is_refused_unless_it_needs_network(
    doc, changes, error, needle
) -> None:
    """Refused with any other reason, without the task's own id, and outside a
    grading network's limits, by the schema and by ``validate_catalog``'s own rules."""
    _excluded_online(doc, **changes)
    with pytest.raises(error, match=needle):
        validate_catalog(doc)


@pytest.mark.parametrize(
    ("changes", "needle"),
    [
        ({"reason": "not_seeded"}, "only with the reason grading_needs_network"),
        ({"task_id": None, "upstream_reference": "up-1"}, "names its task"),
    ],
    ids=["other-reason", "no-task-id"],
)
def test_an_excluded_entrys_place_rules_hold_without_the_schema(doc, changes, needle) -> None:
    _excluded_online(doc, **changes)
    with pytest.raises(CatalogError, match=needle):
        validate_catalog(doc, schema={"type": "object"})


def test_an_excluded_grading_network_is_refused_on_any_other_sets_entry(x0) -> None:
    """A shared-mode set's excluded entry never carries it, whatever its reason."""
    _excluded_online(x0, "terminal-bench-2", task_id="train-fasttext-x")
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(x0)
    with pytest.raises(CatalogError, match="patch-transfer Harbor set's task only"):
        validate_catalog(x0, schema={"type": "object"})


def test_the_grader_entry_is_the_listed_or_the_grading_needs_network_one(doc) -> None:
    """``grader_entry``: the listed entry first; else the excluded grading_needs_network entry;
    never an excluded entry of another reason; None for an unknown task or malformed input."""
    from chutes_sandboxes.catalog import grader_entry

    item = _set(doc, "swebench-verified")
    listed = item["tasks"][0]
    assert grader_entry(item, listed["task_id"]) is listed
    item["excluded_tasks"] = [
        {**_excluded("x-other", reason="oracle_failed")},
        {**_excluded("x-online", reason="grading_needs_network"), "grading_network": _network()},
    ]
    assert grader_entry(item, "x-online") is item["excluded_tasks"][1]
    assert grader_entry(item, "x-other") is None
    assert grader_entry(item, "unknown") is None
    assert grader_entry(None, "x-online") is None
    assert grader_entry({"tasks": "x", "excluded_tasks": [1]}, "x-online") is None


def test_a_grading_network_never_names_a_platform_endpoint(doc, configured_platform) -> None:
    _online(doc, network=_network([{"host": "metadata.google.internal", "ports": [80]}]))
    with pytest.raises(CatalogError, match="platform_endpoint"):
        validate_catalog(doc)


def _candidate() -> dict:
    return json.loads(CANDIDATE.read_text())


@pytest.mark.parametrize("set_id", ["swebench-verified", "terminal-bench-2"])
def test_a_candidate_task_never_carries_a_grading_network(tmp_path, set_id) -> None:
    """No run takes grader hosts from the caller, so the candidate catalog's task has no such field,
    on any set (the schema refuses it), and the pinned reader refuses a candidate that carries
    it."""
    from chutes_sandboxes.catalog import load_catalog_file, validate_candidate

    doc = _candidate()
    validate_candidate(doc)
    _online(doc, set_id)
    with pytest.raises(SCHEMA, match="Additional properties"):
        validate_candidate(doc)
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(CatalogError, match="Additional properties"):
        load_catalog_file(path, hashlib.sha256(path.read_bytes()).hexdigest())


def test_the_evidence_keys_grader_plan_is_the_tasks() -> None:
    """``expected_plans``: an offline task's grader plan digest is the ``none`` plan's, as before
    (``hosted_plan``'s grader plan under any R); a task with a grading network has that
    network's plan's, whatever R is."""
    from chutes_sandboxes import plans
    from chutes_sandboxes.catalog import expected_plans

    none = plans.plan_sha256(plans.hosted_plan("harbor", "grader", "patch_transfer", []))
    for allow in ([], [{"host": "pypi.org", "ports": [443]}]):
        offline = expected_plans("harbor", "patch_transfer", allow)
        assert offline["grader"] == none
        assert expected_plans("harbor", "patch_transfer", allow, {"task_id": "t"}) == offline
        online = expected_plans("harbor", "patch_transfer", allow, {"grading_network": _network()})
        assert online["agent"] == offline["agent"]
        assert online["grader"] == plans.plan_sha256(
            {"schema": plans.SCHEMA, "setup": None, "agent": {"allow": ONLINE}, "grading": None}
        )
    assert expected_plans("harbor", "shared", [])["grader"] is None


def test_the_precise_reasons_are_listed_and_placed_by_precedence(x0) -> None:
    """sandbox_restriction, upstream_drift and grading_needs_network join the
    enum (the schema's, by ``test_the_exclusion_reasons_are_the_schemas``). The generator's five
    hard outcome reasons stay first; grading_needs_network follows grading_host_denied; the two a
    fact gives only for an oracle failure precede the known-issue and oracle_failed reasons."""
    from chutes_sandboxes import catalog

    reasons = catalog.EXCLUSION_REASONS
    assert reasons[:5] == (
        "leak_check_refused",
        "image_too_large",
        "payload_too_large",
        "build_failed",
        "hub_tree_differs_from_pin",
    )
    assert reasons.index(catalog.GRADING_NEEDS_NETWORK) == reasons.index("grading_host_denied") + 1
    assert (
        reasons.index("oracle_host_not_folded")
        < reasons.index(catalog.SANDBOX_RESTRICTION)
        < reasons.index(catalog.UPSTREAM_DRIFT)
        < reasons.index("upstream_known_oracle_issue")
        < reasons.index("oracle_failed")
    )
    # The two shape facts follow the five hard outcome reasons.
    assert reasons[5:7] == (catalog.MULTI_CONTAINER, catalog.GPU_REQUIRED)
    assert len(set(reasons)) == len(reasons) == 18
    tb2 = _set(x0, "terminal-bench-2")
    for reason in (
        catalog.SANDBOX_RESTRICTION,
        catalog.UPSTREAM_DRIFT,
        catalog.GRADING_NEEDS_NETWORK,
    ):
        tb2["excluded_tasks"] = [_excluded("train-fasttext-x", reason=reason)]
        validate_catalog(x0)


def test_a_signed_entrys_grading_network_is_checked_by_the_lists_own_rules(doc) -> None:
    """``grading_network_entry_problem``, the offline verifier's check of
    a signed entry: None without the key or with a valid one; the list's refusal otherwise (its
    place and its shape), and an unreadable set or entry is refused."""
    from chutes_sandboxes.catalog import grading_network_entry_problem

    swe, tb2 = _set(doc, "swebench-verified"), _set(doc, "terminal-bench-2")
    task = copy.deepcopy(swe["tasks"][0])
    assert grading_network_entry_problem(swe, task) is None
    task["grading_network"] = _network()
    assert grading_network_entry_problem(swe, task) is None
    assert "patch-transfer Harbor set's task only" in grading_network_entry_problem(tb2, task)
    task["grading_network"] = _network([{"host": "httpbin.org"}])
    assert "exactly {host, ports}" in grading_network_entry_problem(swe, task)
    assert "unreadable" in grading_network_entry_problem({"harness": "harbor"}, task)
    assert "unreadable" in grading_network_entry_problem(swe, {"grading_network": _network()})
    assert grading_network_entry_problem(swe, "not an entry") is None
    # An excluded entry's, only with the reason grading_needs_network.
    entry = {**_excluded("x-1", reason="grading_needs_network"), "grading_network": _network()}
    assert grading_network_entry_problem(swe, entry, excluded=True) is None
    assert "patch-transfer Harbor" in grading_network_entry_problem(tb2, entry, excluded=True)
    entry["reason"] = "not_seeded"
    problem = grading_network_entry_problem(swe, entry, excluded=True)
    assert "only with the reason grading_needs_network" in problem
