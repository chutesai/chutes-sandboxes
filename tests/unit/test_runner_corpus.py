"""The sandbox runtime's golden trials and runs, mutation corpus, SL-19 intake lines and
release-envelope vectors, run against this package's byte copy of the shared module
(``runners/chutes_sandboxes_runner/sandbox_session.py``).

The fixtures are byte copies of sek8s ``tests/fixtures/sandbox_runner_v1/**`` (the intake
lines and the release envelope) and ``tests/fixtures/sandbox_runner_v3/**`` (the goldens and
mutations; ``tools/sync_shared.py --check --sek8s`` compares them). Every golden reproduces its
stored report and flags through ``check_run_bundle`` and fails no rule; every mutation, applied as
its stored patch to its base view, fails with its named rule and ``first_mismatch`` and changes
exactly the rule results it records (one evaluator).

The corpus's runs have v3 sessions and records for every TD, plus J12's goldens (GR-08 on
SEV-SNP, GR-09) and mutations (M-52 to M-54); their run specs are v8 (v2's shape), and the corpus
holds no v1 form of the runs (a v1 spec verifies by digest only).
"""

from __future__ import annotations

import base64
import copy
import json
from functools import cache

import pytest
from chutes_sandboxes_runner import sandbox_session as ss
from cryptography.hazmat.primitives.asymmetric import x25519

from tests.conftest import REPO_ROOT

CORPUS = REPO_ROOT / "tests" / "fixtures" / "shared" / "sandbox_runner_v1"
CORPUS_V3 = REPO_ROOT / "tests" / "fixtures" / "shared" / "sandbox_runner_v3"
GOLDEN_SCHEMA = "chutes.sandbox-runner-golden.v1"
MUTATION_SCHEMA = "chutes.sandbox-runner-mutation.v1"
GOLDEN_IDS_V3 = sorted(p.stem for p in (CORPUS_V3 / "golden").glob("*.json"))
MUTATION_IDS_V3 = sorted(p.stem for p in (CORPUS_V3 / "mutations").glob("*.json"))


@cache
def _text(kind: str, name: str) -> str:
    return (CORPUS_V3 / kind / f"{name}.json").read_text("ascii")


def load(kind: str, name: str, corpus: str = "v3") -> dict:
    assert corpus == "v3", corpus
    return json.loads(_text(kind, name))


def _parts(pointer: str) -> list[str]:
    assert pointer.startswith("/"), pointer
    return [part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")]


def apply_patch(document, patch: list):
    """The corpus's RFC 6902 subset (add, remove, replace) on a deep copy."""
    document = copy.deepcopy(document)
    for op in patch:
        *parents, last = _parts(op["path"])
        node = document
        for part in parents:
            node = node[int(part)] if isinstance(node, list) else node[part]
        kind = op["op"]
        if isinstance(node, list):
            index = int(last)
            if kind == "add":
                node.insert(index, copy.deepcopy(op["value"]))
            elif kind == "remove":
                del node[index]
            elif kind == "replace":
                node[index] = copy.deepcopy(op["value"])
            else:
                raise ValueError(kind)
        else:
            if kind in ("remove", "replace") and last not in node:
                raise KeyError(op["path"])
            if kind == "remove":
                del node[last]
            elif kind in ("add", "replace"):
                node[last] = copy.deepcopy(op["value"])
            else:
                raise ValueError(kind)
    return document


def changed(base: dict, report: dict) -> list:
    before = {(item["id"], item["trial_id"]): item["result"] for item in base["rules"]}
    return [
        {"id": item["id"], "trial_id": item["trial_id"], "result": item["result"]}
        for item in report["rules"]
        if before.get((item["id"], item["trial_id"])) != item["result"]
    ]


def test_the_corpus_holds_the_brief_s_goldens_and_mutations():
    """The goldens and mutations: GT-01…GT-12 with GT-08b, GT-12b, GT-13a/b/c; GR-01…GR-07;
    M-01…M-51 with M-32b; and J12's GR-08, GR-09 and M-52…M-54."""
    goldens = {f"GT-{n:02d}" for n in range(1, 13)} | {f"GR-{n:02d}" for n in range(1, 10)}
    goldens |= {"GT-08b", "GT-12b", "GT-13a", "GT-13b", "GT-13c"}
    assert set(GOLDEN_IDS_V3) == goldens
    assert set(MUTATION_IDS_V3) == {f"M-{n:02d}" for n in range(1, 55)} | {"M-32b"}


def test_the_mutation_rules_cover_j1_to_j12():
    rules = {load("mutations", mid)["expected"]["rule"] for mid in MUTATION_IDS_V3}
    assert {f"J{n}" for n in range(1, 13)} <= rules


# --- the v3 corpus ---------------------------------------------------------------------------


@pytest.mark.parametrize("gid", GOLDEN_IDS_V3)
def test_v3_golden_passes_through_the_copy(gid):
    document = load("golden", gid, "v3")
    assert document["schema"] == GOLDEN_SCHEMA and document["id"] == gid
    view = document["view"]
    spec = view["spec"]
    assert spec["schema"] == ss.RUN_SPEC_SCHEMA_V8
    assert view["runner"]["session"]["schema"] == ss.SESSION_SCHEMA_V3
    assert view["runner"]["session"]["tee_type"] == spec["tee_type"]
    for entry in view["sandboxes"].values():
        if entry["session"] is not None:
            assert entry["session"]["schema"] == ss.SESSION_SCHEMA_V3
            assert entry["session"]["tee_type"] == spec["tee_type"]
    bundle = ss.check_run_bundle(view)
    report, flags = bundle["crosscheck"], bundle["flags"]
    assert report == document["expected"]["report"]
    assert flags == document["expected"]["flags"]
    assert [rule for rule in report["rules"] if rule["result"] == "fail"] == []
    assert [rule["result"] for rule in report["rules"] if rule["id"] == "J12"] == ["pass"]
    assert ss.crosscheck(view)["rules"] == report["rules"]


def test_the_v3_corpus_runs_both_tees_and_every_request():
    """J12's inputs: SEV-SNP and TDX runs, under ``tee: any`` and a named TEE."""
    pairs = {
        (
            load("golden", gid, "v3")["view"]["spec"]["tee_requested"],
            load("golden", gid, "v3")["view"]["spec"]["tee_type"],
        )
        for gid in GOLDEN_IDS_V3
    }
    assert {("any", "tdx"), ("any", "sev-snp"), ("tdx", "tdx")} <= pairs


@pytest.mark.parametrize("mid", MUTATION_IDS_V3)
def test_v3_mutation_fails_its_named_rule_through_the_copy(mid):
    document = load("mutations", mid, "v3")
    assert document["schema"] == MUTATION_SCHEMA and document["id"] == mid
    base = load("golden", document["base"], "v3")
    view = apply_patch(base["view"], document["patch"])
    assert view != base["view"]
    report = ss.crosscheck(view)
    expected = document["expected"]
    named = [
        rule
        for rule in report["rules"]
        if rule["id"] == expected["rule"] and rule["result"] == expected["result"]
    ]
    assert named, report["rules"]
    assert named[0]["trial_id"] == expected["trial_id"]
    assert named[0]["first_mismatch"] == expected["first_mismatch"]
    assert changed(base["expected"]["report"], report) == expected["changed"]
    assert report["state"] == expected["state"]


@pytest.mark.parametrize("mid", ["M-52", "M-53", "M-54"])
def test_the_j12_mutations_fail_only_j12_through_the_copy(mid):
    expected = load("mutations", mid, "v3")["expected"]
    assert expected["rule"] == "J12" and expected["result"] == "fail"
    assert expected["changed"] == [{"id": "J12", "result": "fail", "trial_id": None}]


# --- SL-19 intake lines ---------------------------------------------------------------------

INTAKE = [
    json.loads(line) for line in (CORPUS / "intake_lines.jsonl").read_text("ascii").splitlines()
]
INTAKE_CASES = sorted({step["case"] for step in INTAKE})


@pytest.mark.parametrize("case", INTAKE_CASES)
def test_intake_lines_replay_through_the_copy(case):
    order = ss.RunnerOrder()
    for step in (item for item in INTAKE if item["case"] == case):
        if step.get("event") == "runner_exit":
            assert [list(item) for item in order.runner_exit()] == step["expect"]
            continue
        line = (
            step["line"].encode("utf-8") if "line" in step else base64.b64decode(step["line_b64"])
        )
        before = json.dumps(order.state(), sort_keys=True)
        try:
            ss.intake_line(order, line, step["step"])
        except ss.IntakeError as exc:
            assert exc.code == step["expect"], (case, step["step"], exc)
            assert json.dumps(order.state(), sort_keys=True) == before
        else:
            assert step["expect"] == "ok", (case, step["step"])


# --- release-envelope vectors (canary keys only) ---------------------------------------------

RELEASE = json.loads((CORPUS / "release_envelope.json").read_text("ascii"))


def _key(name: str) -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(
        bytes.fromhex(RELEASE["sessions"][name]["recipient_private_x25519"])
    )


@pytest.mark.parametrize("vector", RELEASE["valid"], ids=lambda v: v["name"])
def test_release_vectors_open_through_the_copy(vector):
    session = RELEASE["sessions"][vector["session"]]["session"]
    assert ss.release_sha256(vector["release"]) == vector["release_sha256"]
    opened = ss.open_release(vector["release"], session=session, recipient=_key(vector["session"]))
    assert opened == vector["plaintext"]


@pytest.mark.parametrize("vector", RELEASE["refused"], ids=lambda v: v["name"])
def test_release_refusals_through_the_copy(vector):
    session = RELEASE["sessions"][vector["open_with_session"]]["session"]
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(vector["release"], session=session, recipient=_key(vector["open_with_key"]))
    assert caught.value.reason == vector["reason"]
