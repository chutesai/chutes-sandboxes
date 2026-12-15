"""The shared batch vectors: ``tests/fixtures/shared/batch_rules_v1.json`` and
``tests/fixtures/shared/batch_rules_v3.json``.

    python tools/batch_vectors.py --write     # regenerate the files from the cases below
    python tools/batch_vectors.py --check     # fail when a file differs from the cases

Each file records each case's input and what ``chutes_sandboxes.batch_rules`` gives for it.
chutes-api holds a byte copy of the module (``api/sandbox/batch_rules.py``) and of these files
(``tests/vectors/sandbox_batch/``) and runs every case against its copy: both sides resolve,
derive nonces, classify trials and apply the re-run rules identically.

The v1 file keeps its bytes: its cases are still rendered from this module (``--check`` compares
them), and it names the module that first rendered them (``V1_MODULE_SHA256``). The v3 file holds
``provider_rerun_v3``'s cases (the not-scored classifier's forms, each re-run kind and budget, the
appearance checks, outcomes and the score), each v1 file re-run case's trial under v3, and the
sha256 of this module, which chutes-api's copy test compares. Shared module revision 6 adds to it
each re-run case's decision under the ``sealed`` open-wait reading (``expect_sealed``) and the QA
batch cases: ``resolve_items``, descriptors with ``settings.qa`` and a QA trial's stop.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from chutes_sandboxes import batch_rules as br  # noqa: E402

OUT = ROOT / "tests" / "fixtures" / "shared" / "batch_rules_v1.json"
OUT_V3 = ROOT / "tests" / "fixtures" / "shared" / "batch_rules_v3.json"
MODULE = ROOT / "src" / "chutes_sandboxes" / "batch_rules.py"
SCHEMA = "chutes.sandbox-batch-rules-vectors.v1"
SCHEMA_V3 = "chutes.sandbox-batch-rules-vectors.v3"
# The module that rendered the v1 file's cases: the v1 file names it, so
# its bytes stay as clients and chutes-api hold them; this module's digest is in the v3 file.
V1_MODULE_SHA256 = "11fa61aa6cb13f4a71e70f1799df65440499a71dfd933e7f624c31ee47a8f22c"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def task_list_bytes() -> bytes:
    """A small catalog: a SWE-bench Verified-style set (ids carry the repo), a SWE-bench
    Pro-style set, a Terminal-Bench-style set with ``meta`` on every task and one whose tasks
    carry no ``meta``."""

    def task(task_id, meta=None):
        out = {"task_id": task_id, "image": None, "grader_image": None, "evidence": None}
        if meta is not None:
            out["meta"] = meta
        return out

    verified = [
        "astropy__astropy-12907",
        "django__django-11099",
        "django__django-11133",
        "pytest-dev__pytest-6202",
        "pytest-dev__pytest-7205",
        "scikit-learn__scikit-learn-10297",
        "sphinx-doc__sphinx-8265",
        "psf__requests-1142",
    ]
    pro = [
        "instance_NodeBB__NodeBB-76c6e30282906ac664f2c9278fc90999b27b1f48-vd59a5728dfc977f44533186ace531248c2917516",
        "instance_flipt-io__flipt-5aef5a14890aa145c22d864a834694bae3a6f112",
        "instance_internetarchive__openlibrary-3f7db6bbbcc7c418b3db72d157c6aed1d45b2ccf-vnan",
        "instance_tutao__tutanota-f373ac3808deefce8183dad8d16729839cc330c1-v2939aa9f4356f0dc9f523ee5ce19d09e08ab979b",
    ]
    tb = [
        ("log-summary-date-ranges", {"category": "data-processing", "difficulty": "medium"}),
        ("openssl-selfsigned-cert", {"category": "security", "difficulty": "easy"}),
        ("regex-log", {"category": "data-processing", "difficulty": "hard"}),
        ("sqlite-db-truncate", {"category": "debugging", "difficulty": "medium"}),
        ("fix-git", {"category": "software-engineering", "difficulty": "easy"}),
    ]
    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "sets": [
            {"set_id": "swebench-verified", "tasks": [task(t) for t in verified]},
            {"set_id": "swebench-pro", "tasks": [task(t) for t in pro]},
            {"set_id": "terminal-bench-2", "tasks": [task(t, m) for t, m in tb]},
            {"set_id": "terminal-bench-plain", "tasks": [task(t) for t, _m in tb]},
        ],
    }
    return (json.dumps(document, indent=1) + "\n").encode()


def _selection(set_id: str, select: dict, sha: str, sequence: int = 4) -> dict:
    return {
        "set_id": set_id,
        "catalog": {"sequence": sequence, "task_list_sha256": sha},
        "select": select,
    }


def resolve_cases(raw: bytes) -> list[dict]:
    sha = hashlib.sha256(raw).hexdigest()
    seed = "5eed" * 8
    cases = [
        ("all", _selection("swebench-verified", {"kind": "all"}, sha)),
        (
            "filter repos",
            _selection(
                "swebench-verified",
                {"kind": "filter", "repos": ["pytest-dev/pytest", "django/django"]},
                sha,
            ),
        ),
        (
            "filter repos on Pro ids",
            _selection(
                "swebench-pro",
                {"kind": "filter", "repos": ["NodeBB/NodeBB", "tutao/tutanota"]},
                sha,
            ),
        ),
        (
            "filter repos a TB set cannot answer",
            _selection("terminal-bench-2", {"kind": "filter", "repos": ["x/y"]}, sha),
        ),
        (
            "filter categories from meta",
            _selection(
                "terminal-bench-2", {"kind": "filter", "categories": ["data-processing"]}, sha
            ),
        ),
        (
            "filter categories and difficulties",
            _selection(
                "terminal-bench-2",
                {
                    "kind": "filter",
                    "categories": ["data-processing", "debugging"],
                    "difficulties": ["medium"],
                },
                sha,
            ),
        ),
        (
            "filter categories without meta",
            _selection("terminal-bench-plain", {"kind": "filter", "categories": ["security"]}, sha),
        ),
        (
            "filter matching nothing",
            _selection("swebench-verified", {"kind": "filter", "repos": ["nobody/nothing"]}, sha),
        ),
        (
            "sample 3",
            _selection("swebench-verified", {"kind": "sample", "n": 3, "seed": seed}, sha),
        ),
        (
            "sample 3, another seed",
            _selection("swebench-verified", {"kind": "sample", "n": 3, "seed": "ab" * 16}, sha),
        ),
        (
            "sample all",
            _selection("swebench-verified", {"kind": "sample", "n": 8, "seed": seed}, sha),
        ),
        (
            "sample within a repo filter",
            _selection(
                "swebench-verified",
                {
                    "kind": "sample",
                    "n": 2,
                    "seed": seed,
                    "within": {"repos": ["django/django", "pytest-dev/pytest"]},
                },
                sha,
            ),
        ),
        (
            "sample too large",
            _selection("swebench-verified", {"kind": "sample", "n": 9, "seed": seed}, sha),
        ),
        ("sample without a seed", _selection("swebench-verified", {"kind": "sample", "n": 2}, sha)),
        (
            "sample with an odd seed",
            _selection("swebench-verified", {"kind": "sample", "n": 2, "seed": "abc" * 11}, sha),
        ),
        (
            "list in paste order",
            _selection(
                "terminal-bench-2",
                {"kind": "list", "tasks": ["regex-log", "fix-git", "log-summary-date-ranges"]},
                sha,
            ),
        ),
        (
            "list with an unknown id",
            _selection(
                "terminal-bench-2", {"kind": "list", "tasks": ["regex-log", "no-such-task"]}, sha
            ),
        ),
        (
            "list with a repeated id",
            _selection(
                "terminal-bench-2", {"kind": "list", "tasks": ["regex-log", "regex-log"]}, sha
            ),
        ),
        ("the catalog changed", _selection("swebench-verified", {"kind": "all"}, "0" * 64)),
        ("a set not listed", _selection("swebench-lite", {"kind": "all"}, sha)),
        ("an unknown key", {**_selection("swebench-verified", {"kind": "all"}, sha), "extra": 1}),
        ("an unknown kind", _selection("swebench-verified", {"kind": "every"}, sha)),
        ("an empty filter", _selection("swebench-verified", {"kind": "filter"}, sha)),
        (
            "sample n 0",
            _selection("swebench-verified", {"kind": "sample", "n": 0, "seed": seed}, sha),
        ),
        ("sequence 0", _selection("swebench-verified", {"kind": "all"}, sha, sequence=0)),
    ]
    out = []
    for name, selection in cases:
        try:
            expect = {"tasks": br.resolve(selection, raw)}
        except br.SelectionError as exc:
            expect = {"error": exc.reason}
        out.append({"name": name, "selection": selection, "expect": expect})
    return out


# The site picker's own vectors (from the site's picker tests, so that a seed a user sees in the
# site picker selects the same tasks in a batch), copied literally: the id rule, the repo facet, the seeded sample and every
# selection mode. ``site_picker_cases`` asserts that this module gives exactly these results.
SITE_SEED = "00112233445566778899aabbccddeeff"
SITE_SWE_IDS = (
    [f"django__django-{11000 + i}" for i in range(15)]
    + [f"psf__requests-{2000 + i}" for i in range(2)]
    + [f"sympy__sympy-{20000 + i}" for i in range(10)]
)
SITE_TB_IDS = ["adaptive-rejection-sampler", "bn-fit-modify", "build-pov-ray", "fix-git"]
SITE_TASK_REPO = {
    "django__django-11099": "django/django",
    "scikit-learn__scikit-learn-10297": "scikit-learn/scikit-learn",
    "pylint-dev__pylint-4551": "pylint-dev/pylint",
    "instance_NodeBB__NodeBB-00c70ce7b0541cfc94afe567921d7668cdc8f4ac-vnan": "NodeBB/NodeBB",
    "instance_element-hq__element-web-33e8edb3d508d6eefb354819ca693b7accc695e7-vnan": "element-hq/element-web",
    "instance_tutao__tutanota-de49d486feef842101506adf040a0f00ded59519-v10a26bfb45a064b93f4fc044a0254925037b88f1": "tutao/tutanota",
    "fix-git": None,
    "build-pov-ray": None,
    "py-oauthlib__oauthlib.1fd52536.combine_file__09vlzwgc": None,
    "a__b": None,
    "": None,
}
SITE_SAMPLE_5 = [
    "django__django-11001",
    "django__django-11005",
    "django__django-11010",
    "sympy__sympy-20007",
    "sympy__sympy-20008",
]
SITE_SAMPLE_SYMPY_3 = ["sympy__sympy-20004", "sympy__sympy-20007", "sympy__sympy-20008"]
SITE_SAMPLE_20 = [
    "django__django-11000",
    "django__django-11001",
    "django__django-11003",
    "django__django-11004",
    "django__django-11005",
    "django__django-11006",
    "django__django-11008",
    "django__django-11009",
    "django__django-11010",
    "django__django-11013",
    "django__django-11014",
    "psf__requests-2000",
    "psf__requests-2001",
    "sympy__sympy-20000",
    "sympy__sympy-20003",
    "sympy__sympy-20004",
    "sympy__sympy-20005",
    "sympy__sympy-20007",
    "sympy__sympy-20008",
    "sympy__sympy-20009",
]


def site_task_list_bytes() -> bytes:
    def entry(set_id, ids):
        tasks = [{"task_id": t, "image": None, "grader_image": None, "evidence": None} for t in ids]
        return {"set_id": set_id, "tasks": tasks}

    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "sets": [
            entry("swebench-verified", SITE_SWE_IDS),
            entry("terminal-bench-2", SITE_TB_IDS),
            entry("mixed", ["django__django-1", "fix-git"]),
            entry("one-repo", ["django__django-1", "django__django-2"]),
        ],
    }
    return (json.dumps(document, indent=1) + "\n").encode()


def site_picker_cases() -> dict:
    raw = site_task_list_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    sel = lambda set_id, select: _selection(set_id, select, sha)  # noqa: E731
    sympy_psf = [f"psf__requests-{2000 + i}" for i in range(2)] + [
        f"sympy__sympy-{20000 + i}" for i in range(10)
    ]
    resolve_rows = [
        ("all", sel("swebench-verified", {"kind": "all"}), {"tasks": SITE_SWE_IDS}),
        (
            "filter sympy and requests",
            sel("swebench-verified", {"kind": "filter", "repos": ["sympy/sympy", "psf/requests"]}),
            {"tasks": sympy_psf},
        ),
        (
            "sample 5",
            sel("swebench-verified", {"kind": "sample", "n": 5, "seed": SITE_SEED}),
            {"tasks": SITE_SAMPLE_5},
        ),
        (
            "sample 20 holds sample 5",
            sel("swebench-verified", {"kind": "sample", "n": 20, "seed": SITE_SEED}),
            {"tasks": SITE_SAMPLE_20},
        ),
        (
            "sample 3 within sympy",
            sel(
                "swebench-verified",
                {"kind": "sample", "n": 3, "seed": SITE_SEED, "within": {"repos": ["sympy/sympy"]}},
            ),
            {"tasks": SITE_SAMPLE_SYMPY_3},
        ),
        (
            "a pasted list in its own order",
            sel(
                "swebench-verified",
                {"kind": "list", "tasks": ["psf__requests-2001", "django__django-11002"]},
            ),
            {"tasks": ["psf__requests-2001", "django__django-11002"]},
        ),
        (
            "no repository ticked",
            sel("swebench-verified", {"kind": "filter", "repos": []}),
            {"error": "selection_invalid"},
        ),
        (
            "sample size 0",
            sel("swebench-verified", {"kind": "sample", "n": 0, "seed": SITE_SEED}),
            {"error": "selection_invalid"},
        ),
        (
            "sample size 28 of 27",
            sel("swebench-verified", {"kind": "sample", "n": 28, "seed": SITE_SEED}),
            {"error": "sample_too_large"},
        ),
        (
            "sample size 11 of sympy's 10",
            sel(
                "swebench-verified",
                {
                    "kind": "sample",
                    "n": 11,
                    "seed": SITE_SEED,
                    "within": {"repos": ["sympy/sympy"]},
                },
            ),
            {"error": "sample_too_large"},
        ),
        (
            "a short seed",
            sel("swebench-verified", {"kind": "sample", "n": 5, "seed": "abc"}),
            {"error": "selection_invalid"},
        ),
        (
            "unknown ids",
            sel(
                "swebench-verified",
                {"kind": "list", "tasks": ["a", "b", "c", "d", "django__django-11000"]},
            ),
            {"error": "task_not_listed"},
        ),
        (
            "a repeated id",
            sel(
                "swebench-verified",
                {"kind": "list", "tasks": ["django__django-11000", "django__django-11000"]},
            ),
            {"error": "task_repeated"},
        ),
        (
            "no repo filter for TB",
            sel("terminal-bench-2", {"kind": "filter", "repos": ["fix/git"]}),
            {"error": "filter_unanswerable"},
        ),
        (
            "no repo filter for a mixed set",
            sel("mixed", {"kind": "filter", "repos": ["django/django"]}),
            {"error": "filter_unanswerable"},
        ),
        (
            "no repo filter for one repo",
            sel("one-repo", {"kind": "filter", "repos": ["django/django"]}),
            {"error": "filter_unanswerable"},
        ),
    ]
    resolve_out = []
    for name, selection, expect in resolve_rows:
        try:
            got = {"tasks": br.resolve(selection, raw)}
        except br.SelectionError as exc:
            got = {"error": exc.reason}
        if got != expect:
            raise SystemExit(f"site picker case {name!r}: {got} != {expect}")
        resolve_out.append({"name": name, "selection": selection, "expect": expect})
    for task_id, repo in SITE_TASK_REPO.items():
        if br.id_repo(task_id) != repo:
            raise SystemExit(f"site picker taskRepo {task_id!r}: {br.id_repo(task_id)} != {repo}")
    sets = json.loads(raw)["sets"]
    repos = {item["set_id"]: br.set_repos(item["tasks"]) for item in sets}
    want = {
        "swebench-verified": [
            {"repo": "django/django", "count": 15},
            {"repo": "psf/requests", "count": 2},
            {"repo": "sympy/sympy", "count": 10},
        ],
        "terminal-bench-2": None,
        "mixed": None,
        "one-repo": None,
    }
    if repos != want:
        raise SystemExit(f"site picker setRepos: {repos} != {want}")
    return {
        "source": "the site picker's own test vectors",
        "task_list": raw.decode(),
        "task_list_sha256": sha,
        "task_repo": SITE_TASK_REPO,
        "set_repos": want,
        "resolve": resolve_out,
    }


def descriptor_cases() -> list[dict]:
    selection = {
        "set_id": "terminal-bench-2",
        "catalog": {"sequence": 4, "task_list_sha256": _sha("catalog")},
        "select": {"kind": "sample", "n": 2, "seed": "5eed" * 8, "within": None},
    }
    model_settings = br.settings_of(
        agent="terminus-2",
        model={"provider": "chutes", "name": "moonshotai/Kimi-K3-TEE"},
        egress_allow_sha256=br.allowlist_sha256([{"host": "pypi.org"}]),
        tee_requested="any",
        boundary={"mode": "isolated"},
        sandbox_variant="standard",
        candidate_catalog_sha256=None,
    )
    oracle_settings = br.settings_of(
        agent="oracle",
        model=None,
        egress_allow_sha256=br.allowlist_sha256([{"host": "github.com", "ports": [443, 22]}]),
        tee_requested="tdx",
        boundary={"mode": "isolated"},
        sandbox_variant="standard",
        candidate_catalog_sha256=_sha("candidate"),
    )
    cases = []
    for name, settings, nonce, rule in (
        ("a model batch", model_settings, None, br.RERUN_ONE),
        (
            "an oracle batch with the caller's nonce, strict one-shot",
            oracle_settings,
            "ab" * 16,
            br.RERUN_NONE,
        ),
        ("a model batch under one_rerun_v2", model_settings, None, br.RERUN_TWO),
        # Shared module revision 5: AutomationBench's function-calling agent and the QA
        # harness's agent.
        (
            "an AutomationBench batch on automationbench-api",
            {**model_settings, "agent": "automationbench-api"},
            None,
            br.RERUN_TWO,
        ),
        (
            "a QA batch on the direct agent",
            {**model_settings, "agent": "direct"},
            None,
            br.RERUN_TWO,
        ),
    ):
        inputs = {
            "batch_id": "6f1c2d3e-4b5a-4c6d-8e7f-001122334455",
            "created_at": "2026-11-22T12:00:00.000000Z",
            "selection": selection,
            "catalog_statement_sha256": _sha("statement"),
            "tasks": ["log-summary-date-ranges", "regex-log"],
            "settings": settings,
            "rerun_rule": rule,
            "client_nonce": nonce,
        }
        document = br.descriptor(**inputs)
        digest = br.descriptor_sha256(document)
        cases.append(
            {
                "name": name,
                "inputs": inputs,
                "expect": {
                    "descriptor": document,
                    "descriptor_sha256": digest,
                    "child_nonces": {str(i): br.child_nonce(digest, i) for i in (0, 1, 2, 36)},
                },
            }
        )
    return cases


def allowlist_cases() -> list[dict]:
    rows = [
        [{"host": "pypi.org"}],
        [{"host": "pypi.org", "ports": [443]}],
        [{"host": "github.com", "ports": [443, 22]}, {"host": "*.pythonhosted.org"}],
        [],
    ]
    return [{"allow": allow, "expect": br.allowlist_sha256(allow)} for allow in rows]


def _trial(klass, *messages, extra=(), state="finished", trial_id="t1", reward=None):
    detail = [{"source": "runner", "code": "model_provider_error", "message": m} for m in messages]
    result = {"class": klass, "detail": detail + list(extra)}
    if reward is not None:
        result["reward_micros"] = reward
    return {"id": trial_id, "state": state, "result": result, "sandboxes": []}


def _r12_records(with_resend=True, latch=False, not_sent=False, not_resent=False):
    T, A = "11111111-1111-4111-8111-111111111111", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    def rec(seq, op, stage, data, observer="runner"):
        return {"seq": seq, "observer": observer, "op": op, "stage": stage, "data": data}

    def accept(seq, call, logical, wire):
        return rec(
            seq,
            "model_call",
            "accept",
            {
                "call_id": call,
                "purpose": "chat",
                "logical_call_id": logical,
                "wire_attempt": wire,
                "trial_id": T,
            },
        )

    def outcome(seq, call, status, http=None, **fields):
        return rec(
            seq,
            "model_call",
            "outcome",
            {"call_id": call, "status": status, "http_status": http, **fields},
        )

    records = []
    if not_sent:
        # The first attempt's request could not be sent; the call was sent again (unless
        # ``not_resent``) and completed.
        records += [
            accept(2, "c1", "L1", 1),
            outcome(3, "c1", "outcome_unknown", error_code="request_not_sent"),
        ]
        if not not_resent:
            records += [accept(4, "c2", "L1", 2), outcome(5, "c2", "completed", 200)]
    elif with_resend:
        records += [
            accept(2, "c1", "L1", 1),
            outcome(3, "c1", "failed", 500),
            accept(4, "c2", "L1", 2),
            outcome(5, "c2", "completed", 200),
        ]
    else:
        records += [
            accept(2, "c1", "L1", 1),
            outcome(3, "c1", "failed", 503),
            accept(4, "c2", "L1", 2),
            outcome(5, "c2", "completed", 200),
        ]
    records += [
        accept(6, "c3", "L2", 1),
        rec(
            7,
            "sandbox_call",
            "accept",
            {
                "call_id": "s7",
                "trial_id": T,
                "sandbox_id": A,
                "op": "egress_advance",
                "params": {"from": "agent", "to": "grading"},
            },
        ),
        outcome(8, "c3", "outcome_unknown"),
    ]
    if latch:
        records.append(rec(9, "trial_latch", "event", {"trial_id": T, "reason": "budget"}))
    trial = {
        "id": T,
        "state": "finished",
        "sandboxes": [{"sandbox_id": A, "role": "agent", "state": "closed"}],
        "result": {
            "class": "failed",
            "harness": {"name": "harbor", "version": "0.25.0"},
            "verdict": {"kind": "harbor_reward_file"},
            "detail": [
                {
                    "source": "runner",
                    "code": "model_provider_error",
                    "message": "the model gate latched",
                }
            ],
        },
    }
    return trial, records


def rerun_cases() -> list[dict]:
    L = "the model gate latched: "
    no_binding = {"source": "runner", "code": "harness_error", "message": "no verdict binding"}
    cases = [
        ("529 after N", _trial("failed", L + "upstream 529 after 9"), None, br.RERUN_ONE),
        (
            "529, deadline before the send",
            _trial(
                "failed",
                L + "upstream 529 after 1; the deadline passed before the send",
                extra=[no_binding],
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "529 retry wait ended by the trial",
            _trial("failed", L + "upstream 529; the trial ended during the retry wait"),
            None,
            br.RERUN_ONE,
        ),
        (
            "529 E2EE deadline before an instance",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; upstream 529 after 7; the call's deadline passed before an instance",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "529 E2EE listing 529",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; upstream 529 after 2; the instance listing could not be refreshed: upstream 529",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "529 E2EE listing 503",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; upstream 529 after 2; the instance listing could not be refreshed: upstream 503",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "attestation failed latch",
            _trial(
                "failed",
                L
                + "model_attestation_failed; upstream 529 after 2; no listed instance is attested with an unused nonce",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "503 after N (not named)",
            _trial("failed", L + "upstream 503 after 4"),
            None,
            br.RERUN_ONE,
        ),
        ("bare latch", _trial("failed", "the model gate latched"), None, br.RERUN_ONE),
        ("529 after 0", _trial("failed", L + "upstream 529 after 0"), None, br.RERUN_ONE),
        (
            "completed with a 529 latch",
            _trial("completed", L + "upstream 529 after 9"),
            None,
            br.RERUN_ONE,
        ),
        ("platform fault", _trial("platform_fault"), None, br.RERUN_ONE),
        (
            "platform fault with an attestation failure latch",
            _trial("platform_fault", L + "model_attestation_failed; upstream 400"),
            None,
            br.RERUN_ONE,
        ),
        ("platform fault, strict one-shot", _trial("platform_fault"), None, br.RERUN_NONE),
        ("529, strict one-shot", _trial("failed", L + "upstream 529 after 9"), None, br.RERUN_NONE),
        (
            "still running",
            _trial("failed", L + "upstream 529 after 9", state="running"),
            None,
            br.RERUN_ONE,
        ),
        (
            "runner_unbound stop",
            _trial(
                "failed",
                L + "upstream 529 after 9",
                extra=[{"source": "api", "code": "runner_unbound", "message": "J13"}],
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "model_unattested platform fault",
            _trial(
                "platform_fault",
                extra=[{"source": "api", "code": "model_unattested", "message": "x"}],
            ),
            None,
            br.RERUN_ONE,
        ),
        ("failed with no latch (a wrong answer)", _trial("failed"), None, br.RERUN_ONE),
        (
            "instance failure, no reply",
            _trial(
                "failed",
                L + "instance failure: no reply by the call's deadline",
                extra=[no_binding],
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 500",
            _trial("failed", L + "instance failure: upstream 500 after 1"),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 507",
            _trial("failed", L + "instance failure: upstream 507 after 7"),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 520, deadline before the send",
            _trial(
                "failed",
                L + "instance failure: upstream 520 after 2; the deadline passed before the send",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure, no other instance",
            _trial(
                "failed", L + "instance failure: upstream 500 after 1; no other attested instance"
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure E2EE",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; instance failure: upstream 500 after 1; the call's deadline passed before an instance",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure E2EE listing 404",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; instance failure: upstream 500 after 1; the instance listing could not be refreshed: upstream 404",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 502 is not one",
            _trial("failed", L + "instance failure: upstream 502 after 1"),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 529 is not one",
            _trial("failed", L + "instance failure: upstream 529 after 1"),
            None,
            br.RERUN_ONE,
        ),
        (
            "instance failure 600 is not one",
            _trial("failed", L + "instance failure: upstream 600 after 1"),
            None,
            br.RERUN_ONE,
        ),
        (
            "429 at the deadline, listing 529",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; upstream 429 after 3; the instance listing could not be refreshed: upstream 529",
            ),
            None,
            br.RERUN_ONE,
        ),
        (
            "504 at the deadline, listing 529",
            _trial(
                "failed",
                L
                + "model_attestation_unavailable; upstream 504 after 1; the instance listing could not be refreshed: upstream 529",
            ),
            None,
            br.RERUN_ONE,
        ),
    ]
    api = "api"
    cases += [
        (
            "runner lost (the API's finalization)",
            _trial("failed", extra=[{"source": api, "code": "runner_lost", "message": "x"}]),
            None,
            br.RERUN_ONE,
        ),
        (
            "runner restarted (the API's finalization)",
            _trial("failed", extra=[{"source": api, "code": "runner_restarted", "message": "x"}]),
            None,
            br.RERUN_ONE,
        ),
        (
            "runner lost (a signed open without a signed result)",
            br.runner_loss_trial("t1", 1),
            None,
            br.RERUN_ONE,
        ),
        (
            "runner lost under strict one-shot",
            br.runner_loss_trial("t1", 1),
            None,
            br.RERUN_NONE,
        ),
        (
            "post_start is not a runner loss",
            _trial("failed", extra=[{"source": api, "code": "post_start", "message": "x"}]),
            None,
            br.RERUN_ONE,
        ),
        (
            "a runner_lost code from the runner is not one",
            _trial("failed", extra=[{"source": "runner", "code": "runner_lost", "message": "x"}]),
            None,
            br.RERUN_ONE,
        ),
    ]
    trial, records = _r12_records()
    cases.append(
        (
            "R1-2: a 500 resent, the agent timeout with a call in flight",
            trial,
            records,
            br.RERUN_ONE,
        )
    )
    trial, records = _r12_records(with_resend=False)
    cases.append(("not R1-2: only a 503 resent", trial, records, br.RERUN_ONE))
    trial, records = _r12_records(latch=True)
    cases.append(("not R1-2: a trial_latch record", trial, records, br.RERUN_ONE))
    trial, records = _r12_records()
    cases.append(("R1-2 not evaluated without records", trial, None, br.RERUN_ONE))
    # one_rerun_v2: every v1 case above again under v2, which decides each as v1 does or
    # re-runs it; then the forms v2 adds, and the finals it keeps, each under both rules.
    cases += [
        (f"{name} (v2)", trial, records, br.RERUN_TWO)
        for name, trial, records, rule in list(cases)
        if rule == br.RERUN_ONE
    ]
    v2_forms = [
        ("429 after N", L + "upstream 429 after 6"),
        ("502 after N", L + "upstream 502 after 3"),
        ("503 after N", L + "upstream 503 after 12"),
        ("504 after N", L + "upstream 504 after 1"),
        (
            "503, deadline before the send",
            L + "upstream 503 after 2; the deadline passed before the send",
        ),
        (
            "429 E2EE deadline before an instance",
            L
            + "model_attestation_unavailable; upstream 429 after 7; the call's deadline passed before an instance",
        ),
        (
            "instance failure, the connection ended",
            L + "instance failure: the connection ended before a reply",
        ),
        (
            "503 retry wait ended by the trial",
            L + "upstream 503; the trial ended during the retry wait",
        ),
        (
            "listing 503 at its own bound",
            L
            + "model_attestation_unavailable; the instance listing could not be refreshed: upstream 503",
        ),
        (
            "502 E2EE listing 404",
            L
            + "model_attestation_unavailable; upstream 502 after 2; the instance listing could not be refreshed: upstream 404",
        ),
        (
            "429 E2EE, no attested instance",
            L
            + "model_attestation_unavailable; upstream 429 after 2; no listed instance is attested with an unused nonce",
        ),
        (
            "attestation failed while on a 503",
            L
            + "model_attestation_failed; upstream 503 after 2; no listed instance is attested with an unused nonce",
        ),
        (
            "a refused nonce, then the listing 503",
            L
            + "upstream 403: the invocation nonce was refused after 2; the instance listing could not be refreshed: upstream 503",
        ),
        ("503 after 0", L + "upstream 503 after 0"),
        # The provider faults the runner resends and then names, re-run once
        # under v2 (v1 keeps them final), and the finals they keep.
        ("a plaintext 505 after N", L + "upstream 505 after 3"),
        ("a plaintext 500 after N", L + "upstream 500 after 7"),
        ("a plaintext 599 after N", L + "upstream 599 after 2"),
        ("not sent after N (plaintext)", L + "the request could not be sent after 7"),
        (
            "not sent, deadline before the send (E2EE)",
            L + "the request could not be sent after 2; the deadline passed before the send",
        ),
        (
            "not sent, E2EE deadline before an instance",
            L
            + "model_attestation_unavailable; the request could not be sent after 1; the call's deadline passed before an instance",
        ),
        (
            "not sent, E2EE listing 529",
            L
            + "model_attestation_unavailable; the request could not be sent after 3; the instance listing could not be refreshed: upstream 529",
        ),
        (
            "not sent, E2EE listing 404",
            L
            + "model_attestation_unavailable; the request could not be sent after 1; the instance listing could not be refreshed: upstream 404",
        ),
        (
            "attestation failed while not sent",
            L
            + "model_attestation_failed; the request could not be sent after 1; no listed instance is attested with an unused nonce",
        ),
        (
            "an instance-failure not-sent form is not one (review F2)",
            L
            + "instance failure: the request could not be sent after 1; no other attested instance",
        ),
        ("not sent, trailing text", L + "the request could not be sent after 2; x"),
        ("a plaintext 500, trailing text", L + "upstream 500 after 3; x"),
        ("a plaintext 500 after 0", L + "upstream 500 after 0"),
        (
            "not sent, retry wait ended by the trial",
            L + "the request could not be sent; the trial ended during the retry wait",
        ),
        (
            "a plaintext 500, retry wait ended by the trial",
            L + "upstream 500; the trial ended during the retry wait",
        ),
        ("not sent after 0", L + "the request could not be sent after 0"),
        ("upstream 600 after N is not one", L + "upstream 600 after 2"),
        ("a plaintext 500", L + "upstream 500"),
        ("a connection ended, not named", L + "RemoteProtocolError"),
        (
            "the connection ended, with more after it",
            L + "instance failure: the connection ended before a reply; x",
        ),
        # The runner's on-demand attestation exhausted (the run's evidence budget, or the
        # call's deadline), named with the attestation's note, bare or after the refusal the call
        # stood on; re-run once under v2 (v1 keeps them final), and the finals they keep.
        (
            "attestation budget exhausted",
            L + "model_attestation_unavailable; attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "the deadline before an instance, bare",
            L + "model_attestation_unavailable; the call's deadline passed before an instance",
        ),
        (
            "budget exhausted after an instance failure",
            L
            + "model_attestation_unavailable; instance failure: upstream 500 after 1; attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "budget exhausted after a 529",
            L
            + "model_attestation_unavailable; upstream 529 after 2; attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "budget exhausted after a request not sent",
            L
            + "model_attestation_unavailable; the request could not be sent after 1; attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "the deadline after a refused nonce",
            L
            + "model_attestation_unavailable; upstream 403: the invocation nonce was refused after 2; the call's deadline passed before an instance",
        ),
        (
            "the deadline after an instance gone",
            L
            + "model_attestation_unavailable; upstream 410: the instance is gone after 1; the call's deadline passed before an instance",
        ),
        (
            "attestation failed with the budget exhausted",
            L + "model_attestation_failed; attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "budget exhausted after 0 requests",
            L + "model_attestation_unavailable; attestation_budget_exhausted: 0 evidence requests",
        ),
        (
            "budget exhausted, trailing text",
            L
            + "model_attestation_unavailable; attestation_budget_exhausted: 24 evidence requests; x",
        ),
        (
            "budget exhausted without the note",
            L + "attestation_budget_exhausted: 24 evidence requests",
        ),
        (
            "no listed instance attested, now named",
            L
            + "model_attestation_unavailable; no listed instance is attested with an unused nonce",
        ),
        (
            "a listing refused, now named",
            L
            + "model_attestation_unavailable; the instance listing could not be refreshed: refused (listing_malformed)",
        ),
        (
            "the deadline after a 400 is not one",
            L
            + "model_attestation_unavailable; upstream 400 after 1; the call's deadline passed before an instance",
        ),
    ]
    for name, message in v2_forms:
        for rule, tag in ((br.RERUN_ONE, "v1"), (br.RERUN_TWO, "v2")):
            cases.append((f"{name} ({tag})", _trial("failed", message), None, rule))
    # Under v2 a request not sent and sent again counts for R1-2 as a resend.
    for name, records_of in (
        ("R1-2: a request not sent, resent, then the agent timeout", _r12_records(not_sent=True)),
        (
            "not R1-2: a request not sent and never sent again",
            _r12_records(not_sent=True, not_resent=True),
        ),
    ):
        trial, records = records_of
        for rule, tag in ((br.RERUN_ONE, "v1"), (br.RERUN_TWO, "v2")):
            cases.append((f"{name} ({tag})", trial, records, rule))
    out = []
    for name, trial, records, rule in cases:
        rerun, kind, _reason = br.rerun_decision(trial, records, rule)
        out.append(
            {
                "name": name,
                "trial": trial,
                "records": records,
                "rule": rule,
                "expect": {
                    "rerun": rerun,
                    "kind": kind,
                    "stop": br.stop_reason(trial),
                    "fault": br.fault_kind(trial),
                },
            }
        )
    return out


def outcome_cases() -> list[dict]:
    def t(klass, reward=None, trial_id="x"):
        return _trial(klass, reward=reward, trial_id=trial_id)

    rows = [
        (
            "resolved first time",
            [{"index": 0, "kind": "first", "trial": t("completed", 1_000_000, "a")}],
        ),
        (
            "completed below the threshold",
            [{"index": 0, "kind": "first", "trial": t("completed", 500_000, "a")}],
        ),
        ("failed", [{"index": 0, "kind": "first", "trial": t("failed", trial_id="a")}]),
        (
            "platform fault, then resolved on its re-run",
            [
                {"index": 0, "kind": "first", "trial": t("platform_fault", trial_id="a")},
                {"index": 9, "kind": "rerun", "trial": t("completed", 1_000_000, "b")},
            ],
        ),
        (
            "twice faulted",
            [
                {"index": 0, "kind": "first", "trial": t("platform_fault", trial_id="a")},
                {"index": 9, "kind": "rerun", "trial": t("platform_fault", trial_id="b")},
            ],
        ),
        (
            "never started, then resubmitted and failed",
            [
                {"index": 1, "kind": "first", "trial": None},
                {"index": 7, "kind": "resubmit", "trial": t("failed", trial_id="c")},
            ],
        ),
        ("never started anywhere", [{"index": 1, "kind": "first", "trial": None}]),
        (
            "a runner loss is a platform fault",
            [{"index": 0, "kind": "first", "trial": br.runner_loss_trial("a", 1)}],
        ),
        ("cancelled", [{"index": 2, "kind": "first", "trial": t("cancelled", trial_id="d")}]),
    ]
    out = [
        {
            "name": name,
            "appearances": appearances,
            "threshold_micros": 1_000_000,
            "expect": br.task_outcome(appearances, 1_000_000),
        }
        for name, appearances in rows
    ]
    return out


def score_cases() -> list[dict]:
    outcomes = {
        "a": {"cause": "resolved"},
        "b": {"cause": "failed"},
        "c": {"cause": "platform_fault"},
        "d": {"cause": "not_run"},
    }
    tasks = ["a", "b", "c", "d", "e"]
    return [
        {"outcomes": outcomes, "tasks": tasks, "expect": br.score(outcomes, tasks)},
        {"outcomes": {}, "tasks": ["a"], "expect": br.score({}, ["a"])},
    ]


def appearance_cases() -> list[dict]:
    good = {"result": {"class": "failed"}}
    rows = [
        (
            "first only",
            [{"index": 0, "kind": "first", "trial": good, "rerun_ok": False}],
            br.RERUN_ONE,
        ),
        (
            "first then a qualifying re-run",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": True},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "first then a qualifying re-run under one_rerun_v2",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": True},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_TWO,
        ),
        (
            "two re-runs under one_rerun_v2",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": True},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": True},
                {"index": 6, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_TWO,
        ),
        (
            "a re-run the rule does not allow",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": False},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a re-run under strict one-shot",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": True},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_NONE,
        ),
        (
            "two re-runs",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": True},
                {"index": 5, "kind": "rerun", "trial": good, "rerun_ok": True},
                {"index": 6, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a resubmit of a task that never started",
            [
                {"index": 0, "kind": "first", "trial": None, "rerun_ok": False},
                {"index": 4, "kind": "resubmit", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a resubmit of a task that started",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": False},
                {"index": 4, "kind": "resubmit", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "two first children",
            [
                {"index": 0, "kind": "first", "trial": None, "rerun_ok": False},
                {"index": 4, "kind": "first", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a re-run of a task that never started",
            [
                {"index": 0, "kind": "first", "trial": None, "rerun_ok": False},
                {"index": 4, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a resubmit after a signed opening with no result",
            [
                {"index": 0, "kind": "first", "trial": None, "started": True, "rerun_ok": False},
                {"index": 4, "kind": "resubmit", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a re-run after a runner loss",
            [
                {"index": 0, "kind": "first", "trial": None, "started": True, "rerun_ok": True},
                {"index": 4, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
        (
            "a resubmit when the first run never opened the task",
            [
                {"index": 0, "kind": "first", "trial": None, "started": False, "rerun_ok": False},
                {"index": 4, "kind": "resubmit", "trial": good, "rerun_ok": False},
            ],
            br.RERUN_ONE,
        ),
    ]
    return [
        {
            "name": name,
            "appearances": appearances,
            "rule": rule,
            "expect": br.check_appearances(appearances, rule),
        }
        for name, appearances, rule in rows
    ]


# ------------------------------------------------------------------ provider_rerun_v3 (the v3 file)

L = "the model gate latched: "
T3 = "33333333-3333-4333-8333-333333333333"
A3 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
HARBOR = {"name": "harbor", "version": "0.25.0"}
VERDICT = {"kind": "harbor_reward_file"}


def _failed(message=None, *, verdict=None, extra=(), harness=None, klass="failed"):
    """A trial as the rules read it: ``klass``, one runner ``model_provider_error`` ``message``
    (none when None), ``extra`` details, and a verdict and harness when given."""
    detail = (
        [{"source": "runner", "code": "model_provider_error", "message": message}]
        if message is not None
        else []
    )
    result = {"class": klass, "detail": detail + list(extra), "verdict": verdict}
    if harness is not None:
        result["harness"] = harness
    return {"id": "t1", "attempt": 1, "state": "finished", "result": result, "sandboxes": []}


def _qa(message, verdict=None):
    """A QA trial (harness ``qa``) failed with the runner's ``message``."""
    return _failed(message, verdict=verdict, harness={"name": "qa", "version": "1"})


def classifier_cases() -> list[dict]:
    """``not_scored_cause`` over each form of the class table."""
    unavailable = "model_attestation_unavailable; "
    rows = [
        # billing: either note, any cause after it, the fail-fast form
        ("credential expired", _failed(L + "credential_expired; upstream 401 after 1")),
        ("billing refused", _failed(L + "billing_refused; upstream 402 after 1")),
        (
            "billing refused, an earlier call of the run",
            _failed(L + "billing_refused; an earlier call of the run was refused"),
        ),
        (
            "credential expired, an earlier call of the run",
            _failed(L + "credential_expired; an earlier call of the run was refused"),
        ),
        (
            "credential expired at the instance listing",
            _failed(
                L + "credential_expired; the instance listing could not be refreshed: upstream 401"
            ),
        ),
        ("billing note alone", _failed(L + "billing_refused")),
        # attestation failed
        ("attestation failed", _failed(L + "model_attestation_failed; upstream 400")),
        (
            "attestation failed on an instance failure",
            _failed(L + "model_attestation_failed; instance failure: upstream 500 after 1"),
        ),
        (
            "attestation failed, a reply that does not decrypt",
            _failed(L + "model_attestation_failed; the reply does not decrypt (aead)"),
        ),
        # model unavailable: the unavailable note with any cause after it
        ("unavailable note alone", _failed(L + "model_attestation_unavailable")),
        (
            "no listed instance attested with an unused nonce",
            _failed(L + unavailable + "no listed instance is attested with an unused nonce"),
        ),
        (
            "no attested instance at the call's deadline after a wait",
            _failed(L + unavailable + "the call's deadline passed before an instance"),
        ),
        (
            "no attested instance after instances went away",
            _failed(
                L
                + unavailable
                + "upstream 404: the instance is gone after 2; no listed instance is attested "
                "with an unused nonce"
            ),
        ),
        (
            "attestation budget exhausted",
            _failed(L + unavailable + "attestation_budget_exhausted: 24 evidence requests"),
        ),
        (
            "listing refresh refused",
            _failed(L + unavailable + "the instance listing could not be refreshed: upstream 529"),
        ),
        (
            "unavailable note, a 503 standing",
            _failed(
                L
                + unavailable
                + "upstream 503 after 4; the call's deadline passed before an instance"
            ),
        ),
        # model unavailable: a nonce refused or an instance gone, named without the note
        (
            "nonce refused",
            _failed(L + "upstream 403: the invocation nonce was refused after 6"),
        ),
        ("instance gone 404", _failed(L + "upstream 404: the instance is gone after 6")),
        ("instance gone 409", _failed(L + "upstream 409: the instance is gone after 1")),
        ("instance gone 410", _failed(L + "upstream 410: the instance is gone after 3")),
        # provider overloaded: 429 and 529
        ("529 after N", _failed(L + "upstream 529 after 9")),
        (
            "529, deadline before the send",
            _failed(L + "upstream 529 after 1; the deadline passed before the send"),
        ),
        (
            "529, the trial ended during the retry wait",
            _failed(L + "upstream 529; the trial ended during the retry wait"),
        ),
        ("429 after N", _failed(L + "upstream 429 after 6")),
        (
            "429, the trial ended during the retry wait",
            _failed(L + "upstream 429; the trial ended during the retry wait"),
        ),
        (
            "429, deadline before the send",
            _failed(L + "upstream 429 after 2; the deadline passed before the send"),
        ),
        # provider error: 502, 503, 504, another 5xx, an instance failure, a request not sent
        ("502 after N", _failed(L + "upstream 502 after 3")),
        ("503 after N", _failed(L + "upstream 503 after 12")),
        (
            "504, deadline before the send",
            _failed(L + "upstream 504 after 1; the deadline passed before the send"),
        ),
        (
            "503, the trial ended during the retry wait",
            _failed(L + "upstream 503; the trial ended during the retry wait"),
        ),
        ("500 after N (plaintext)", _failed(L + "upstream 500 after 7")),
        ("520 after N (plaintext)", _failed(L + "upstream 520 after 2")),
        (
            "500, the trial ended during the retry wait",
            _failed(L + "upstream 500; the trial ended during the retry wait"),
        ),
        (
            "instance failure, no reply",
            _failed(L + "instance failure: no reply by the call's deadline"),
        ),
        (
            "instance failure, the connection ended",
            _failed(L + "instance failure: the connection ended before a reply"),
        ),
        (
            "instance failure 507, no other instance",
            _failed(L + "instance failure: upstream 507 after 3; no other attested instance"),
        ),
        ("request not sent", _failed(L + "the request could not be sent after 7")),
        (
            "request not sent, deadline before the send",
            _failed(
                L + "the request could not be sent after 2; the deadline passed before the send"
            ),
        ),
        (
            "request not sent, the trial ended during the retry wait",
            _failed(L + "the request could not be sent; the trial ended during the retry wait"),
        ),
        # A bare latch is a gate-level provider fault (provider_error), and the runner names the cut
        # and malformed replies
        ("bare latch", _failed("the model gate latched")),
        (
            "reply cut after headers",
            _failed(L + "reply cut after headers (RemoteProtocolError)"),
        ),
        ("reply cut after headers, a reset", _failed(L + "reply cut after headers (ReadError)")),
        ("malformed reply", _failed(L + "malformed reply (RemoteProtocolError)")),
        ("malformed reply, no class", _failed(L + "malformed reply ()")),
        ("a 200 that sent no JSON", _failed(L + "upstream 200: sent no JSON")),
        ("a 200 with an error object", _failed(L + "upstream 200: sent an error object")),
        # scored: the model's own refusals and replies the runner names, and forms it does not write
        ("400 (unnamed)", _failed(L + "upstream 400")),
        ("400 after 3 attempts", _failed(L + "upstream 400 after 3 attempts")),
        ("a reply withheld for a secret", _failed(L + "the reply was withheld (secret_in_body)")),
        ("a reply withheld for its size", _failed(L + "the reply was withheld (body_too_large)")),
        ("529 after 0", _failed(L + "upstream 529 after 0")),
        ("529 with trailing text", _failed(L + "upstream 529 after 3; x")),
        ("600 after N", _failed(L + "upstream 600 after 2")),
        ("another text", _failed("RemoteProtocolError")),
        (
            "budget exceeded",
            _failed(extra=[{"source": "runner", "code": "model_budget_exceeded", "message": "x"}]),
        ),
        (
            "answer key in the prompt",
            _failed(extra=[{"source": "runner", "code": "answer_key_in_prompt", "message": "x"}]),
        ),
        (
            "a request too large",
            _failed(
                extra=[
                    {
                        "source": "runner",
                        "code": "harness_error",
                        "message": "the request is too large",
                    }
                ]
            ),
        ),
        ("a wrong answer", _failed(verdict=VERDICT, harness=HARBOR)),
        ("no detail at all", _failed()),
        # scored: a verdict, whatever the latch
        (
            "unavailable latch with a verdict",
            _failed(
                L + unavailable + "no listed instance is attested with an unused nonce",
                verdict=VERDICT,
                harness=HARBOR,
            ),
        ),
        (
            "529 latch with a verdict",
            _failed(L + "upstream 529 after 9", verdict=VERDICT, harness=HARBOR),
        ),
        ("completed", _failed(klass="completed", verdict=VERDICT)),
        ("cancelled", _failed(klass="cancelled")),
        # the first runner message decides
        (
            "the first message decides (billing first)",
            _failed(
                L + "billing_refused; upstream 402 after 1",
                extra=[
                    {
                        "source": "runner",
                        "code": "model_provider_error",
                        "message": L + "upstream 529 after 1",
                    }
                ],
            ),
        ),
        (
            "an API model_provider_error message is not the runner's",
            _failed(
                extra=[
                    {
                        "source": "api",
                        "code": "model_provider_error",
                        "message": L + "upstream 529 after 1",
                    }
                ]
            ),
        ),
        # The runner's named forms at its head: a refused nonce or a gone instance standing at the
        # deadline with "; the deadline passed before the send"; the seal while the call waited for
        # an instance (graded or not); the plaintext path's no reply; a reply not complete; the
        # attestation note's platform causes.
        (
            "nonce refused, deadline before the send",
            _failed(
                L + "upstream 403: the invocation nonce was refused after 3; the deadline passed "
                "before the send"
            ),
        ),
        (
            "instance gone, deadline before the send",
            _failed(
                L
                + "upstream 404: the instance is gone after 2; the deadline passed before the send"
            ),
        ),
        (
            "sealed while waiting for an instance",
            _failed(
                L + unavailable + "the trial ended while the call waited 312 s for an instance"
            ),
        ),
        (
            "sealed while waiting, after an instance gone",
            _failed(
                L
                + unavailable
                + "upstream 404: the instance is gone after 1; the trial ended while the call "
                "waited 312 s for an instance"
            ),
        ),
        (
            "sealed while waiting, graded",
            _failed(
                L + unavailable + "the trial ended while the call waited 312 s for an instance",
                verdict=VERDICT,
                harness=HARBOR,
            ),
        ),
        ("plaintext no reply by the deadline", _failed(L + "no reply by the call's deadline")),
        (
            "no complete reply (RemoteProtocolError)",
            _failed(L + "no complete reply (RemoteProtocolError)"),
        ),
        ("no complete reply (ReadTimeout)", _failed(L + "no complete reply (ReadTimeout)")),
        ("no complete reply, no class", _failed(L + "no complete reply ()")),
        ("no complete reply, trailing text", _failed(L + "no complete reply (ReadError); x")),
        (
            "attestation record not appended",
            _failed(L + unavailable + "an attestation record was not appended (record_refused)"),
        ),
        (
            "request not encrypted",
            _failed(L + unavailable + "the request was not encrypted (bad_key)"),
        ),
        # Shared module revision 6: a model_call record not appended, and a hold
        # or QA rate turn past the call's deadline: platform faults, re-run, not scored.
        ("accept not appended", _failed(L + "accept not appended (append_failed)")),
        ("outcome not appended", _failed(L + "outcome not appended (transcript_full)")),
        (
            "a hold past the call's deadline (named latch)",
            _failed(L + "model gate: the call's deadline passed"),
        ),
        ("QA: a rate turn past the call's deadline", _qa("model gate: the call's deadline passed")),
        ("QA: accept not appended", _qa("accept not appended (append_failed)")),
        ("an unnamed append text stays scored", _failed(L + "accept not appended")),
        (
            "the deadline text with a tail stays scored",
            _failed(L + "model gate: the call's deadline passed early"),
        ),
        # QA trials: "<note>; <cause>" without the prefix (the billing notes keep it)
        (
            "QA: unavailable",
            _qa(unavailable + "no listed instance is attested with an unused nonce"),
        ),
        ("QA: 529", _qa("upstream 529 after 9")),
        ("QA: instance failure", _qa("instance failure: no reply by the call's deadline")),
        ("QA: not sent", _qa("the request could not be sent after 3")),
        ("QA: billing", _qa(L + "billing_refused; upstream 402 after 1")),
        ("QA: a refusal the runner does not name", _qa("upstream answered 400")),
        (
            "QA: a latch message",
            _qa("model gate latched: a sent call failed; nothing more is forwarded this trial"),
        ),
        ("QA: a graded trial", _qa("upstream 529 after 9", verdict={"kind": "qa_grade"})),
        ("a Harbor message without the prefix", _failed("upstream 529 after 9", harness=HARBOR)),
        # platform faults
        ("platform fault", _failed(klass="platform_fault")),
        (
            "runner lost (the API's)",
            _failed(extra=[{"source": "api", "code": "runner_lost", "message": "x"}]),
        ),
        ("runner lost (the signed chain)", br.runner_loss_trial("t1", 1)),
        (
            "attempt deadline",
            _failed(
                extra=[{"source": "runner", "code": "harness_error", "message": "attempt_deadline"}]
            ),
        ),
        (
            "attempt deadline with a verdict",
            _failed(
                verdict=VERDICT,
                extra=[
                    {"source": "runner", "code": "harness_error", "message": "attempt_deadline"}
                ],
            ),
        ),
    ]
    return [
        {"name": name, "trial": trial, "expect": br.not_scored_cause(trial)} for name, trial in rows
    ]


def _wall(seconds: float) -> str:
    """A ``wall_time`` ``seconds`` after 2026-12-05T01:00:00Z."""
    micros = int(round(seconds * 1_000_000))
    whole, frac = divmod(micros, 1_000_000)
    minutes, sec = divmod(whole, 60)
    hours, minutes = divmod(minutes, 60)
    return f"2026-12-05T{1 + hours:02d}:{minutes:02d}:{sec:02d}.{frac:06d}Z"


def _latency(
    *,
    in_flight=None,
    waits=(),
    phase=1800.0,
    decided=False,
    walls=True,
    monos=True,
    wall_step=0.0,
    open_wait=None,
    open_status=404,
    open_e2ee=False,
    message="the model gate latched",
    harness=HARBOR,
    extra=(),
):
    """A Harbor trial with a verdict (rule 3a's candidate, as claimed or, ``decided``, as the API
    decided it) and its runner records: the agent phase from 0 to ``phase`` seconds; for each of
    ``waits`` a call answered 529 and resent that many seconds later; ``in_flight`` (seconds) a
    call accepted that long before the agent's time ran out and cut there (no cut when None);
    ``open_wait`` (seconds) a call answered ``open_status`` that long before the agent's time ran
    out and not sent again (on the encrypted path with ``open_e2ee``). Each record has
    ``mono_start_ns``/``mono_end_ns`` (``monos``) and
    ``wall_time`` (``walls``), the wall clock stepped by ``wall_step`` seconds at the phase's end;
    ``message`` is the runner latch."""
    records = []
    seq = [0]

    def rec(op, stage, data, at):
        seq[0] += 1
        record = {"seq": seq[0], "observer": "runner", "op": op, "stage": stage, "data": data}
        if walls:
            record["wall_time"] = _wall(at + (wall_step if at >= phase else 0.0))
        if monos:
            ns = 5_000_000_000 + int(round(at * 1_000_000_000))
            record["mono_start_ns"] = record["mono_end_ns"] = ns
        records.append(record)

    def advance(at, frm, to):
        rec(
            "sandbox_call",
            "accept",
            {
                "call_id": f"s{seq[0] + 1}",
                "trial_id": T3,
                "sandbox_id": A3,
                "op": "egress_advance",
                "params": {"from": frm, "to": to},
            },
            at,
        )

    def accept(at, call, logical, wire, e2ee=False):
        data = {
            "call_id": call,
            "purpose": "chat",
            "logical_call_id": logical,
            "wire_attempt": wire,
            "trial_id": T3,
        }
        if e2ee:
            data["e2ee"] = {"instance_id": "inst-1"}
        rec("model_call", "accept", data, at)

    def outcome(at, call, status, http=None, **fields):
        rec(
            "model_call",
            "outcome",
            {"call_id": call, "status": status, "http_status": http, **fields},
            at,
        )

    advance(0.0, "setup", "agent")
    at = 10.0
    for index, wait in enumerate(waits):
        logical = f"W{index}"
        accept(at, f"{logical}a", logical, 1)
        outcome(at + 1.0, f"{logical}a", "failed", 529)
        accept(at + 1.0 + wait, f"{logical}b", logical, 2)
        outcome(at + 2.0 + wait, f"{logical}b", "completed", 200)
        at += 3.0 + wait
    if open_wait is not None:
        accept(phase - open_wait - 1.0, "O1", "O", 1, e2ee=open_e2ee)
        outcome(phase - open_wait, "O1", "failed", open_status)
    if in_flight is not None:
        accept(phase - in_flight, "F1", "F", 1)
    advance(phase, "agent", "grading")
    if in_flight is not None:
        outcome(phase + 5.0, "F1", "outcome_unknown")
    if decided:
        detail = [{"source": "api", "code": "agent_timeout", "message": "the agent timed out"}]
        klass = "completed"
    else:
        detail = [{"source": "runner", "code": "model_provider_error", "message": message}]
        klass = "failed"
    trial = {
        "id": T3,
        "attempt": 1,
        "state": "finished",
        "sandboxes": [{"sandbox_id": A3, "role": "agent"}],
        "result": {
            "class": klass,
            "reward_micros": 0,
            "harness": harness,
            "verdict": VERDICT,
            "detail": detail + list(extra),
        },
    }
    return trial, records


def rerun_v3_cases() -> list[dict]:
    """``rerun_decision`` under ``provider_rerun_v3``: each kind, the stops, the finals, and
    provider latency at and around its bounds."""
    unavailable = (
        L + "model_attestation_unavailable; no listed instance is attested with an unused nonce"
    )
    rows = [
        ("platform fault", _failed(klass="platform_fault"), None),
        (
            "runner lost (the API's)",
            _failed(extra=[{"source": "api", "code": "runner_lost", "message": "x"}]),
            None,
        ),
        ("runner lost (the signed chain)", br.runner_loss_trial("t1", 1), None),
        (
            "attempt deadline",
            _failed(
                extra=[{"source": "runner", "code": "harness_error", "message": "attempt_deadline"}]
            ),
            None,
        ),
        ("model unavailable", _failed(unavailable), None),
        (
            "model unavailable, an instance gone",
            _failed(L + "upstream 404: the instance is gone after 6"),
            None,
        ),
        ("provider overloaded", _failed(L + "upstream 529 after 9"), None),
        (
            "provider overloaded, 429",
            _failed(L + "upstream 429; the trial ended during the retry wait"),
            None,
        ),
        ("provider error", _failed(L + "upstream 503 after 12"), None),
        (
            "provider error, an instance failure",
            _failed(L + "instance failure: no reply by the call's deadline"),
            None,
        ),
        (
            "provider error, a request not sent",
            _failed(L + "the request could not be sent after 7"),
            None,
        ),
        ("billing: never re-run", _failed(L + "billing_refused; upstream 402 after 1"), None),
        (
            "credential expired: never re-run",
            _failed(L + "credential_expired; an earlier call of the run was refused"),
            None,
        ),
        ("attestation failed: a stop", _failed(L + "model_attestation_failed; upstream 400"), None),
        (
            "an E2EE stop",
            _failed(
                unavailable, extra=[{"source": "api", "code": "model_unattested", "message": "x"}]
            ),
            None,
        ),
        ("a wrong answer", _failed(verdict=VERDICT, harness=HARBOR), None),
        ("a bare latch without a verdict", _failed("the model gate latched"), None),
        (
            "a reply cut after headers without a verdict",
            _failed(L + "reply cut after headers (RemoteProtocolError)"),
            None,
        ),
        (
            "a malformed reply without a verdict",
            _failed(L + "malformed reply (RemoteProtocolError)"),
            None,
        ),
        (
            "a reply withheld without a verdict: scored",
            _failed(L + "the reply was withheld (secret_in_body)"),
            None,
        ),
        ("a 400 latch", _failed(L + "upstream 400"), None),
        ("completed", _failed(klass="completed", verdict=VERDICT), None),
        ("cancelled", _failed(klass="cancelled"), None),
        ("not final", {**_failed(unavailable), "state": "running"}, None),
        (
            "budget exceeded",
            _failed(extra=[{"source": "runner", "code": "model_budget_exceeded", "message": "x"}]),
            None,
        ),
    ]
    trial, records = _latency(in_flight=455.0)
    rows += [
        ("latency: a call in flight 455 s at the agent's timeout", trial, records),
        ("latency: not read without records", trial, None),
    ]
    rows.append(("latency: a call in flight 300 s (the bound)", *_latency(in_flight=300.0)))
    rows.append(("latency: a call in flight 299.9 s", *_latency(in_flight=299.9)))
    rows.append(
        ("latency: as the API decided it (rule 3a)", *_latency(in_flight=455.0, decided=True))
    )
    rows.append(
        (
            "latency: retry waits 10 % of the agent phase",
            *_latency(waits=(60.0, 60.0), phase=1200.0),
        )
    )
    rows.append(("latency: retry waits under 10 %", *_latency(waits=(60.0, 59.0), phase=1200.0)))
    rows.append(
        (
            "latency: retry waits with a call in flight 120 s",
            *_latency(in_flight=120.0, waits=(100.0, 100.0), phase=1800.0),
        )
    )
    rows.append(
        (
            "latency: records with monotonic times only",
            *_latency(in_flight=455.0, walls=False),
        )
    )
    rows.append(
        (
            "latency: records with no times",
            *_latency(in_flight=455.0, walls=False, monos=False),
        )
    )
    rows.append(
        (
            "latency: not a Harbor trial",
            *_latency(in_flight=455.0, harness={"name": "qa", "version": "1"}),
        )
    )
    seal = (
        L + "model_attestation_unavailable; upstream 404: the instance is gone after 1; the trial "
        "ended while the call waited {} s for an instance"
    )
    rows.append(
        ("latency: sealed after a 312 s wait for an instance", *_latency(message=seal.format(312)))
    )
    rows.append(
        ("latency: sealed after a 300 s wait (the bound)", *_latency(message=seal.format(300)))
    )
    rows.append(("latency: sealed after a 120 s wait", *_latency(message=seal.format(120))))
    rows.append(
        (
            "latency: sealed after 150 s, with retry waits, 10 % of the phase",
            *_latency(message=seal.format(150), waits=(30.0,), phase=1800.0),
        )
    )
    rows.append(
        (
            "latency: a 404 at 1300 s, waiting until the cut at 1800 s",
            *_latency(open_wait=500.0, phase=1800.0, waits=(1.0,) * 20),
        )
    )
    rows.append(
        (
            "latency: a 529 the trial ended waiting to resend, 200 s of 1800",
            *_latency(
                open_wait=200.0,
                open_status=529,
                message=L + "upstream 529; the trial ended during the retry wait",
            ),
        )
    )
    rows.append(
        (
            "latency: an open 404 and its sealed wait count once",
            *_latency(open_wait=100.0, message=seal.format(100), phase=1800.0),
        )
    )
    rows.append(("latency: a 400 is not a wait", *_latency(open_wait=500.0, open_status=400)))
    # Shared module revision 6: the platform forms are re-run as platform faults.
    rows.append(
        ("platform: accept not appended", _failed(L + "accept not appended (append_failed)"), None)
    )
    rows.append(
        (
            "platform: QA rate turn past the deadline",
            _qa("model gate: the call's deadline passed"),
            None,
        )
    )
    # Shared module revision 6: the open-wait arm's two readings (``expect_sealed``).
    rows.append(
        (
            "latency: a graded 529 latch, the agent idle 500 s after it",
            *_latency(open_wait=500.0, open_status=529, message=L + "upstream 529 after 9"),
        )
    )
    rows.append(
        (
            "latency: a plaintext 403 latch 500 s before the cut",
            *_latency(open_wait=500.0, open_status=403),
        )
    )
    rows.append(
        (
            "latency: a plaintext 404 at 1300 s, sealed after a 100 s instance wait",
            *_latency(open_wait=500.0, message=seal.format(100), phase=1800.0),
        )
    )
    rows.append(
        (
            "latency: an encrypted 404 at 1300 s, sealed after a 100 s instance wait",
            *_latency(open_wait=500.0, open_e2ee=True, message=seal.format(100), phase=1800.0),
        )
    )
    rows.append(
        (
            "latency: the monotonic clock, not a stepped wall clock",
            *_latency(in_flight=200.0, wall_step=400.0),
        )
    )
    rows.append(
        (
            "latency: the wall clock without monotonic times",
            *_latency(in_flight=200.0, wall_step=400.0, monos=False),
        )
    )
    rows.append(
        (
            "QA: unavailable, re-run as a provider failure",
            _qa(
                "model_attestation_unavailable; no listed instance is attested with an unused nonce"
            ),
            None,
        )
    )
    rows.append(
        (
            "latency: another runner detail",
            *_latency(
                in_flight=455.0,
                extra=[
                    {"source": "runner", "code": "harness_error", "message": "no verdict binding"}
                ],
            ),
        )
    )
    out = []
    for name, trial, records in rows:
        rerun, kind, _reason = br.rerun_decision(trial, records, br.RERUN_THREE)
        sealed, sealed_kind, _why = br.rerun_decision(
            trial, records, br.RERUN_THREE, br.OPEN_WAITS_SEALED
        )
        out.append(
            {
                "name": name,
                "trial": trial,
                "records": records,
                "rule": br.RERUN_THREE,
                "expect": {
                    "rerun": rerun,
                    "kind": kind,
                    "budget": br.rerun_budget(kind),
                    "stop": br.stop_reason(trial),
                    "not_scored_cause": br.not_scored_cause(trial),
                },
                "expect_sealed": {"rerun": sealed, "kind": sealed_kind},
            }
        )
    return out


def v1_cases_under_v3() -> dict:
    """Every re-run case of the v1 file, its trial and records under ``provider_rerun_v3``."""
    out = {}
    for case in rerun_cases():
        rerun, kind, _reason = br.rerun_decision(case["trial"], case["records"], br.RERUN_THREE)
        out[case["name"]] = {
            "rerun": rerun,
            "kind": kind,
            "not_scored_cause": br.not_scored_cause(case["trial"]),
        }
    return out


def appearance_v3_cases() -> list[dict]:
    good = {"result": {"class": "failed"}}

    def row(index, kind, decided=None, trial=good, **more):
        return {
            "index": index,
            "kind": kind,
            "trial": trial,
            "rerun_ok": decided is not None,
            "rerun_kind": decided,
            **more,
        }

    rows = [
        ("first only", [row(0, "first")]),
        (
            "three provider re-runs",
            [
                row(0, "first", "provider"),
                row(3, "rerun", "provider"),
                row(5, "rerun", "provider"),
                row(7, "rerun"),
            ],
        ),
        (
            "a fourth provider re-run",
            [
                row(0, "first", "provider"),
                row(3, "rerun", "provider"),
                row(5, "rerun", "provider"),
                row(7, "rerun", "provider"),
                row(9, "rerun"),
            ],
        ),
        (
            "platform faults and runner losses draw on the provider re-runs",
            [
                row(0, "first", "platform_fault"),
                row(3, "rerun", "runner_lost"),
                row(5, "rerun", "provider"),
                row(7, "rerun", "platform_fault"),
                row(9, "rerun"),
            ],
        ),
        (
            "three provider re-runs and a latency re-run",
            [
                row(0, "first", "provider"),
                row(3, "rerun", "provider"),
                row(5, "rerun", "provider"),
                row(7, "rerun", "provider_latency"),
                row(9, "rerun"),
            ],
        ),
        (
            "a second latency re-run",
            [
                row(0, "first", "provider_latency"),
                row(3, "rerun", "provider_latency"),
                row(5, "rerun"),
            ],
        ),
        ("a re-run the rule does not allow", [row(0, "first"), row(3, "rerun")]),
        (
            "a re-run with a kind of another rule",
            [row(0, "first", "529"), row(3, "rerun")],
        ),
        (
            "the decided kind given as rerun_ok",
            [
                {"index": 0, "kind": "first", "trial": good, "rerun_ok": "provider"},
                {"index": 3, "kind": "rerun", "trial": good, "rerun_ok": False},
            ],
        ),
        (
            "a re-run of a task that never started",
            [row(0, "first", trial=None), row(3, "rerun")],
        ),
        (
            "a re-run after a runner loss with no signed result",
            [row(0, "first", "runner_lost", trial=None, started=True), row(3, "rerun")],
        ),
        (
            "a resubmit, then provider re-runs",
            [
                row(0, "first", trial=None, started=False),
                row(2, "resubmit", "provider"),
                row(4, "rerun", "provider"),
                row(6, "rerun"),
            ],
        ),
    ]
    return [
        {
            "name": name,
            "appearances": appearances,
            "rule": br.RERUN_THREE,
            "expect": br.check_appearances(appearances, br.RERUN_THREE),
        }
        for name, appearances in rows
    ]


def outcome_v3_cases() -> list[dict]:
    unavailable = (
        L + "model_attestation_unavailable; no listed instance is attested with an unused nonce"
    )

    def t(klass, reward=None, trial_id="x", message=None, verdict=None):
        trial = _failed(message, klass=klass, verdict=verdict)
        trial["id"] = trial_id
        if reward is not None:
            trial["result"]["reward_micros"] = reward
        return trial

    rows = [
        (
            "resolved",
            [
                {
                    "index": 0,
                    "kind": "first",
                    "trial": t("completed", 1_000_000, "a", verdict=VERDICT),
                }
            ],
        ),
        (
            "a wrong answer",
            [{"index": 0, "kind": "first", "trial": t("failed", trial_id="a", verdict=VERDICT)}],
        ),
        (
            "model unavailable after three re-runs",
            [
                {
                    "index": 0,
                    "kind": "first",
                    "trial": t("failed", trial_id="a", message=unavailable),
                },
                {
                    "index": 3,
                    "kind": "rerun",
                    "trial": t("failed", trial_id="b", message=unavailable),
                },
                {
                    "index": 5,
                    "kind": "rerun",
                    "trial": t("failed", trial_id="c", message=unavailable),
                },
                {
                    "index": 7,
                    "kind": "rerun",
                    "trial": t("failed", trial_id="d", message=L + "upstream 529 after 3"),
                },
            ],
        ),
        (
            "model unavailable, then resolved on a re-run",
            [
                {
                    "index": 0,
                    "kind": "first",
                    "trial": t("failed", trial_id="a", message=unavailable),
                },
                {
                    "index": 3,
                    "kind": "rerun",
                    "trial": t("completed", 1_000_000, "b", verdict=VERDICT),
                },
            ],
        ),
        (
            "billing",
            [
                {
                    "index": 0,
                    "kind": "first",
                    "trial": t(
                        "failed", trial_id="a", message=L + "billing_refused; upstream 402 after 1"
                    ),
                }
            ],
        ),
        (
            "a platform fault",
            [{"index": 0, "kind": "first", "trial": t("platform_fault", trial_id="a")}],
        ),
        ("a runner loss", [{"index": 0, "kind": "first", "trial": br.runner_loss_trial("a", 1)}]),
        ("cancelled", [{"index": 0, "kind": "first", "trial": t("cancelled", trial_id="a")}]),
        ("never started anywhere", [{"index": 1, "kind": "first", "trial": None}]),
        (
            "a latency re-run, completed below the threshold",
            [
                {
                    "index": 0,
                    "kind": "first",
                    "trial": t(
                        "failed", trial_id="a", message="the model gate latched", verdict=VERDICT
                    ),
                },
                {
                    "index": 4,
                    "kind": "rerun",
                    "trial": t("completed", 500_000, "b", verdict=VERDICT),
                },
            ],
        ),
    ]
    return [
        {
            "name": name,
            "appearances": appearances,
            "threshold_micros": 1_000_000,
            "rule": br.RERUN_THREE,
            "expect": br.task_outcome(appearances, 1_000_000, br.RERUN_THREE),
        }
        for name, appearances in rows
    ]


def score_v3_cases() -> list[dict]:
    """The score under ``provider_rerun_v3``: the hosted runs' pattern of 2026-12-05 (20 tasks: 14
    not scored, model unavailable; 3 graded by rule 3a, 2 of them resolved; 1 failed with a
    verdict; 2 resolved cleanly), a mix of causes, every task not scored, and none."""
    pattern = {
        f"u{i:02d}": {"cause": "not_scored", "not_scored_cause": "model_unavailable"}
        for i in range(14)
    }
    pattern.update(
        {
            "r0": {"cause": "resolved", "not_scored_cause": None},
            "r1": {"cause": "resolved", "not_scored_cause": None},
            "r2": {"cause": "failed", "not_scored_cause": None},
            "v0": {"cause": "failed", "not_scored_cause": None},
            "c0": {"cause": "resolved", "not_scored_cause": None},
            "c1": {"cause": "resolved", "not_scored_cause": None},
        }
    )
    mix = {
        "a": {"cause": "resolved", "not_scored_cause": None},
        "b": {"cause": "failed", "not_scored_cause": None},
        "c": {"cause": "not_scored", "not_scored_cause": "provider_overloaded"},
        "d": {"cause": "not_scored", "not_scored_cause": "billing"},
        "e": {"cause": "not_scored", "not_scored_cause": "platform_fault"},
        "f": {"cause": "cancelled", "not_scored_cause": None},
        "g": {"cause": "not_run", "not_scored_cause": None},
    }
    rows = [
        ("the hosted runs' pattern", pattern, sorted(pattern)),
        ("a mix of causes, one task with no outcome", mix, sorted(mix) + ["h"]),
        ("every task not scored", {"a": mix["c"], "b": mix["d"]}, ["a", "b"]),
        ("none not scored", {"a": mix["a"], "b": mix["b"]}, ["a", "b"]),
        ("a cancelled task makes it incomplete", {"a": mix["a"], "f": mix["f"]}, ["a", "f"]),
        ("a task not run makes it incomplete", {"a": mix["a"]}, ["a", "g"]),
    ]
    return [
        {
            "name": name,
            "outcomes": outcomes,
            "tasks": tasks,
            "rule": br.RERUN_THREE,
            "expect": br.score(outcomes, tasks, br.RERUN_THREE),
        }
        for name, outcomes, tasks in rows
    ]


def descriptor_v3_cases() -> list[dict]:
    (base,) = [case for case in descriptor_cases() if case["name"] == "a model batch"]
    inputs = {**base["inputs"], "rerun_rule": br.RERUN_THREE}
    document = br.descriptor(**inputs)
    digest = br.descriptor_sha256(document)
    return [
        {
            "name": "a model batch under provider_rerun_v3",
            "inputs": inputs,
            "expect": {
                "descriptor": document,
                "descriptor_sha256": digest,
                "child_nonces": {str(i): br.child_nonce(digest, i) for i in (0, 1, 2, 36)},
            },
        }
    ]


QA_ITEMS = [f"q{index:04d}" for index in range(1200)]


def qa_task_list_bytes() -> bytes:
    """A catalog with a QA set (no tasks: its items are in its pack's index) and a Harbor set."""
    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "sets": [
            {"set_id": "hle", "harness": "qa", "tasks": []},
            {
                "set_id": "terminal-bench-2",
                "harness": "harbor",
                "tasks": [{"task_id": "regex-log", "image": None, "grader_image": None}],
            },
        ],
    }
    return (json.dumps(document, indent=1) + "\n").encode()


def qa_resolve_cases(raw: bytes) -> list[dict]:
    """``resolve_items`` over the QA set's item ids (``QA_ITEMS``, 1,200: above ``MAX_SET_TASKS``;
    a case's own ``items`` instead where it names them)."""
    sha = hashlib.sha256(raw).hexdigest()
    seed = "5eed" * 8
    cases = [
        ("all items", _selection("hle", {"kind": "all"}, sha)),
        ("a sample of 3", _selection("hle", {"kind": "sample", "n": 3, "seed": seed}, sha)),
        (
            "a sample of 1,100 (above the task cap)",
            _selection("hle", {"kind": "sample", "n": 1100, "seed": seed}, sha),
        ),
        (
            "a sample larger than the configuration",
            _selection("hle", {"kind": "sample", "n": 1201, "seed": seed}, sha),
        ),
        (
            "a sample within a filter",
            _selection(
                "hle",
                {"kind": "sample", "n": 2, "seed": seed, "within": {"categories": ["x"]}},
                sha,
            ),
        ),
        (
            "a list in its own order",
            _selection("hle", {"kind": "list", "tasks": ["q0007", "q0002"]}, sha),
        ),
        (
            "a list naming an unknown item",
            _selection("hle", {"kind": "list", "tasks": ["q9999"]}, sha),
        ),
        ("a filter", _selection("hle", {"kind": "filter", "categories": ["x"]}, sha)),
        ("a Harbor set", _selection("terminal-bench-2", {"kind": "all"}, sha)),
        ("another catalog", _selection("hle", {"kind": "all"}, _sha("other"))),
        ("a set not listed", _selection("gpqa", {"kind": "all"}, sha)),
        (
            "a list naming an item twice",
            _selection("hle", {"kind": "list", "tasks": ["q0003", "q0001", "q0003"]}, sha),
        ),
    ]
    own_items = [
        ("a configuration with no item", _selection("hle", {"kind": "all"}, sha), []),
        (
            "an unreadable item id",
            _selection("hle", {"kind": "all"}, sha),
            ["q0001", "q 0002"],
        ),
        (
            "an item id twice in the configuration",
            _selection("hle", {"kind": "all"}, sha),
            ["q0001", "q0002", "q0001"],
        ),
    ]
    out = []
    for name, selection, items in [(*case, None) for case in cases] + own_items:
        try:
            expect: dict = {
                "items": br.resolve_items(selection, raw, QA_ITEMS if items is None else items)
            }
        except br.SelectionError as exc:
            expect = {"error": exc.reason}
        case = {"name": name, "selection": selection}
        if items is not None:
            case["items"] = items
        out.append({**case, "expect": expect})
    return out


def _qa_spec() -> dict:
    """The QA blocks of a QA child's run spec v5 (the fields ``qa_settings`` reads)."""
    return {
        "set": {"qa": {"config_id": "hle-text", "pack_sha256": _sha("pack")}},
        "qa": {
            "samples": 1,
            "sampling": {"temperature_micros": 0},
            "judge": {
                "provider": "chutes",
                "model": "moonshotai/Kimi-K3-TEE",
                "settings": {"temperature_micros": 0},
                "template_sha256": _sha("template"),
            },
        },
    }


def qa_descriptor_cases(raw: bytes) -> list[dict]:
    """A QA batch's descriptor (``settings.qa``, 1,100 items) and the forms ``check_descriptor``
    refuses."""
    sha = hashlib.sha256(raw).hexdigest()
    settings = br.settings_of(
        agent=br.QA_AGENT,
        model={"provider": "chutes", "name": "moonshotai/Kimi-K3-TEE"},
        egress_allow_sha256=br.allowlist_sha256([]),
        tee_requested="any",
        boundary={"mode": "isolated"},
        sandbox_variant="standard",
        candidate_catalog_sha256=None,
        qa=br.qa_settings(_qa_spec()),
    )
    selection = _selection("hle", {"kind": "sample", "n": 1100, "seed": "5eed" * 8}, sha)
    items = br.resolve_items(selection, raw, QA_ITEMS)
    inputs = {
        "batch_id": "7a1c2d3e-4b5a-4c6d-8e7f-001122334466",
        "created_at": "2026-12-06T12:00:00.000000Z",
        "selection": selection,
        "catalog_statement_sha256": _sha("statement"),
        "tasks": items,
        "settings": settings,
        "rerun_rule": br.RERUN_THREE,
        "client_nonce": None,
    }
    document = br.descriptor(**inputs)
    digest = br.descriptor_sha256(document)
    out = [
        {
            "name": "a QA batch of 1,100 items under provider_rerun_v3",
            "inputs": inputs,
            "expect": {
                "descriptor": document,
                "descriptor_sha256": digest,
                "child_nonces": {str(i): br.child_nonce(digest, i) for i in (0, 1, 2, 1099)},
            },
        }
    ]

    def refused(name, change):
        changed = json.loads(json.dumps(document))
        change(changed)
        try:
            br.check_descriptor(changed)
            verdict = "accepted"
        except br.DescriptorError:
            verdict = "refused"
        out.append({"name": name, "document": changed, "expect": verdict})

    refused("QA settings on a Harbor agent", lambda d: d["settings"].update(agent="terminus-2"))
    refused("a QA batch under one_rerun_v2", lambda d: d.update(rerun_rule=br.RERUN_TWO))
    refused("a QA batch under none", lambda d: d.update(rerun_rule=br.RERUN_NONE))
    refused("QA settings with a key missing", lambda d: d["settings"]["qa"].pop("judge"))
    refused("QA settings with 11 samples", lambda d: d["settings"]["qa"].update(samples=11))
    refused(
        "a model batch of 1,100 tasks",
        lambda d: (d["settings"].pop("qa"), d["settings"].update(agent="terminus-2")),
    )
    refused(
        "a direct batch without QA settings (an earlier form)",
        lambda d: (
            d["settings"].pop("qa"),
            d.update(
                n_tasks=2,
                selection={**d["selection"], "select": {**d["selection"]["select"], "n": 2}},
            ),
        ),
    )
    return out


def qa_stop_cases() -> list[dict]:
    """``stop_reason`` of a QA trial: its message is read with the gate's prefix."""
    rows = [
        ("QA: attestation failed stops", _qa("model_attestation_failed; upstream 400")),
        (
            "QA: unavailable does not stop",
            _qa(
                "model_attestation_unavailable; no listed instance is attested with an unused nonce"
            ),
        ),
        ("Harbor: attestation failed stops", _failed(L + "model_attestation_failed; upstream 400")),
        (
            "Harbor: an unprefixed text is not a latch",
            _failed("model_attestation_failed; upstream 400"),
        ),
    ]
    return [
        {
            "name": name,
            "trial": trial,
            "expect": {
                "stop": br.stop_reason(trial),
                "not_scored_cause": br.not_scored_cause(trial),
            },
        }
        for name, trial in rows
    ]


def document_v3() -> dict:
    qa_raw = qa_task_list_bytes()
    return {
        "schema": SCHEMA_V3,
        "rules": br.RULES_VERSION,
        "module_sha256": hashlib.sha256(MODULE.read_bytes()).hexdigest(),
        "constants": {
            "not_scored_causes": list(br.NOT_SCORED_CAUSES),
            "provider_causes": list(br.PROVIDER_CAUSES),
            "rerun_kinds": list(br.V3_KINDS),
            "provider_reruns": br.PROVIDER_RERUNS,
            "latency_reruns": br.LATENCY_RERUNS,
            "provider_rerun_backoff_seconds": list(br.PROVIDER_RERUN_BACKOFF),
            "latency_in_flight_seconds": br.LATENCY_IN_FLIGHT_SECONDS,
            "latency_hold_share_ppm": br.LATENCY_HOLD_SHARE_PPM,
            "max_reruns": {rule: br.max_reruns(rule) for rule in br.RERUN_RULES},
            "open_waits": list(br.OPEN_WAITS),
            "scored_result_keys": list(br.SCORED_RESULT_KEYS),
            "qa_rerun_rules": list(br.QA_RERUN_RULES),
            "qa_settings_keys": list(br.QA_SETTINGS_KEYS),
            "max_qa_items": br.MAX_QA_ITEMS,
        },
        "classifier": classifier_cases(),
        "descriptors": descriptor_v3_cases(),
        "reruns": rerun_v3_cases(),
        "v1_reruns_under_v3": v1_cases_under_v3(),
        "appearances": appearance_v3_cases(),
        "outcomes": outcome_v3_cases(),
        "scores": score_v3_cases(),
        "qa_task_list": qa_raw.decode(),
        "qa_items": QA_ITEMS,
        "qa_resolve": qa_resolve_cases(qa_raw),
        "qa_descriptors": qa_descriptor_cases(qa_raw),
        "qa_stops": qa_stop_cases(),
    }


def document() -> dict:
    raw = task_list_bytes()
    return {
        "schema": SCHEMA,
        "rules": br.RULES_VERSION,
        "module_sha256": V1_MODULE_SHA256,
        "task_list": raw.decode(),
        "task_list_sha256": hashlib.sha256(raw).hexdigest(),
        "resolve": resolve_cases(raw),
        "descriptors": descriptor_cases(),
        "allowlists": allowlist_cases(),
        "reruns": rerun_cases(),
        "outcomes": outcome_cases(),
        "scores": score_cases(),
        "appearances": appearance_cases(),
        "site_picker": site_picker_cases(),
    }


def render() -> bytes:
    return (json.dumps(document(), indent=1, sort_keys=True) + "\n").encode()


def render_v3() -> bytes:
    return (json.dumps(document_v3(), indent=1, sort_keys=True) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    status = 0
    for out, data in ((OUT, render()), (OUT_V3, render_v3())):
        if args.write:
            out.write_bytes(data)
            print(f"wrote {out.relative_to(ROOT)} sha256 {hashlib.sha256(data).hexdigest()}")
        elif not out.is_file() or out.read_bytes() != data:
            print(f"DIFFERS: {out.relative_to(ROOT)}; run python tools/batch_vectors.py --write")
            status = 1
        else:
            print(f"equal: {out.relative_to(ROOT)} sha256 {hashlib.sha256(data).hexdigest()}")
    return status


if __name__ == "__main__":
    sys.exit(main())
