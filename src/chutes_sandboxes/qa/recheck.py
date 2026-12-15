"""R9: a hosted QA run re-checked offline with the user's own pack (the shared module's J15).

An export of a QA run carries digests and grades, never prompts, keys, judge requests or judge
replies, and the run model's replies only as the set's ``replies_visible`` allows. The user
builds the configuration's pack from their own download of the pinned dataset
(``python -m chutes_sandboxes.qa pack``) and gives it with ``--qa-pack DIR``. Then:

1. **The pack is the one the run signed**: ``load_pack`` with the spec's ``set.qa.pack_sha256``
   and ``index_sha256`` pins, and the header's ``keys.jsonl`` and ``scan.json`` digests the spec's.
   Another pack (another download, another converter) cannot re-check the run: unverifiable.
2. **The requests are rebuilt**: the export withholds every request by rule and
   carries its envelope (``qa_withheld``: the request without ``messages``, bound to the accept's
   ``envelope_sha256``, and its key order). Each chat request is rebuilt from its envelope and the
   sample's messages from the user's pack, each judge request (where the export carries the reply
   it judged) from its envelope and the official template over the item, the key and the reply,
   with the shared ``qa_rebuild_request``, as the runner's gate serializes a request. A rebuilt
   request is kept only when its sha256 and size are the accept's: the exact request the runner
   sent.
3. **J15 with the user's pack**: the shared module's J15 over the export's view with the pack's
   ``index.json`` and ``scan.json`` (``view["qa"]``) and the rebuilt requests: every chat
   request's messages are the signed prompt of its sample and carry no scan string, its envelope
   is the spec's, every judge call follows every chat outcome of its item, and every
   ``qa_grade`` names its reply, the spec's method and the item's keyed key digest.
4. **The grades are re-derived** where the reply is in the export (``replies_visible`` ``owner``
   or ``public``): a code method's grade from the reply and the user's key.
5. **The run's scores** are recomputed from the signed grades (``summarize``) of each item's
   final attempt (shared module revision 6: under the run's in-run re-run rule its highest finished
   attempt, one with a signed result or cut by the run deadline; an earlier attempt's grades do not
   count).

``pass`` when the pack is the signed one, J15 passes for every QA trial and every re-derived
grade equals the signed one; a judge request over a reply the export withholds by rule cannot be
rebuilt by anyone outside the runner, so J15 states that trial ``withheld`` (its envelope checked)
and the reason counts it, without failing; ``fail`` when J15 fails or a re-derived grade differs;
``unverifiable`` (named) without ``--qa-pack``, with another pack, when J15 is unproven or has no
row for a trial, or when a withheld request other than such a judge request does not rebuild to
the signed bytes; ``not_applicable`` for a run of another harness. Nothing here prints an item,
a key, a prompt or a reply: counts and digests only.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa.pack import Pack, PackError, load_pack

PASS, FAIL, UNVERIFIABLE, NOT_APPLICABLE = "pass", "fail", "unverifiable", "not_applicable"
WITHHELD = "withheld"  # the shared check's rule result for a body withheld by rule
WITHOUT_PACK = (
    "a QA run's prompts, keys and judge requests are never exported: give your own copy of the "
    "configuration's pack (--qa-pack DIR, built by `python -m chutes_sandboxes.qa pack` from your "
    "download of the pinned dataset) to re-check its requests, key scan and grades"
)
CODE_METHODS = ("mcq_letter", "graphwalks_f1")


@dataclass
class QARecheck:
    """R9's outcome: ``result`` (``pass``, ``fail``, ``unverifiable``, ``not_applicable``), a
    one-line ``reason`` (counts and digests only), what was rebuilt and re-graded, the J15 row
    per QA trial, and the run's scores from the signed grades."""

    result: str
    reason: str
    trials: int = 0
    requests: int = 0
    rebuilt: int = 0
    # Judge requests withheld by rule your pack cannot rebuild (the reply they judged is
    # withheld too), checked on their envelopes only; and other requests not rebuilt.
    withheld: int = 0
    unrebuilt: int = 0
    regraded: int = 0
    not_regraded: int = 0
    rules: dict[str, str] = field(default_factory=dict)
    summary: dict[str, Any] | None = None
    judge: str | None = None  # ``judge_label``: who graded the judged method's replies
    grading: str | None = None  # ``grading_label``: "graded by <method>"

    def envelope_label(self) -> str | None:
        """The verified line's clause for judge requests checked on their envelopes only (their
        replies withheld by rule), or None."""
        if not self.withheld:
            return None
        return f"judge requests checked on their envelopes: {self.withheld}"

    def to_json(self) -> dict[str, Any]:
        return {
            "result": self.result,
            "reason": self.reason,
            "grading": self.grading,
            "judge": self.judge,
            "trials": self.trials,
            "requests": self.requests,
            "rebuilt": self.rebuilt,
            "withheld": self.withheld,
            "unrebuilt": self.unrebuilt,
            "regraded": self.regraded,
            "not_regraded": self.not_regraded,
            "j15": dict(self.rules),
            "summary": self.summary,
        }


ATTESTED_JUDGE = (
    "attested (its calls went end to end encrypted to attested instances; R7 does not re-check "
    "the judge's attestation)"
)


def judge_label(spec: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> str | None:
    """The judge a QA run names (``spec.qa.judge``), as the run's records show it, or None for a
    code-graded run: "judge: <model>, attested" when the run made judge calls and every one went
    end to end encrypted to an attested instance (its accept carries the E2EE form), "judge:
    <model>, not attested" otherwise (an OpenRouter judge, a Chutes judge the model list does not
    mark TEE), "judge: <model>, no call made" without a judge call; "self-judged" added when the
    judge is the run's own model."""
    judge = _mapping(_mapping(spec.get("qa")).get("judge"))
    model = judge.get("model")
    if not isinstance(model, str):
        return None
    calls = [
        r["data"]
        for r in records
        if r.get("op") == "model_call"
        and r.get("stage") == "accept"
        and isinstance(r.get("data"), Mapping)
        and r["data"].get("purpose") == ss.JUDGE_PURPOSE
    ]
    if not calls:
        status = "no call made"
    elif judge.get("provider") == "chutes" and all("e2ee" in data for data in calls):
        status = ATTESTED_JUDGE
    else:
        status = "not attested"
    label = f"judge: {model} ({judge.get('provider')}), {status}"
    if model == _mapping(spec.get("model")).get("model"):
        label += ", self-judged"
    return label


def grading_label(spec: Mapping[str, Any]) -> str | None:
    """ "graded by <method>" (the signed spec's ``set.qa.method``), or None outside a QA run."""
    method = _mapping(_mapping(spec.get("set")).get("qa")).get("method")
    return f"graded by {method}" if isinstance(method, str) else None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def withheld_by_rule(
    view: Mapping[str, Any], records: Sequence[Mapping[str, Any]]
) -> dict[tuple[str, str], Mapping[str, Any]]:
    """``{(kind, sha256): entry}`` of the export's ``qa_withheld`` entries that hold by
    the shared rule (``qa_withheld_rule``, ``qa_withheld_key``) in a QA run, a body any other
    model call or relay call of the run names excluded, as the shared check reads them. An
    entry outside the rule is not read: its body stays missing, and the shared J6 fails it."""
    spec = view.get("spec")
    entries = view.get("qa_withheld")
    if _mapping(_mapping(spec).get("set")).get("harness") != ss.QA_HARNESS or not isinstance(
        entries, list
    ):
        return {}
    allowed, others = ss.qa_withheld_rule(records, spec)
    trials = {
        r["data"]["trial_id"]
        for r in records
        if r.get("op") == "trial_open" and isinstance(r.get("data"), Mapping)
    }
    others = set(others) | {
        (kind, sha)
        for scope in (None, *sorted(trials))
        for accept, outcome in ss.relay_calls(records, scope)
        for kind, sha, _ in ss.relay_call_bodies(accept, outcome)
    }
    out: dict[tuple[str, str], Mapping[str, Any]] = {}
    for entry in entries:
        key = ss.qa_withheld_key(entry, allowed)
        if key is None or key in others or key in out:
            continue
        out[key] = entry
    return out


def _reply_text(data: Any) -> str:
    """A stored reply's final ``content`` (never its reasoning), as the runner reads it."""
    try:
        content = data["choices"][0]["message"].get("content")
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
        )
    return ""


def _body(view: Mapping[str, Any], sha: Any) -> bytes | None:
    text = (view.get("bodies") or {}).get(sha) if isinstance(sha, str) else None
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return raw if _sha(raw) == sha else None


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _records(view: Mapping[str, Any]) -> list[dict[str, Any]]:
    entries = (view.get("runner") or {}).get("records") or []
    return [e["record"] for e in entries if isinstance(e, Mapping) and "record" in e]


def recheck_qa(
    view: Mapping[str, Any],
    pack_dir: Path | None,
    *,
    records: Sequence[Mapping[str, Any]] | None = None,
    check: Callable[[Mapping[str, Any]], Mapping[str, Any]] = ss.check_run_bundle,
) -> QARecheck:
    """R9 over a verified run's crosscheck ``view`` (module docstring). ``records``: the runner
    records the walk verified (default: the view's); ``check`` the shared evaluator."""
    spec: Mapping[str, Any] = _mapping(view.get("spec"))
    item = _mapping(spec.get("set"))
    if item.get("harness") != ss.QA_HARNESS:
        return QARecheck(NOT_APPLICABLE, "not a QA run")
    records = list(records if records is not None else _records(view))
    judge = judge_label(spec, records)
    grading = grading_label(spec)
    suffix = "".join(f"; {part}" for part in (grading, judge) if part)
    if pack_dir is None:
        return QARecheck(UNVERIFIABLE, WITHOUT_PACK + suffix, judge=judge, grading=grading)
    pins = _mapping(item.get("qa"))
    try:
        pack = load_pack(
            pack_dir,
            expected_pack_sha256=pins.get("pack_sha256"),
            expected_index_sha256=pins.get("index_sha256"),
        )
        files = pack.header["files"]
        if files.get("keys.jsonl") != pins.get("keys_sha256") or files.get("scan.json") != pins.get(
            "scan_sha256"
        ):
            raise PackError("the keys or scan digests are not the run's")
        scan_doc = json.loads((pack_dir / "scan.json").read_bytes())
    except (PackError, OSError, ValueError, KeyError, TypeError) as exc:
        return QARecheck(
            UNVERIFIABLE,
            f"your pack is not the configuration the run signed ({type(exc).__name__}: {exc})"[:512]
            + suffix,
            judge=judge,
            grading=grading,
        )
    trials = {
        r["data"]["trial_id"]: r["data"]["task_id"]
        for r in records
        if r.get("op") == "trial_open" and isinstance(r.get("data"), Mapping)
    }
    bodies = dict(view.get("bodies") or {})
    held = withheld_by_rule(view, records)
    out = QARecheck(PASS, "", trials=len(trials), judge=judge, grading=grading)
    _rebuild_chats(pack, records, trials, view, held, bodies, out)
    _rebuild_judges(spec, pack, records, view, held, bodies, out)
    out.unrebuilt = out.requests - out.rebuilt - out.withheld
    checked = check({**view, "bodies": bodies, "qa": {"index": pack.index, "scan": scan_doc}})
    rows = [
        row
        for row in (checked.get("crosscheck") or {}).get("rules") or []
        if row.get("id") == "J15" and row.get("trial_id") in trials
    ]
    out.rules = {row["trial_id"]: row["result"] for row in rows}
    mismatched = _regrade(spec, pack, records, trials, view, out)
    out.summary = _summary(spec, records)
    failing = sorted(t for t, r in out.rules.items() if r == FAIL)
    open_ = sorted(t for t, r in out.rules.items() if r == "unproven")
    # Every QA trial has its J15 row (a v5 report states one per trial); a trial without one is
    # not checked, so the run is not verified by it.
    rowless = sorted(set(trials) - set(out.rules))
    held_rows = sorted(t for t, r in out.rules.items() if r == WITHHELD)
    counts = (
        f"{out.trials} trials, {out.rebuilt} of {out.requests} requests rebuilt from your pack"
        + (
            f", {out.withheld} judge requests withheld by rule (the replies they judged are "
            "withheld too: checked on their envelopes)"
            if out.withheld
            else ""
        )
        + f", {out.regraded} grades re-derived ({out.not_regraded} not: no reply in the export)"
    )
    if failing or mismatched:
        out.result = FAIL
        named = [f"J15 fails for trial {t}" for t in failing[:3]] + mismatched[:3]
        out.reason = "; ".join(named) + f" ({counts})"
    elif rowless:
        out.result = UNVERIFIABLE
        out.reason = f"the shared check states no J15 row for {len(rowless)} trial(s) ({counts})"
    elif open_:
        out.result = UNVERIFIABLE
        out.reason = (
            f"J15 is unproven for {len(open_)} trial(s): a body or pack document it needs is "
            f"in neither the export nor your pack ({counts})"
        )
    elif out.unrebuilt:
        out.result = UNVERIFIABLE
        out.reason = (
            f"{out.unrebuilt} request(s) the export withholds your pack does not rebuild to the "
            f"bytes the runner signed ({counts})"
        )
    else:
        out.reason = (
            "your pack is the signed configuration; J15 passes"
            + (f" ({len(held_rows)} trial(s) withheld by rule)" if held_rows else "")
            + f" ({counts})"
        )
    out.reason += suffix
    return out


def _accepts(
    records: Sequence[Mapping[str, Any]], purpose: str
) -> list[tuple[Mapping[str, Any], Mapping[str, Any] | None]]:
    outcomes = {
        r["data"]["call_id"]: r
        for r in records
        if r.get("op") == "model_call" and r.get("stage") == "outcome"
    }
    return [
        (r, outcomes.get(r["data"]["call_id"]))
        for r in records
        if r.get("op") == "model_call"
        and r.get("stage") == "accept"
        and r["data"].get("purpose") == purpose
    ]


def _rebuild(
    entry: Mapping[str, Any] | None,
    data: Mapping[str, Any],
    candidates: Sequence[Any],
    bodies: dict[str, str],
    out: QARecheck,
) -> None:
    """A withheld request rebuilt (``qa_rebuild_request``) from its ``qa_withheld``
    entry's envelope and the candidate messages whose digest the accept names, kept (in
    ``bodies``) when its bytes are the signed sha256 and size."""
    if entry is None:
        return
    for messages in candidates:
        if ss.canonical_sha256(messages) != data.get("messages_sha256"):
            continue
        raw = ss.qa_rebuild_request(entry, messages)
        if raw is not None:
            bodies[str(data["request_sha256"])] = base64.b64encode(raw).decode("ascii")
            out.rebuilt += 1
        return


def _rebuild_chats(
    pack: Pack,
    records: Sequence[Mapping[str, Any]],
    trials: Mapping[str, str],
    view: Mapping[str, Any],
    held: Mapping[tuple[str, str], Mapping[str, Any]],
    bodies: dict[str, str],
    out: QARecheck,
) -> None:
    """Each chat request the export withholds, rebuilt from its envelope and the sample's
    messages in the user's pack."""
    for accept, _ in _accepts(records, "chat"):
        data = accept["data"]
        out.requests += 1
        sha = data.get("request_sha256")
        if _body(view, sha) is not None:
            out.rebuilt += 1
            continue
        prompt = pack.prompts.get(trials.get(data.get("trial_id"), ""))
        if prompt is None:
            continue
        samples = prompt.messages if prompt.per_sample else [prompt.messages]
        _rebuild(held.get(("model_request", str(sha))), data, samples, bodies, out)


def _rebuild_judges(
    spec: Mapping[str, Any],
    pack: Pack,
    records: Sequence[Mapping[str, Any]],
    view: Mapping[str, Any],
    held: Mapping[tuple[str, str], Mapping[str, Any]],
    bodies: dict[str, str],
    out: QARecheck,
) -> None:
    """Each judge request the export withholds, rebuilt where the export carries the reply it
    judged (the grade's chat call's stored reply): its envelope and the official template's
    messages over the item, the key and that reply, as the runner's ``qa_run`` builds them. A
    judge request over a reply the export withholds by rule is ``withheld`` (its envelope is
    checked, its messages cannot be rebuilt)."""
    qa = spec.get("qa") or {}
    method = ((spec.get("set") or {}).get("qa") or {}).get("method")
    if not isinstance(qa.get("judge"), Mapping):
        return
    calls = {a["data"]["call_id"]: (a, o) for a, o in _accepts(records, "chat")}
    judges = _accepts(records, ss.JUDGE_PURPOSE)
    for grade in (r for r in records if r.get("op") == ss.QA_GRADE_KIND):
        data = grade["data"]
        named = set(data.get("judge_call_ids") or [])
        judged = [accept["data"] for accept, _ in judges if accept["data"]["call_id"] in named]
        chat = calls.get(data.get("chat_call_id"))
        reply_sha = ((chat[1] or {}).get("data") or {}).get("response_sha256") if chat else None
        reply_raw = _body(view, reply_sha)
        messages_list: list[list[dict[str, Any]]] = []
        item_id = data.get("item_id")
        prompt, key = pack.prompts.get(item_id), pack.keys.get(item_id)
        if reply_raw is not None and prompt is not None and key is not None:
            try:
                reply = _reply_text(json.loads(reply_raw))
                messages_list = _judge_messages(method, prompt, key, data.get("sample", 0), reply)
            except (ValueError, KeyError, TypeError, IndexError):
                messages_list = []
        for accept_data in judged:
            out.requests += 1
            sha = accept_data.get("request_sha256")
            if _body(view, sha) is not None:
                out.rebuilt += 1
            elif reply_raw is None and ("model_response", str(reply_sha)) in held:
                out.withheld += 1
            else:
                entry = held.get(("model_request", str(sha)))
                _rebuild(entry, accept_data, messages_list, bodies, out)


def _judge_messages(
    method: Any, prompt: Any, key: Mapping[str, Any], sample: int, reply: str
) -> list[list[dict[str, Any]]]:
    """The judge messages ``qa_run`` builds for a sample's reply: one for HLE, one per rubric
    item for HealthBench."""
    if method == "hle_judge":
        from chutes_sandboxes.qa.convert.hle import question_of

        question = question_of(prompt.messages_for(sample))
        return [g.hle_judge_messages(question, reply, key["answer"])]
    if method == "healthbench_rubric":
        conversation = prompt.messages_for(sample)
        return [
            g.healthbench_judge_messages(conversation, reply, crit["criterion"], crit["points"])
            for crit in key["rubric"]
        ]
    return []


def _regrade(
    spec: Mapping[str, Any],
    pack: Pack,
    records: Sequence[Mapping[str, Any]],
    trials: Mapping[str, str],
    view: Mapping[str, Any],
    out: QARecheck,
) -> list[str]:
    """Each code-graded ``qa_grade`` re-derived from its reply (when the export carries it) and
    the user's key; the mismatches, named by trial and sample."""
    method = ((spec.get("set") or {}).get("qa") or {}).get("method")
    if method not in CODE_METHODS:
        return []
    outcomes = {
        r["data"]["call_id"]: r
        for r in records
        if r.get("op") == "model_call" and r.get("stage") == "outcome"
    }
    mismatched: list[str] = []
    for grade in (r for r in records if r.get("op") == ss.QA_GRADE_KIND):
        data = grade["data"]
        outcome = outcomes.get(data.get("chat_call_id"))
        raw = _body(view, (outcome or {}).get("data", {}).get("response_sha256"))
        key = pack.keys.get(data.get("item_id"))
        if raw is None or key is None:
            out.not_regraded += 1
            continue
        try:
            reply = _reply_text(json.loads(raw))
            if method == "mcq_letter":
                found = g.grade_mcq_letter(reply, key["letters"][data["sample"]])
            else:
                found = g.grade_graphwalks(reply, key["answer_nodes"])
        except (ValueError, KeyError, TypeError, IndexError):
            out.not_regraded += 1
            continue
        out.regraded += 1
        if found.score_micros != data.get("score_micros"):
            mismatched.append(
                f"trial {data.get('trial_id')} sample {data.get('sample')}: the grade re-derives "
                f"to {found.score_micros}, signed {data.get('score_micros')}"
            )
    return mismatched


def _final_trials(spec: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> set[str]:
    """The trial of each item's final attempt (shared module revision 6, ``ss.trial_final_attempt``)
    over its finished attempts, as the service counts them: a signed result's class, and an attempt
    the run deadline cut (``ss.established_cut`` over these verified records) with no signed
    result as ``platform_fault``. Under the run's in-run re-run rule the highest; otherwise
    attempt 1 unless ``platform_fault``. An item none of whose attempts finished (a view cut short
    before its result, which the run check reports) keeps its highest opened attempt, as R9 read
    every trial before in-run re-runs."""
    opened: dict[str, tuple[str, int]] = {}
    signed: dict[str, Any] = {}
    for record in records:
        data = record.get("data")
        if not isinstance(data, Mapping):
            continue
        if record.get("op") == "trial_open" and type(data.get("attempt")) is int:
            opened.setdefault(
                str(data.get("trial_id")), (str(data.get("task_id")), data["attempt"])
            )
        elif record.get("op") == "trial_result":
            signed.setdefault(str(data.get("trial_id")), data.get("class"))
    classes: dict[str, dict[int, Any]] = {}
    highest: dict[str, int] = {}
    for trial_id, (task_id, attempt) in opened.items():
        highest[task_id] = max(attempt, highest.get(task_id, attempt))
        if trial_id in signed:
            classes.setdefault(task_id, {})[attempt] = signed[trial_id]
        elif ss.established_cut(records, trial_id):
            classes.setdefault(task_id, {})[attempt] = "platform_fault"
    final = {
        task_id: ss.trial_final_attempt(spec, classes[task_id]) if task_id in classes else attempt
        for task_id, attempt in highest.items()
    }
    return {
        trial_id for trial_id, (task_id, attempt) in opened.items() if final.get(task_id) == attempt
    }


def _summary(spec: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The run's scores from the signed grades of each item's final attempt (``_final_trials``;
    an earlier attempt's grades, under the in-run re-run rule, do not count): items graded, the
    mean item score (micros, half away from zero), and for HealthBench the clipped mean."""
    method = ((spec.get("set") or {}).get("qa") or {}).get("method")
    finals = _final_trials(spec, records)
    per_item: dict[str, list[int]] = {}
    for grade in (r for r in records if r.get("op") == ss.QA_GRADE_KIND):
        data = grade["data"]
        if str(data.get("trial_id")) not in finals:
            continue
        per_item.setdefault(str(data.get("trial_id")), []).append(int(data["score_micros"]))
    means = [g.mean_micros(scores) for scores in per_item.values() if scores]
    summary: dict[str, Any] = {"trials_graded": len(means)}
    if means:
        mean = (
            g.clipped_mean_micros(means) if method == "healthbench_rubric" else g.mean_micros(means)
        )
        summary["score_micros"] = mean
    return summary
