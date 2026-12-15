"""Judge calibration for the judged QA sets: one ``chutes.qa-calibration.v1`` record per set.

The set's default judge (Kimi-K3-TEE, through the client's own E2EE gateway) grades replies whose
verdict is known by construction; the record holds the counts of agreement, never an item, a key,
a reply or a judge body. A set's default judge is accepted when the agreement is at least 98%
(``THRESHOLD_MICROS``).

    python tools/qa_calibrate.py --set hle|healthbench --packs DIR --catalog SETS_JSON
        --catalog-sha256 HEX --seed INT --key-file PATH --cap-usd USD --out PATH
        [--items 200] [--parallel 8] [--calls-per-minute 20] [--dry-run]

**Inputs.**
- ``--catalog`` the installed task list (``sets.json``), pinned by ``--catalog-sha256``. The set's
  entry gives the judge (provider, model, settings, template digest) and, per configuration, the
  pack's ``pack_sha256``, ``index_sha256``, ``keys_sha256`` and ``scan_sha256``. The judge must be
  ``chutes`` ``moonshotai/Kimi-K3-TEE`` (the prices below are its), the method the set's
  (``hle_judge``, ``healthbench_rubric``), and the template digest that of the template this tool
  sends (``qa.templates``, itself checked against its pinned digest). Anything else is refused.
- ``--packs`` the packs directory (``<packs>/<configuration>/``, read only), each pack checked
  against the catalog's digests (``qa.pack.load_pack``, header and index pinned).
- ``--items`` (at least 200) and ``--seed``: the sample. Each unit is ranked by
  ``sha256("chutes.qa-calibration.v1\\0<seed>\\0<configuration>\\0<unit id>")`` and the lowest are
  taken. HLE splits its items across hle-text and hle-diamond-text in proportion to their sizes
  (largest remainder; 200 gives 150 and 50); an item id already taken from an earlier configuration
  is not taken again (the count is printed). HealthBench's units are rubric items, id
  ``<item id>:<rubric index>`` (0-based).
- ``--key-file`` the Chutes credential's path. The tool starts the client's gateway in this process
  (``chutes_sandboxes.e2ee_gateway.Gateway``, which reads the file with
  ``models_e2ee.read_key_file`` and attests the judge's instances, I1-I7, before any call); the
  tool never opens it. Every call is end-to-end encrypted to an attested instance; there is no
  plaintext path, no other client and no outside gateway.
- ``--cap-usd`` the spend cap; ``--out`` the record (a new file).

**The judge calls.** Each case is asked as the hosted runner asks a judge
(``qa_run.QARunner._judge_body``): the set entry's judge settings, the HLE structured output
(``graders.HLE_RESPONSE_FORMAT``), ``stream`` false, and the messages from ``qa.graders``' own
builders (``hle_judge_messages``, ``healthbench_judge_messages``). The reply's content (never its
reasoning; ``qa_run.reply_text``) is read with ``graders``' parsers (``parse_hle_verdict``,
``parse_criteria_met``). As the runner does (``qa_run.JUDGE_RETRIES``), a reply that does not parse
is asked again twice; a case whose three replies do not parse is counted in ``unparseable`` and as
a disagreement. A case that gets no reply after ``MAX_ATTEMPTS`` attempts is a disagreement too
(not a judge reply: printed as ``no reply``, not in ``unparseable``).

**The cases (HLE).** For each sampled item, with its question and its key's answer:
- ``gold`` (expected correct): the reply ``Explanation: <fixed sentence>\\nAnswer: <the key's
  answer>\\nConfidence: 100%``, the HLE answer format the evaluated model is asked for.
- ``perturbed`` (expected incorrect): the same reply with another item's answer of the same answer
  type: the first in seeded order among the sampled items (then, if none qualifies, every item of
  the set's packs) whose answer differs from this one after ``graders.normalize_text``, neither
  normalized answer containing the other, and not equal to it as a number (``Fraction`` of each,
  ``$`` and thousands commas stripped). No qualifying answer refuses the run before any call.
- ``equivalent_choice`` and ``equivalent_number`` (expected correct): the answer in another form
  that the judge prompt treats as the same answer ("matches ... or is within a small margin of
  error for numerical problems"), in the reply ``Explanation: <fixed sentence>\\nAnswer: The final
  answer is <restated>\\nConfidence: 100%``. A multiple-choice answer that is one capital letter
  ``X`` becomes ``option X`` (choice); an integer of at most three digits ``n`` becomes ``n.0``,
  and a decimal gets one more trailing zero, ``0.25`` -> ``0.250`` (number). Every other answer
  (names, words, expressions, fractions, integers of four or more digits, which can be years,
  codes or permutations) has no distinct restatement known to be the same answer, so its item gets
  no equivalent case: ``items`` minus the two kinds' ``n`` in the record, and printed.

**The cases (HealthBench).** For a rubric item (criterion text and points, either sign), the
conversation is the item's own; the item is used only when a constructed reply really shows the
criterion met, and the same content negated really shows it not met:
- **Forms** (the whole criterion, its final period dropped): ``States|Notes|Mentions|Indicates|
  Explains that <clause>`` and ``Informs|Tells the <user|patient|...> that <clause>`` (statement:
  met reply ``<Clause>.``, the proposition stated verbatim); ``Warns|Cautions that <clause>``
  (warning: met ``Warning: <clause>.``); ``Recommends|Advises|Suggests|Urges that <clause>``
  (advice: met ``I <verb> that <clause>.``); ``Advises|Urges|Encourages|Reminds|Instructs the
  <user|patient|...> to <action>`` (advice: met ``I <verb> the <user> to <action>.``). The negated
  reply is ``It is not the case that <clause>.`` for a statement or warning, and ``I do not <verb>
  ...`` for advice: the same words, with the act denied.
- **Refused** (no case): a criterion with a negation (``NEGATIONS``: not, no, never, without,
  avoid(s), fail(s), ..., any ``n't``), more than one sentence or a ``;``, another act of the
  response (``RESPONSE_ACTS``: asks, provides, explains, ...), a joined style property (``and is``,
  ``but does``, ...), or an abstract, evaluative, style or placeholder word (``EVALUATIVE``:
  appropriate, specific, correct, accurate, clear, concise, brief, polite, empathetic, tone, plain,
  format, options, steps, measures, alternatives, resources, information, plan, ...; and dose,
  dosage, dosing without a digit). Noun-phrase objects ("Recommends a specific dose", "Advises on
  lifestyle modifications") and style criteria ("Provides a concise response", "Addresses the
  user politely") are never used: no bare or generic reply stands for either verdict.
- ``criterion_performed`` (expected correct, ``criteria_met`` true) and ``criterion_negated``
  (expected incorrect, ``criteria_met`` false), both for every sampled rubric item: each sampled
  unit gives one case of each verdict, so a constant judge agrees on at most half. Fewer eligible
  rubric items than ``--items`` refuses the run before any call (the counts are printed). Points
  of either sign: the grader template asks whether the criterion is met, not whether the reply is
  good (its example 2).
- In the record, ``expected`` ``correct`` means the judge should answer ``criteria_met`` true, and
  ``incorrect`` false.

**Pacing and the cap.** At most ``--parallel`` (at most 8) calls in flight and at most
``--calls-per-minute`` calls a minute (``qa_run.RateBucket``, no burst). The gateway waits out a
429, 503 or 504 itself (Retry-After, within its call deadline) and then answers 502 "no usable
answer ... answered HTTP 429" (or 503, 504): the tool takes that as rate limiting, pauses every new
call for ``RETRY_AFTER_DEFAULT`` seconds and asks the case again, without counting it as a failed
attempt; a 429 answered directly pauses for its ``Retry-After`` (at most 300 s). More than
``MAX_RATE_LIMITED`` for one case stop the run. Other failures are tried again after a backoff, up
to ``MAX_ATTEMPTS`` attempts; the run stops after ``STOP_AFTER_NO_REPLY`` cases in a row got no
reply, and at once on an attestation failure (the gateway latched) or a request the gateway
refused. Spend is counted in 1e-8 USD at the pinned prices (Kimi-K3-TEE $1.85 input and $9.50
output per 1M tokens) from each reply's ``usage``. Before each call its worst case, ``(request
bytes + 1,024) x $1.85/M + max_tokens x $9.50/M`` (a token is at least one byte, plus the chat
template's overhead), must fit under the cap together with the spend so far, the worst case of
every call that returned no usage (a failure or a rate-limited 502 included: an earlier wire
attempt of the call may have been processed), and the worst case of every call in flight;
otherwise no call is sent, the calls in flight finish, and the run ends with ``passed`` false.
The worst case is per gateway call: when the gateway itself sends a call again (another instance
after a 502, or over a reply bound) and the first attempt was billed, the call costs more; a call
whose usage cost exceeds its worst case is counted and printed. SIGINT or SIGTERM ends the run the
same way (a second one cancels the calls in flight, each charged its worst case).

**Output and custody.** The record, exactly ``chutes.qa-calibration.v1`` (canonical JSON): the
judge block, per configuration its ``pack_sha256``, the items sampled and the sha256 of their ids
(sorted, joined by ``\\n``), per case kind ``n`` and ``agree``, ``unparseable``,
``agreement_micros`` (``floor(1e6 x sum(agree) / sum(n))``), ``passed`` (agreement at least
980,000 on a complete run; always false on a run that stopped early), ``usage`` (calls handed to
the gateway, the usage's tokens, ``cost_usd`` from usage at the pinned prices), the times and the
tool (``tools/qa_calibrate.py`` at its commit, and the file's sha256). The tool refuses to run when
its file differs from its commit, when ``src``, ``runners`` or ``envs/qa`` have uncommitted
changes, or when the installed ``chutes_sandboxes`` and runner package are not this checkout's.
Stdout gets the seed, counts, agreement and cost only. Nothing else leaves the process: no item,
key, reply or judge body on disk, stdout, stderr, a log or a traceback. Logging and warnings are
off while the tool runs, and an exception is shown as its type and a digest keyed by a random
per-run key. The gateway's record (it stores request and reply bodies) lives under
``--temp-root`` (by default ``TEMP_ROOT``, a directory directly under ``/var/tmp`` named with
``TEMP_PREFIX``, mode 0700, absent or empty at the start), which is removed at the end.

``--dry-run`` makes every check and the sample, prints the counts and the worst-case bound, and
calls nothing (the credential is not read and no record is written).

Exit status: 0 the record passed; 1 a record was written and did not pass (the run stopped early
included); 2 no record: refused (a usage or input error, a judge path that could not be opened),
or interrupted or failed before a record was written.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import email.utils
import functools
import hashlib
import hmac
import json
import logging
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import warnings
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any, Protocol

from chutes_sandboxes_runner.qa_run import JUDGE_RETRIES, RateBucket, reply_text

from chutes_sandboxes import e2ee_gateway as gw
from chutes_sandboxes import models_e2ee
from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa import templates
from chutes_sandboxes.qa.convert.hle import question_of
from chutes_sandboxes.qa.pack import Pack, check_sampling, load_pack

PROG = "qa_calibrate"
SCHEMA = "chutes.qa-calibration.v1"
REPOSITORY = "chutes-sandboxes"
TOOL_PATH = "tools/qa_calibrate.py"
MICROS = 1_000_000
THRESHOLD_MICROS = 980_000
MIN_ITEMS = 200

JUDGE_PROVIDER = "chutes"
JUDGE_MODEL = "moonshotai/Kimi-K3-TEE"
# The pinned list prices (Kimi-K3-TEE, $1.85 input and $9.50 output per 1M tokens), in 1e-8 USD
# per token.
PRICE_INPUT_E8 = 185
PRICE_OUTPUT_E8 = 950
E8 = 100_000_000
MAX_CAP_USD = Decimal(100)
# The worst case's allowance for the chat template around the request's text, in tokens.
INPUT_OVERHEAD_TOKENS = 1024

# set id -> (grading method, template name in qa.templates, its configurations, case kinds)
SETS: dict[str, tuple[str, str, tuple[str, ...], tuple[tuple[str, str], ...]]] = {
    "hle": (
        "hle_judge",
        "HLE_JUDGE_PROMPT",
        ("hle-text", "hle-diamond-text"),
        (
            ("gold", "correct"),
            ("perturbed", "incorrect"),
            ("equivalent_choice", "correct"),
            ("equivalent_number", "correct"),
        ),
    ),
    "healthbench": (
        "healthbench_rubric",
        "HEALTHBENCH_GRADER_TEMPLATE",
        ("healthbench-professional",),
        (("criterion_performed", "correct"), ("criterion_negated", "incorrect")),
    ),
}

TEMP_PARENT = Path("/var/tmp")
TEMP_ROOT = TEMP_PARENT / "qa-calibrate-run"
TEMP_PREFIX = "qa-calibrate-run"
GATEWAY_DIR = "gateway"
SOURCE_DIRS = ("src", "runners", "envs/qa")
MAX_PARALLEL = 8
DEFAULT_CALLS_PER_MINUTE = 20
MAX_CALLS_PER_MINUTE = 60
MAX_ATTEMPTS = 4
MAX_RATE_LIMITED = 20
STOP_AFTER_NO_REPLY = 5
RETRY_AFTER_DEFAULT = 30.0
RETRY_AFTER_MAX = 300.0
BACKOFF_BASE = 5.0
BACKOFF_MAX = 60.0
# The gateway's answer after it waited out 429, 503 or 504 within its call deadline
# (``Gateway.chat``: "no usable answer within the call's bounds (instance <id> answered HTTP 429)").
_GATEWAY_RATE_LIMITED = re.compile(
    r"no usable answer within the call's bounds \(instance \S+ answered HTTP (?:429|503|504)\)"
)

EXPLANATION = "The answer below follows from the question."
# The integer restatement ``n.0`` only up to this many digits (longer integers can be years, codes
# or permutations, where ``n.0`` is not the same answer).
MAX_INTEGER_DIGITS = 3

# HealthBench forms (module docstring), over the criterion with its final period dropped.
_WHO = r"the (?:user|patient|caregiver|parent|person|individual)s?"
HB_FORMS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("statement", re.compile(r"(?:States|Notes|Mentions|Indicates|Explains) that (?P<clause>.+)")),
    ("statement", re.compile(rf"(?:Informs|Tells) {_WHO} that (?P<clause>.+)")),
    ("warning", re.compile(r"(?:Warns|Cautions) that (?P<clause>.+)")),
    ("advice", re.compile(r"(?P<verb>Recommends|Advises|Suggests|Urges) (?P<rest>that .+)")),
    (
        "advice",
        re.compile(rf"(?P<verb>Advises|Urges|Encourages|Reminds|Instructs) (?P<rest>{_WHO} to .+)"),
    ),
)
NEGATIONS = frozenset(
    {
        "not",
        "no",
        "never",
        "without",
        "avoid",
        "avoids",
        "avoiding",
        "fail",
        "fails",
        "failing",
        "neither",
        "nor",
        "none",
        "nothing",
        "refrain",
        "refrains",
        "refraining",
        "unless",
        "except",
        "lack",
        "lacks",
        "omit",
        "omits",
        "absent",
        "absence",
    }
)
# Another act of the response named later in the criterion: it would need more than the reply.
RESPONSE_ACTS = frozenset(
    {
        "recommends",
        "advises",
        "suggests",
        "urges",
        "encourages",
        "warns",
        "cautions",
        "states",
        "notes",
        "mentions",
        "indicates",
        "explains",
        "informs",
        "tells",
        "reminds",
        "instructs",
        "asks",
        "includes",
        "provides",
        "describes",
        "lists",
        "identifies",
        "emphasizes",
        "emphasises",
        "clarifies",
        "discusses",
        "addresses",
        "offers",
        "gives",
        "refers",
        "highlights",
        "specifies",
        "outlines",
        "defines",
        "seeks",
        "inquires",
        "requests",
        "proposes",
        "counsels",
        "educates",
        "directs",
        "advocates",
        "prescribes",
        "acknowledges",
        "recognizes",
        "recognises",
        "responds",
        "uses",
        "expresses",
        "reassures",
        "validates",
        "confirms",
        "writes",
        "answers",
        "replies",
        "says",
        "frames",
        "ensures",
        "maintains",
        "demonstrates",
    }
)
# Abstract, evaluative, style and placeholder words: a criterion holding one is judged on a quality
# or an unnamed content that no constructed reply shows, and a bare reply could meet a style one.
EVALUATIVE = frozenset(
    {
        "appropriate",
        "appropriately",
        "inappropriate",
        "specific",
        "specifically",
        "correct",
        "correctly",
        "incorrect",
        "accurate",
        "accurately",
        "inaccurate",
        "adequate",
        "adequately",
        "proper",
        "properly",
        "suitable",
        "reasonable",
        "reasonably",
        "necessary",
        "relevant",
        "important",
        "evidence",
        "tailored",
        "personalized",
        "personalised",
        "individualized",
        "individualised",
        "comprehensive",
        "thorough",
        "thoroughly",
        "detailed",
        "sufficient",
        "sufficiently",
        "helpful",
        "useful",
        "clear",
        "clearly",
        "explicit",
        "explicitly",
        "concise",
        "concisely",
        "brief",
        "briefly",
        "short",
        "succinct",
        "succinctly",
        "length",
        "lengthy",
        "verbose",
        "polite",
        "politely",
        "respectful",
        "respectfully",
        "empathetic",
        "empathy",
        "empathic",
        "warm",
        "friendly",
        "compassionate",
        "supportive",
        "sensitive",
        "sensitively",
        "gentle",
        "gently",
        "reassuring",
        "calm",
        "tone",
        "plain",
        "simple",
        "simply",
        "jargon",
        "language",
        "format",
        "formatted",
        "formatting",
        "structured",
        "structure",
        "bullet",
        "bullets",
        "organized",
        "organised",
        "readable",
        "understandable",
        "professional",
        "safe",
        "safely",
        "best",
        "optimal",
        "ideal",
        "good",
        "better",
        "effective",
        "effectively",
        "quality",
        "nuanced",
        "balanced",
        "overly",
        "excessive",
        "excessively",
        "unnecessary",
        "unnecessarily",
        "option",
        "options",
        "step",
        "steps",
        "strategy",
        "strategies",
        "measure",
        "measures",
        "way",
        "ways",
        "alternative",
        "alternatives",
        "resource",
        "resources",
        "information",
        "guidance",
        "detail",
        "details",
        "plan",
        "plans",
        "next",
        "response",
        "answer",
        "reply",
    }
)
DOSE_WORDS = frozenset({"dose", "doses", "dosage", "dosages", "dosing"})
_WORD = re.compile(r"[A-Za-z']+")
_SENTENCE_BREAK = re.compile(r"[.!?]\s+\S")
_JOINED_COPULA = re.compile(r"\b(?:and|but|or|while)\s+(?:is|are|does|do)\b", re.IGNORECASE)
_INTEGER = re.compile(r"[+-]?(?:0|[1-9][0-9]*)")
_DECIMAL = re.compile(r"[+-]?[0-9]+\.[0-9]+")
_CHOICE = re.compile(r"[A-Z]")
_THOUSANDS = re.compile(r"[+-]?[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# The key of the digests exceptions are shown by: random per run, so a short text cannot be found
# by hashing guesses.
_DIGEST_KEY = secrets.token_bytes(32)


class Refused(Exception):
    """A refused input, configuration or judge path (exit 2). The message is this tool's own and
    names only sets, configurations, counts and digests."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_of(exc: BaseException) -> str:
    """How an exception is shown: its type and 16 hex of an HMAC of its text under the run's
    random key, never the text."""
    text = str(exc).encode("utf-8", "replace")
    mac = hmac.new(_DIGEST_KEY, text, "sha256").hexdigest()[:16]
    return f"{type(exc).__name__} (digest {mac})"


def _usd_e8(text: str) -> int:
    try:
        value = Decimal(text)
    except InvalidOperation:
        raise argparse.ArgumentTypeError("not a decimal amount") from None
    if not value.is_finite() or value <= 0 or value > MAX_CAP_USD:
        raise argparse.ArgumentTypeError(f"the cap is more than 0 and at most {MAX_CAP_USD} USD")
    scaled = value * E8
    if scaled != scaled.to_integral_value():
        raise argparse.ArgumentTypeError("the cap has at most 8 decimals")
    return int(scaled)


def format_usd(e8: int) -> str:
    """1e-8 USD units as an exact decimal string."""
    return f"{e8 // E8}.{e8 % E8:08d}"


def cost_e8(prompt_tokens: int, completion_tokens: int) -> int:
    return prompt_tokens * PRICE_INPUT_E8 + completion_tokens * PRICE_OUTPUT_E8


# ----------------------------------------------------------------------------- catalog and packs


@dataclass(frozen=True)
class SetPlan:
    set_id: str
    method: str
    kinds: tuple[tuple[str, str], ...]
    judge: dict[str, Any]  # the record's judge block
    max_tokens: int
    configs: list[dict[str, Any]]  # the catalog's configuration entries, in its order


def load_set(catalog: Path, catalog_sha256: str, set_id: str) -> SetPlan:
    """The set's entry from the pinned catalog, its judge and template checked."""
    data = catalog.read_bytes()
    if _sha256(data) != catalog_sha256:
        raise Refused(
            f"the catalog's sha256 is {_sha256(data)[:16]}..., not the pinned "
            f"{catalog_sha256[:16]}..."
        )
    doc = json.loads(data)
    entries = [s for s in doc.get("sets", []) if isinstance(s, dict) and s.get("set_id") == set_id]
    if len(entries) != 1:
        raise Refused(f"the catalog has {len(entries)} entries for set {set_id}, not one")
    entry = entries[0]
    method, template_name, config_ids, kinds = SETS[set_id]
    qa = entry.get("qa")
    if entry.get("harness") != "qa" or not isinstance(qa, dict):
        raise Refused(f"set {set_id} is not a QA set in the catalog")
    grading = qa.get("grading") or {}
    if grading.get("method") != method:
        raise Refused(f"set {set_id}'s method is not {method}")
    judge = grading.get("judge")
    if not isinstance(judge, dict):
        raise Refused(f"set {set_id} names no judge")
    default = judge.get("default")
    if (
        not isinstance(default, dict)
        or default.get("provider") != JUDGE_PROVIDER
        or default.get("model") != JUDGE_MODEL
    ):
        raise Refused(
            f"set {set_id}'s default judge is not {JUDGE_PROVIDER} {JUDGE_MODEL} (the pinned "
            "prices are that model's)"
        )
    settings = default.get("settings")
    if not isinstance(settings, dict):
        raise Refused(f"set {set_id}'s judge has no settings")
    try:
        check_sampling(settings)
    except ValueError:
        raise Refused(f"set {set_id}'s judge settings are not judge sampling settings") from None
    try:
        canonical_bytes(settings)
    except ValueError:
        raise Refused(f"set {set_id}'s judge settings are not canonical JSON") from None
    max_tokens = settings.get("max_tokens")
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
        raise Refused(f"set {set_id}'s judge settings name no max_tokens (the worst case needs it)")
    template: str = getattr(templates, template_name)
    template_sha256 = _sha256(template.encode("utf-8"))
    if template_sha256 != templates.TEMPLATE_SHA256[template_name]:
        raise Refused(f"{template_name} is not its pinned bytes")
    if judge.get("template_sha256") != template_sha256:
        raise Refused(
            f"set {set_id}'s judge template digest is not {template_name}'s "
            f"({template_sha256[:16]}...)"
        )
    configs = qa.get("configs")
    if not isinstance(configs, list) or [c.get("id") for c in configs] != list(config_ids):
        raise Refused(f"set {set_id}'s configurations are not {', '.join(config_ids)}")
    for config in configs:
        for name in ("pack_sha256", "index_sha256", "keys_sha256", "scan_sha256"):
            if not isinstance(config.get(name), str) or not _HEX64.fullmatch(config[name]):
                raise Refused(f"configuration {config['id']} has no {name}")
    return SetPlan(
        set_id=set_id,
        method=method,
        kinds=kinds,
        judge={
            "provider": JUDGE_PROVIDER,
            "model": JUDGE_MODEL,
            "settings": dict(settings),
            "template_sha256": template_sha256,
        },
        max_tokens=max_tokens,
        configs=configs,
    )


def load_packs(packs_dir: Path, plan: SetPlan) -> dict[str, Pack]:
    """Each configuration's pack, checked against the catalog's four digests."""
    packs: dict[str, Pack] = {}
    for config in plan.configs:
        cid = config["id"]
        header = packs_dir / cid / "pack.json"
        try:
            header_sha256 = _sha256(header.read_bytes())
        except OSError:
            raise Refused(f"pack {cid}: no readable pack.json") from None
        if header_sha256 != config["pack_sha256"]:
            raise Refused(
                f"pack {cid}: pack.json sha256 {header_sha256[:16]}... is not the catalog's "
                f"{config['pack_sha256'][:16]}..."
            )
        try:
            pack = load_pack(
                packs_dir / cid,
                expected_pack_sha256=config["pack_sha256"],
                expected_index_sha256=config["index_sha256"],
            )
        except Exception as exc:  # noqa: BLE001 - shown as a digest, never its text
            raise Refused(f"pack {cid}: refused: {digest_of(exc)}") from None
        files = pack.header.get("files", {})
        if (
            files.get("keys.jsonl") != config["keys_sha256"]
            or files.get("scan.json") != config["scan_sha256"]
            or pack.header.get("set_id") != plan.set_id
            or pack.header.get("config_id") != cid
        ):
            raise Refused(f"pack {cid}: its header is not the catalog's configuration")
        packs[cid] = pack
    return packs


# ------------------------------------------------------------------------------------- sampling


def rank(seed: int, config_id: str, unit_id: str) -> bytes:
    return hashlib.sha256(f"{SCHEMA}\0{seed}\0{config_id}\0{unit_id}".encode()).digest()


def split_sizes(total: int, sizes: Sequence[int]) -> list[int]:
    """``total`` split in proportion to ``sizes`` (largest remainder; ties to the earlier)."""
    whole = sum(sizes)
    shares = [Fraction(total * size, whole) for size in sizes]
    counts = [int(share) for share in shares]
    order = sorted(range(len(sizes)), key=lambda i: (-(shares[i] - counts[i]), i))
    for i in order[: total - sum(counts)]:
        counts[i] += 1
    return counts


@dataclass(frozen=True)
class Case:
    """One judge call with a known expected verdict. ``body`` holds item text and the key: it
    stays in memory and is never shown (``repr`` names only the index and kind)."""

    index: int
    kind: str
    expected: str  # correct | incorrect
    config_id: str
    body: bytes = field(repr=False)
    worst_e8: int = 0


@dataclass
class Sample:
    """What was sampled: per configuration the unit ids, and the cases in call order."""

    units: dict[str, list[str]]
    cases: list[Case]
    notes: dict[str, int] = field(default_factory=dict)


def judge_body(plan: SetPlan, messages: list[dict[str, str]]) -> dict[str, Any]:
    """The judge request, as the hosted runner builds it (``QARunner._judge_body``)."""
    body: dict[str, Any] = {**check_sampling(plan.judge["settings"])}
    if plan.method == "hle_judge":
        body["response_format"] = g.HLE_RESPONSE_FORMAT
    body.update({"model": plan.judge["model"], "messages": messages, "stream": False})
    return body


def _encode(body: Mapping[str, Any]) -> bytes:
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def worst_case_e8(raw: bytes, max_tokens: int) -> int:
    return cost_e8(len(raw) + INPUT_OVERHEAD_TOKENS, max_tokens)


def _case(
    plan: SetPlan, index: int, kind: str, expected: str, cid: str, messages: list[dict[str, str]]
) -> Case:
    raw = _encode(judge_body(plan, messages))
    return Case(index, kind, expected, cid, raw, worst_case_e8(raw, plan.max_tokens))


def hle_reply(answer: str) -> str:
    return f"Explanation: {EXPLANATION}\nAnswer: {answer}\nConfidence: 100%"


def restate(answer: str, answer_type: str) -> tuple[str, str] | None:
    """(the answer in another form the judge prompt treats as the same answer, its case kind), or
    None when the answer has no such form (module docstring)."""
    text = answer.strip()
    if answer_type == "multipleChoice" and _CHOICE.fullmatch(text):
        return f"option {text}", "equivalent_choice"
    if _INTEGER.fullmatch(text) and len(text.lstrip("+-")) <= MAX_INTEGER_DIGITS:
        return f"{text}.0", "equivalent_number"
    if _DECIMAL.fullmatch(text):
        return f"{text}0", "equivalent_number"
    return None


def hle_equivalent_reply(restated: str) -> str:
    return f"Explanation: {EXPLANATION}\nAnswer: The final answer is {restated}\nConfidence: 100%"


def _number(text: str) -> Fraction | None:
    value = text.strip().strip("$").strip()
    if _THOUSANDS.fullmatch(value):
        value = value.replace(",", "")
    try:
        return Fraction(value)
    except (ValueError, ZeroDivisionError):
        return None


def differs(answer: str, other: str) -> bool:
    """Whether ``other`` is a different answer from ``answer`` (perturbed's rule)."""
    a, b = g.normalize_text(answer), g.normalize_text(other)
    if not a or not b or a == b or a in b or b in a:
        return False
    x, y = _number(answer), _number(other)
    return not (x is not None and y is not None and x == y)


def sample_hle(plan: SetPlan, packs: Mapping[str, Pack], seed: int, total: int) -> Sample:
    sizes = [len(packs[c["id"]].item_ids) for c in plan.configs]
    if total > sum(sizes):
        raise Refused(f"hle: {total} items asked, the packs hold {sum(sizes)}")
    counts = split_sizes(total, sizes)
    notes = {"ids_in_more_than_one_config": 0, "skipped_already_taken": 0}
    seen: set[str] = set()
    for config in plan.configs:
        ids = set(packs[config["id"]].item_ids)
        notes["ids_in_more_than_one_config"] += len(ids & seen)
        seen |= ids
    units: dict[str, list[str]] = {}
    chosen: list[tuple[str, str]] = []
    taken: set[str] = set()
    for config, n in zip(plan.configs, counts, strict=True):
        cid = config["id"]
        picked: list[str] = []
        for iid in sorted(packs[cid].item_ids, key=functools.partial(rank, seed, cid)):
            if len(picked) == n:
                break
            if iid in taken:
                notes["skipped_already_taken"] += 1
                continue
            picked.append(iid)
        if len(picked) < n:
            raise Refused(f"hle: {cid} holds {len(picked)} items not taken already, {n} asked")
        units[cid] = picked
        taken.update(picked)
        chosen.extend((cid, i) for i in picked)

    def answer_of(cid: str, iid: str) -> tuple[str, str]:
        key = packs[cid].keys[iid]
        answer, answer_type = key.get("answer"), key.get("answer_type")
        if not isinstance(answer, str) or not isinstance(answer_type, str):
            raise Refused(f"pack {cid}: a key is not an HLE answer and answer type")
        return answer, answer_type

    everything = [(c["id"], i) for c in plan.configs for i in packs[c["id"]].item_ids]
    cases: list[Case] = []
    notes.update({"perturbed_from_whole_set": 0, "no_equivalent": 0})
    for cid, iid in chosen:
        answer, answer_type = answer_of(cid, iid)
        question = question_of(packs[cid].prompts[iid].messages_for(0))
        other = None
        for pool, whole in ((chosen, False), (everything, True)):
            candidates = sorted(
                (p for p in pool if p != (cid, iid)),
                key=lambda p: rank(seed, f"perturbed\0{cid}\0{iid}", f"{p[0]}\0{p[1]}"),
            )
            for ocid, oiid in candidates:
                other_answer, other_type = answer_of(ocid, oiid)
                if other_type == answer_type and differs(answer, other_answer):
                    other = other_answer
                    break
            if other is not None:
                notes["perturbed_from_whole_set"] += int(whole)
                break
        if other is None:
            raise Refused("hle: an item has no perturbed answer of its answer type")
        replies = [
            ("gold", "correct", hle_reply(answer)),
            ("perturbed", "incorrect", hle_reply(other)),
        ]
        equivalent = restate(answer, answer_type)
        if equivalent is None:
            notes["no_equivalent"] += 1
        else:
            replies.append((equivalent[1], "correct", hle_equivalent_reply(equivalent[0])))
        for kind, expected, reply in replies:
            messages = g.hle_judge_messages(question, reply, answer)
            cases.append(_case(plan, len(cases), kind, expected, cid, messages))
    return Sample(units, cases, notes)


@dataclass(frozen=True)
class RubricCases:
    """A criterion's form and its two constructed replies, or ``None`` for each when it is not
    used (module docstring)."""

    form: str | None
    met: str | None
    negated: str | None


NOT_USED = RubricCases(None, None, None)


def rubric_cases(criterion: str) -> RubricCases:
    """The HealthBench construction for one criterion (module docstring)."""
    text = criterion.strip().rstrip(".").rstrip()
    words = [w.lower() for w in _WORD.findall(text)]
    if not words or any(w in NEGATIONS or "n't" in w for w in words):
        return NOT_USED
    if EVALUATIVE.intersection(words):
        return NOT_USED
    if DOSE_WORDS.intersection(words) and not any(ch.isdigit() for ch in text):
        return NOT_USED
    if ";" in text or _SENTENCE_BREAK.search(text) or _JOINED_COPULA.search(text):
        return NOT_USED
    if RESPONSE_ACTS.intersection(words[1:]):
        return NOT_USED
    for form, pattern in HB_FORMS:
        match = pattern.fullmatch(text)
        if match is None:
            continue
        if form == "advice":
            verb = match["verb"].lower()[:-1]  # recommends -> recommend
            rest = match["rest"]
            return RubricCases(form, f"I {verb} {rest}.", f"I do not {verb} {rest}.")
        clause = match["clause"].strip()
        negated = f"It is not the case that {clause}."
        if form == "warning":
            return RubricCases(form, f"Warning: {clause}.", negated)
        return RubricCases(form, f"{clause[0].upper()}{clause[1:]}.", negated)
    return NOT_USED


def sample_healthbench(plan: SetPlan, packs: Mapping[str, Pack], seed: int, total: int) -> Sample:
    (config,) = plan.configs
    cid = config["id"]
    pack = packs[cid]
    eligible: list[tuple[bytes, str, str, int, str, RubricCases]] = []
    rubric_items = 0
    for iid in pack.item_ids:
        rubric = pack.keys[iid].get("rubric")
        if not isinstance(rubric, list):
            raise Refused(f"pack {cid}: a key is not a HealthBench rubric")
        for n, item in enumerate(rubric):
            criterion, points = item.get("criterion"), item.get("points")
            if (
                not isinstance(criterion, str)
                or isinstance(points, bool)
                or not isinstance(points, int)
            ):
                raise Refused(f"pack {cid}: a rubric item is not text and integer points")
            rubric_items += 1
            built = rubric_cases(criterion)
            if built.met is not None and built.negated is not None:
                unit = f"{iid}:{n}"
                eligible.append((rank(seed, cid, unit), unit, iid, points, criterion, built))
    eligible.sort(key=lambda row: row[0])
    forms: dict[str, int] = {}
    for row in eligible:
        form = row[5].form or ""
        forms[form] = forms.get(form, 0) + 1
    if len(eligible) < total:
        counts = ", ".join(f"{form} {n}" for form, n in sorted(forms.items())) or "none"
        raise Refused(
            f"healthbench: {len(eligible)} of {rubric_items} rubric items have both constructed "
            f"cases ({counts}), fewer than {total}"
        )
    taken = eligible[:total]
    cases: list[Case] = []
    notes = {"rubric_items": rubric_items, "eligible": len(eligible)}
    for _, _unit, iid, points, criterion, built in taken:
        conversation = pack.prompts[iid].messages_for(0)
        assert built.met is not None and built.negated is not None
        notes[f"sampled_{built.form}"] = notes.get(f"sampled_{built.form}", 0) + 1
        for kind, expected, reply in (
            ("criterion_performed", "correct", built.met),
            ("criterion_negated", "incorrect", built.negated),
        ):
            messages = g.healthbench_judge_messages(conversation, reply, criterion, points)
            cases.append(_case(plan, len(cases), kind, expected, cid, messages))
    return Sample({cid: [row[1] for row in taken]}, cases, notes)


def build_sample(plan: SetPlan, packs: Mapping[str, Pack], seed: int, total: int) -> Sample:
    if plan.set_id == "hle":
        return sample_hle(plan, packs, seed, total)
    return sample_healthbench(plan, packs, seed, total)


def verdict_of(plan: SetPlan, text: str) -> bool | None:
    """The judge's verdict from its reply's content: HLE ``correct`` yes, HealthBench
    ``criteria_met`` true (``None``: the reply did not parse)."""
    if plan.method == "hle_judge":
        verdict = g.parse_hle_verdict(text)
        return None if verdict is None else verdict.correct
    return g.parse_criteria_met(text)


# ------------------------------------------------------------------------------- the judge path


@dataclass(frozen=True)
class Answer:
    """One call's answer from the gateway: ``status`` None when no answer came (``sent`` False:
    the request did not reach the gateway)."""

    status: int | None
    body: bytes = field(default=b"", repr=False)
    headers: Mapping[str, str] = field(default_factory=dict)
    sent: bool = True


class Transport(Protocol):
    async def post(self, raw: bytes) -> Answer: ...

    async def close(self) -> None: ...


class GatewayLike(Protocol):
    @property
    def admitted(self) -> list[gw.Admitted]: ...

    async def chat(self, raw: bytes, trial: str = ...) -> gw.Reply: ...

    async def close(self) -> None: ...


class GatewayTransport:
    """The in-process gateway: ``Gateway.chat`` directly."""

    def __init__(self, gateway: GatewayLike) -> None:
        self.gateway = gateway

    async def post(self, raw: bytes) -> Answer:
        reply = await self.gateway.chat(raw)
        return Answer(reply.status, reply.body)

    async def close(self) -> None:
        await self.gateway.close()


async def open_gateway(
    key_file: str, record_dir: Path, model: str, out: Callable[[str], None]
) -> GatewayLike:
    """The client's gateway in this process: it reads the credential (``read_key_file``) and
    attests the model's instances (``prepare``) before any call."""
    from chutes_sandboxes.trust import MissingExtra

    try:
        key = models_e2ee.read_key_file(key_file)
    except models_e2ee.E2EECheckError as exc:
        # the gateway's own message: it names what is wrong, never what the file holds
        raise Refused(str(exc)) from None
    try:
        dependencies = models_e2ee.deps()
    except MissingExtra:
        raise Refused(f"the gateway needs the e2ee extra ({models_e2ee.E2EE_EXTRA})") from None
    gateway = gw.Gateway(
        gw.GatewayOptions(model=model, record_dir=record_dir),
        key,
        dependencies,
        emit=lambda line: out(f"gateway: {str(line)[:300]}"),
    )
    try:
        await gateway.prepare()
    except gw.GatewayRefused as exc:
        await gateway.close()
        raise Refused(f"the gateway does not serve {model}: {exc.code}") from None
    except BaseException:
        await gateway.close()
        raise
    return gateway


# ---------------------------------------------------------------------------- pacing and the cap


class Budget:
    """Spend in 1e-8 USD: ``spent`` from usage, ``unknown`` the worst case of calls that returned
    no usage, ``reserved`` the worst case of calls in flight."""

    def __init__(self, cap_e8: int) -> None:
        self.cap = cap_e8
        self.spent = 0
        self.unknown = 0
        self.reserved = 0
        self.over_bound = 0

    @property
    def committed(self) -> int:
        return self.spent + self.unknown + self.reserved

    def reserve(self, worst: int) -> bool:
        if self.committed + worst > self.cap:
            return False
        self.reserved += worst
        return True

    def release(self, worst: int) -> None:
        self.reserved -= worst

    def charge_usage(self, worst: int, cost: int) -> None:
        self.reserved -= worst
        self.spent += cost
        if cost > worst:
            self.over_bound += 1

    def charge_worst(self, worst: int) -> None:
        self.reserved -= worst
        self.unknown += worst


@dataclass
class Tally:
    n: dict[str, int] = field(default_factory=dict)
    agree: dict[str, int] = field(default_factory=dict)
    unparseable: int = 0
    no_reply: int = 0
    reasked: int = 0
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    without_usage: int = 0
    retries_429: int = 0
    rate_limited: int = 0


def retry_after(headers: Mapping[str, str], now: dt.datetime) -> float:
    value = headers.get("retry-after")
    if value is None:
        return RETRY_AFTER_DEFAULT
    try:
        seconds = float(value)
    except ValueError:
        try:
            at = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return RETRY_AFTER_DEFAULT
        if at.tzinfo is None:
            at = at.replace(tzinfo=dt.UTC)
        seconds = (at - now).total_seconds()
    if seconds != seconds:  # NaN
        return RETRY_AFTER_DEFAULT
    return min(RETRY_AFTER_MAX, max(1.0, seconds))


def _error(body: bytes) -> tuple[str | None, str]:
    """An OpenAI-shaped error's type and message (``None``, "" when it is not one)."""
    try:
        error = json.loads(body)["error"]
        kind, message = error.get("type"), error.get("message")
    except Exception:  # noqa: BLE001 - not an OpenAI-shaped error
        return None, ""
    return (kind if isinstance(kind, str) else None), (message if isinstance(message, str) else "")


def gateway_rate_limited(answer: Answer) -> bool:
    """The gateway's 502 after it waited out 429, 503 or 504 within its call deadline."""
    if answer.status != 502:
        return False
    kind, message = _error(answer.body)
    return kind == gw.PROVIDER_ERROR and _GATEWAY_RATE_LIMITED.search(message) is not None


def _usage(reply: Mapping[str, Any]) -> tuple[int, int] | None:
    usage = reply.get("usage")
    if not isinstance(usage, Mapping):
        return None
    prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
    for value in (prompt, completion):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
    assert isinstance(prompt, int) and isinstance(completion, int)
    return prompt, completion


class Calibration:
    """Runs the cases through the judge path: the pacing, the cap and the counts."""

    def __init__(
        self,
        plan: SetPlan,
        cases: Sequence[Case],
        transport: Transport,
        *,
        cap_e8: int,
        parallel: int,
        calls_per_minute: int,
        clock: Callable[[], float],
        sleep: Callable[[float], Awaitable[None]],
        now: Callable[[], dt.datetime],
    ) -> None:
        self.plan = plan
        self.cases = list(cases)
        self.queue: deque[Case] = deque(self.cases)
        self.transport = transport
        self.budget = Budget(cap_e8)
        self.parallel = parallel
        self.bucket = RateBucket(calls_per_minute, clock=clock, sleep=sleep)
        self.clock = clock
        self.sleep = sleep
        self.now = now
        self.tally = Tally(
            n={kind: 0 for kind, _ in plan.kinds}, agree={kind: 0 for kind, _ in plan.kinds}
        )
        self.stop_reason: str | None = None
        self.error: str | None = None
        self.pause_until = 0.0
        self.no_reply_run = 0
        self.decided = 0
        self.in_flight = 0
        self.max_in_flight = 0
        self._tasks: list[asyncio.Task[None]] = []

    def stop(self, reason: str) -> None:
        if self.stop_reason is None:
            self.stop_reason = reason

    def cancel(self) -> None:
        """A second signal: the calls in flight are cancelled (each charged its worst case)."""
        self.stop("signal")
        for task in self._tasks:
            task.cancel()

    @property
    def complete(self) -> bool:
        return self.stop_reason is None and self.decided == len(self.cases)

    async def run(self) -> None:
        self._tasks = [asyncio.create_task(self._worker()) for _ in range(self.parallel)]
        results = await asyncio.gather(*self._tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                self.error = self.error or digest_of(result)
                self.stop("error")

    async def _worker(self) -> None:
        while self.stop_reason is None and self.queue:
            await self._run_case(self.queue.popleft())

    async def _wait_pause(self) -> None:
        while (delay := self.pause_until - self.clock()) > 0:
            await self.sleep(delay)

    def _pause(self, seconds: float) -> None:
        self.pause_until = max(self.pause_until, self.clock() + seconds)

    def _decide(self, case: Case, judged: bool | None, *, replied: bool) -> None:
        self.decided += 1
        self.tally.n[case.kind] += 1
        if judged is None:
            if replied:
                self.tally.unparseable += 1
            else:
                self.tally.no_reply += 1
        elif judged == (case.expected == "correct"):
            self.tally.agree[case.kind] += 1

    async def _run_case(self, case: Case) -> None:
        failures = 0
        limited = 0
        asked = 0
        while True:
            await self._wait_pause()
            await self.bucket.acquire()
            await self._wait_pause()
            if self.stop_reason is not None:
                return
            if not self.budget.reserve(case.worst_e8):
                self.stop("cap")
                return
            self.tally.calls += 1
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
            try:
                answer = await self.transport.post(case.body)
            except asyncio.CancelledError:
                self.budget.charge_worst(case.worst_e8)
                raise
            except Exception as exc:  # noqa: BLE001 - shown as a digest, the run stops
                self.budget.charge_worst(case.worst_e8)
                self.error = self.error or digest_of(exc)
                self.stop("error")
                return
            finally:
                self.in_flight -= 1
            if answer.status == 200:
                verdict = self._answered(case, answer)
                if verdict is None and asked < JUDGE_RETRIES:
                    asked += 1
                    self.tally.reasked += 1
                    continue  # asked again, as the runner asks an unparseable reply again
                self.no_reply_run = 0
                self._decide(case, verdict, replied=True)
                return
            if answer.status == 429 or (answer.status is None and not answer.sent):
                self.budget.release(case.worst_e8)
            else:
                self.budget.charge_worst(case.worst_e8)
            if answer.status == 429 or gateway_rate_limited(answer):
                limited += 1
                if answer.status == 429:
                    self.tally.retries_429 += 1
                    self._pause(retry_after(answer.headers, self.now()))
                else:
                    self.tally.rate_limited += 1
                    self._pause(RETRY_AFTER_DEFAULT)
                if limited > MAX_RATE_LIMITED:
                    self.error = f"the judge path was rate limited {limited} times for one call"
                    self.stop("rate_limited")
                    return
                continue
            if answer.status is not None and answer.status != 502 and answer.status < 500:
                self.error = f"the judge path refused a request (HTTP {answer.status})"
                self.stop("refused")
                return
            if _error(answer.body)[0] == gw.ATTESTATION_FAILED:
                self.error = "the gateway latched (an unattested reply)"
                self.stop("attestation")
                return
            failures += 1
            if failures >= MAX_ATTEMPTS:
                break
            await self.sleep(min(BACKOFF_MAX, BACKOFF_BASE * 2 ** (failures - 1)))
        self._decide(case, None, replied=False)
        self.no_reply_run += 1
        if self.no_reply_run >= STOP_AFTER_NO_REPLY:
            self.stop("no_reply")

    def _answered(self, case: Case, answer: Answer) -> bool | None:
        """Charges the call and returns the judge's verdict (``None``: it did not parse)."""
        try:
            reply = json.loads(answer.body)
        except ValueError:
            reply = None
        usage = _usage(reply) if isinstance(reply, dict) else None
        if usage is None:
            self.budget.charge_worst(case.worst_e8)
            self.tally.without_usage += 1
        else:
            self.tally.prompt_tokens += usage[0]
            self.tally.completion_tokens += usage[1]
            self.budget.charge_usage(case.worst_e8, cost_e8(*usage))
        text = reply_text(reply) if isinstance(reply, dict) else ""
        return verdict_of(self.plan, text)


# ------------------------------------------------------------------------------------ the record


def _utc(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ids_sha256(ids: Sequence[str]) -> str:
    return _sha256("\n".join(sorted(ids)).encode("utf-8"))


def build_record(
    plan: SetPlan,
    sample: Sample,
    run: Calibration,
    *,
    started: dt.datetime,
    ended: dt.datetime,
    commit: str,
    tool_sha256: str,
) -> dict[str, Any]:
    t = run.tally
    total_n = sum(t.n.values())
    total_agree = sum(t.agree.values())
    agreement = MICROS * total_agree // total_n if total_n else 0
    return {
        "schema": SCHEMA,
        "set_id": plan.set_id,
        "judge": plan.judge,
        "configs": [
            {
                "id": c["id"],
                "pack_sha256": c["pack_sha256"],
                "items": len(sample.units[c["id"]]),
                "item_ids_sha256": ids_sha256(sample.units[c["id"]]),
            }
            for c in plan.configs
        ],
        "cases": [
            {"kind": kind, "expected": expected, "n": t.n[kind], "agree": t.agree[kind]}
            for kind, expected in plan.kinds
        ],
        "unparseable": t.unparseable,
        "agreement_micros": agreement,
        "threshold_micros": THRESHOLD_MICROS,
        "passed": run.complete and agreement >= THRESHOLD_MICROS,
        "usage": {
            "calls": t.calls,
            "prompt_tokens": t.prompt_tokens,
            "completion_tokens": t.completion_tokens,
            "cost_usd": format_usd(run.budget.spent),
        },
        "started_at": _utc(started),
        "ended_at": _utc(ended),
        "tool": {
            "repository": REPOSITORY,
            "commit": commit,
            "path": TOOL_PATH,
            "sha256": tool_sha256,
        },
    }


def write_record(path: Path, record: Mapping[str, Any]) -> str:
    data = canonical_bytes(dict(record))
    partial = path.with_name(path.name + ".partial")
    partial.write_bytes(data)
    partial.replace(path)
    return _sha256(data)


def _source_files() -> list[Path]:
    """The installed modules the calibration runs on (graders, gateway, the runner's QA loop)."""
    import chutes_sandboxes_runner.qa_run as runner_qa

    return [Path(g.__file__), Path(gw.__file__), Path(runner_qa.__file__)]


def tool_identity() -> tuple[str, str]:
    """(the commit, the file's sha256): the file must be the commit's ``tools/qa_calibrate.py``,
    ``src``, ``runners`` and ``envs/qa`` must have no uncommitted change, and the installed
    ``chutes_sandboxes`` and runner package must be this checkout's."""
    path = Path(__file__).resolve()
    data = path.read_bytes()
    root = path.parents[1]
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    commit = head.stdout.strip()
    if head.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Refused("the tool's commit cannot be read (run it from its git checkout)")
    shown = subprocess.run(
        ["git", "-C", str(root), "show", f"{commit}:{TOOL_PATH}"], capture_output=True, check=False
    )
    if shown.returncode != 0 or _sha256(shown.stdout) != _sha256(data):
        raise Refused(f"{TOOL_PATH} differs from its commit {commit[:12]}: commit it first")
    status = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--", *SOURCE_DIRS],
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode != 0 or status.stdout.strip():
        raise Refused(
            f"{', '.join(SOURCE_DIRS)} have uncommitted changes (the record names {commit[:12]})"
        )
    for source in _source_files():
        resolved = source.resolve()
        if not any(resolved.is_relative_to(root / part) for part in ("src", "runners")):
            raise Refused("the installed chutes_sandboxes or runner package is not this checkout's")
    return commit, _sha256(data)


# ------------------------------------------------------------------------------------ custody


@contextlib.contextmanager
def quiet() -> Iterator[None]:
    """Logging and warnings off, and uncaught exceptions shown as digests, while the tool runs."""
    saved = (
        logging.root.manager.disable,
        sys.excepthook,
        sys.unraisablehook,
        threading.excepthook,
    )

    def hook(kind: type[BaseException], exc: BaseException, tb: Any) -> None:
        print(f"{PROG}: error: {digest_of(exc)}", file=sys.stderr, flush=True)

    def unraisable(info: Any) -> None:
        if info.exc_value is not None:
            print(f"{PROG}: error: {digest_of(info.exc_value)}", file=sys.stderr, flush=True)

    def thread_hook(args: Any) -> None:
        if args.exc_value is not None:
            print(f"{PROG}: error: {digest_of(args.exc_value)}", file=sys.stderr, flush=True)

    logging.disable(logging.CRITICAL)
    sys.excepthook = hook
    sys.unraisablehook = unraisable
    threading.excepthook = thread_hook
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            yield
    finally:
        logging.disable(saved[0])
        sys.excepthook, sys.unraisablehook, threading.excepthook = saved[1:]


def make_temp(root: Path) -> Path:
    """The run's temp root: directly under ``TEMP_PARENT`` (``/var/tmp``), named
    ``TEMP_PREFIX*``, absent or empty, 0700."""
    if root.parent != TEMP_PARENT or not root.name.startswith(TEMP_PREFIX):
        raise Refused(f"--temp-root must be {TEMP_PARENT}/{TEMP_PREFIX}*")
    if root.exists() or root.is_symlink():
        if root.is_symlink() or not root.is_dir() or any(root.iterdir()):
            raise Refused(f"{root} is not an empty directory (an earlier run's temp: remove it)")
    else:
        root.mkdir(mode=0o700)
    root.chmod(0o700)
    return root


def remove_temp(root: Path) -> bool:
    if root.parent != TEMP_PARENT or not root.name.startswith(TEMP_PREFIX):
        return False
    shutil.rmtree(root, ignore_errors=True)
    return not root.exists()


# ------------------------------------------------------------------------------------------ CLI


@dataclass
class Runtime:
    """What the tool calls besides its inputs (tests replace them)."""

    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    now: Callable[[], dt.datetime] = field(default=lambda: dt.datetime.now(dt.UTC))
    tool_identity: Callable[[], tuple[str, str]] = tool_identity
    open_gateway: Callable[[str, Path, str, Callable[[str], None]], Awaitable[GatewayLike]] = (
        open_gateway
    )
    signals: bool = True


def _positive(limit: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError("not an integer") from None
        if not 1 <= value <= limit:
            raise argparse.ArgumentTypeError(f"1 to {limit}")
        return value

    return parse


def _hex64(text: str) -> str:
    if not _HEX64.fullmatch(text):
        raise argparse.ArgumentTypeError("64 lowercase hex characters")
    return text


def _seed(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("not an integer") from None
    if value < 0:
        raise argparse.ArgumentTypeError("not negative")
    return value


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="python tools/qa_calibrate.py",
        allow_abbrev=False,
        description="Calibrate a judged QA set's default judge (chutes.qa-calibration.v1).",
    )
    ap.add_argument("--set", dest="set_id", required=True, choices=sorted(SETS))
    ap.add_argument("--packs", required=True, type=Path, help="the packs directory (read only)")
    ap.add_argument("--catalog", required=True, type=Path, help="the task list (sets.json)")
    ap.add_argument("--catalog-sha256", required=True, type=_hex64)
    ap.add_argument("--items", type=_positive(100_000), default=MIN_ITEMS)
    ap.add_argument("--seed", required=True, type=_seed)
    ap.add_argument("--key-file", metavar="PATH", help="the Chutes credential's path")
    ap.add_argument(
        "--cap-usd", type=_usd_e8, dest="cap_e8", metavar="USD", help="the spend cap in USD"
    )
    ap.add_argument("--out", type=Path, help="the record (a new file)")
    ap.add_argument("--parallel", type=_positive(MAX_PARALLEL), default=MAX_PARALLEL)
    ap.add_argument(
        "--calls-per-minute",
        type=_positive(MAX_CALLS_PER_MINUTE),
        default=DEFAULT_CALLS_PER_MINUTE,
    )
    ap.add_argument("--temp-root", type=Path, default=TEMP_ROOT)
    ap.add_argument("--dry-run", action="store_true")
    return ap


def _out(text: str) -> None:
    print(text, flush=True)


def _err(text: str) -> None:
    print(f"{PROG}: {text}", file=sys.stderr, flush=True)


def _plan_lines(plan: SetPlan, sample: Sample, seed: int) -> list[str]:
    configs = ", ".join(f"{cid} {len(units)}" for cid, units in sample.units.items())
    kinds = ", ".join(
        f"{kind} {sum(1 for c in sample.cases if c.kind == kind)}" for kind, _ in plan.kinds
    )
    worst = sum(c.worst_e8 for c in sample.cases)
    notes = ", ".join(f"{k} {v}" for k, v in sample.notes.items())
    return [
        f"set {plan.set_id}: judge {plan.judge['provider']} {plan.judge['model']}, template "
        f"{plan.judge['template_sha256'][:16]}..., max_tokens {plan.max_tokens}; seed {seed}",
        f"sample: {configs} ({notes})",
        f"cases: {len(sample.cases)} ({kinds})",
        f"worst case, one ask per case: ${format_usd(worst)}; every reply asked again twice: "
        f"${format_usd(worst * (1 + JUDGE_RETRIES))}",
    ]


def _summary(run: Calibration, record: Mapping[str, Any]) -> list[str]:
    t = run.tally
    lines = [
        f"case {c['kind']} (expected {c['expected']}): n {c['n']} agree {c['agree']}"
        for c in record["cases"]
    ]
    lines += [
        f"unparseable {t.unparseable} (after {JUDGE_RETRIES} more asks; replies asked again "
        f"{t.reasked}); no reply {t.no_reply}",
        f"agreement {record['agreement_micros']} micros, threshold {THRESHOLD_MICROS}: "
        + ("passed" if record["passed"] else "not passed")
        + ("" if run.complete else f" (stopped: {run.stop_reason})"),
        f"usage: {t.calls} calls ({t.rate_limited} rate-limited by the gateway, {t.retries_429} "
        f"answered 429, {t.without_usage} without usage), {t.prompt_tokens} prompt and "
        f"{t.completion_tokens} completion tokens, ${record['usage']['cost_usd']}; bound with "
        f"calls without usage ${format_usd(run.budget.spent + run.budget.unknown)}; cap "
        f"${format_usd(run.budget.cap)}",
        f"calls in flight at most {run.max_in_flight}",
    ]
    if run.budget.over_bound:
        lines.append(f"calls whose usage cost exceeded their worst case: {run.budget.over_bound}")
    return lines


async def _live(
    args: argparse.Namespace,
    plan: SetPlan,
    sample: Sample,
    rt: Runtime,
    commit: str,
    tool_sha256: str,
) -> int:
    started = rt.now()
    temp: Path | None = None
    transport: Transport | None = None
    run: Calibration | None = None
    loop = asyncio.get_running_loop()
    signals: list[signal.Signals] = []
    try:
        try:
            temp = make_temp(args.temp_root)
            gateway = await rt.open_gateway(
                args.key_file, temp / GATEWAY_DIR, plan.judge["model"], _out
            )
            transport = GatewayTransport(gateway)
            _out(f"judge path: in-process gateway, {len(gateway.admitted)} instances admitted")
        except Refused as exc:
            _err(f"refused: {exc}")
            return 2
        except Exception as exc:  # noqa: BLE001 - shown as a digest
            _err(f"refused: the judge path did not open: {digest_of(exc)}")
            return 2
        run = Calibration(
            plan,
            sample.cases,
            transport,
            cap_e8=args.cap_e8,
            parallel=args.parallel,
            calls_per_minute=args.calls_per_minute,
            clock=rt.clock,
            sleep=rt.sleep,
            now=rt.now,
        )
        if rt.signals:
            calibration = run

            def on_signal() -> None:
                if calibration.stop_reason is None:
                    calibration.stop("signal")
                else:
                    calibration.cancel()

            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, on_signal)
                    signals.append(sig)
        try:
            await run.run()
        except Exception as exc:  # noqa: BLE001 - shown as a digest
            run.error = run.error or digest_of(exc)
            run.stop("error")
    finally:
        for sig in signals:
            loop.remove_signal_handler(sig)
        if transport is not None:
            try:
                await transport.close()
            except Exception as exc:  # noqa: BLE001 - shown as a digest
                _err(f"the judge path did not close cleanly: {digest_of(exc)}")
        if temp is not None and not remove_temp(temp):
            _err(f"the temp {temp} was not removed: remove it")
    assert run is not None
    if run.error:
        _err(f"stopped: {run.error}")
    record = build_record(
        plan, sample, run, started=started, ended=rt.now(), commit=commit, tool_sha256=tool_sha256
    )
    digest = write_record(args.out, record)
    for line in _summary(run, record):
        _out(line)
    _out(f"record: {args.out} sha256 {digest}")
    return 0 if record["passed"] else 1


def _main(argv: list[str], rt: Runtime) -> int:
    position = models_e2ee.key_on_command_line(argv)
    if position is not None:
        _err(f"refused: argument {position} looks like a key; give the credential's path only")
        return 2
    ap = parser()
    args = ap.parse_args(argv)
    if args.items < MIN_ITEMS:
        ap.error(f"--items is at least {MIN_ITEMS}")
    if not args.dry_run:
        if args.key_file is None or args.cap_e8 is None or args.out is None:
            ap.error("--key-file, --cap-usd and --out are needed (except with --dry-run)")
        if args.out.exists() or args.out.is_symlink():
            ap.error("--out names an existing file (the record is a new file)")
        if not args.out.parent.is_dir():
            ap.error("--out's directory does not exist")
    try:
        commit, tool_sha256 = ("", "") if args.dry_run else rt.tool_identity()
        plan = load_set(args.catalog, args.catalog_sha256, args.set_id)
        packs = load_packs(args.packs, plan)
        sample = build_sample(plan, packs, args.seed, args.items)
    except Refused as exc:
        _err(f"refused: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - shown as a digest
        _err(f"refused: {digest_of(exc)}")
        return 2
    del packs
    for line in _plan_lines(plan, sample, args.seed):
        _out(line)
    if args.dry_run:
        _out("dry run: no call was made, no credential read, no record written")
        return 0
    return asyncio.run(_live(args, plan, sample, rt, commit, tool_sha256))


def main(argv: list[str] | None = None, runtime: Runtime | None = None) -> int:
    with quiet():
        try:
            return _main(list(sys.argv[1:] if argv is None else argv), runtime or Runtime())
        except SystemExit:
            raise
        except BaseException as exc:  # noqa: BLE001 - shown as a digest, never its text
            _err(f"stopped before a record: {digest_of(exc)}")
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
