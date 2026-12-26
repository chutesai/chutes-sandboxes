"""The runner TD's attestation of a Chutes TEE model's instances, and the instances its chat calls
are encrypted to: fail closed, Chutes' live instance list, direct access, and NVIDIA's
per-GPU verdict as the GPU rule (the policy's Blackwell mode for Blackwell GPUs).

The runner VM fetches everything it checks itself, over its own TLS (the gate's connections:
the runner image's CA bundle, no proxy, no redirect), and nothing it trusts comes through the
sandbox API. Every call is a recorded ``model_call`` of its purpose (``ModelGate.fetch``: the
request written before it is sent, each answer stored as its purpose's body kind), in exactly
the record forms of the shared module, and J13 re-reads them.

**Prepare** (``ModelAttestation.prepare``; run-level, before any trial), after the gate's
``models`` lookup marked the model TEE (``sandbox_session.model_attestation_decision``, J13's own
reading of the same bytes):

1. ``measurements``: ``GET https://api.chutes.ai/servers/tee/measurements``, keyless, the run's
   one list (I6 and every later instance read it);
2. ``evidence``: ``GET https://api.chutes.ai/chutes/{chute_id}/evidence?nonce=<n>``, keyless, with
   the run-derived nonce ``n = model_evidence_nonce(session_sha256, chute_id)``; its
   outcome is appended last, carrying one verdict per instance checked against it;
3. ``e2e_instances``: ``GET https://api.chutes.ai/e2e/instances/{chute_id}`` with the program key;
4. for up to ``MAX_ROUND_INSTANCES`` listed instances that the chute's evidence names (listing
   order): ``collateral``, the four Intel PCS GETs of its quote (``e2ee.collateral``; one
   canonical body each), and ``gpu_verdict``, ``POST https://nras.attestation.nvidia.com/
   v4/attest/gpu`` with every GPU of the instance under the GPU nonce (keyless;
   ``e2ee.checks.gpu_nonce``: REPORTDATA[0:32], or n for VM image 1.6.0's bound evidence);
5. ``gpu_keys``: ``GET`` NRAS's key set once, after the answers it verifies;
6. I1-I7 per instance (``e2ee.checks.verify_instance``: I3 is chutes-attest's offline DCAP over
   the collateral assembled from the stored bodies, I7 nv-attest's appraisal under the rule for
   the GPUs' architecture, ``ppcie-per-gpu`` for Hopper or ``nvle`` for Blackwell, any other
   refused, at the recorded time of NVIDIA's answer; the verdict's ``gpu.mode`` names the rule),
   decided at the instant the evidence outcome records: the clock's reading after the round's
   last call, right before the evidence outcome with the verdicts is appended (R7 judges I3 at
   that outcome's wall_time).

At least one instance must pass. Otherwise ``AttestationStop``: ``model_attestation_failed``
when some instance was decided negative, ``model_attestation_unavailable`` when none could be
decided (no list, no evidence, no listing, no candidate, a verifier missing from the image), and
the run stops before any trial (fail closed).

**Per call** (``choose``, under one lock for the run's concurrent trials): an instance whose
verdict passed, still listed with the key it was verified under, and an unused single-use
invocation nonce of the current listing. Among those the call ranks last, as preferences only,
an instance in its own ``avoid`` (one that answered it 502 or at capacity) and then one in the
run's capacity back-off (``at_capacity``). Next comes the instance that answered the trial's
previous call (``GateState.last_instance``), so a trial's successive calls stay on one instance
while it serves them; after a 502 or a capacity answer the call goes on to another instance, and
the trial's next call prefers the one that answered. Then the one the run chose least recently,
instances never chosen first, in a random order (``Deps.draw``), so the run's trials spread
over every attested instance listed. A listing whose nonces are spent, about to expire or
refused by the invoke route (403) is refreshed (a trial-level ``e2e_instances`` call). An instance or key first seen in a later
listing is used only after its own verdict: the chute's keyless evidence route again, with the
same run nonce (the program key is used only on the listing and invoke), then its collateral,
NRAS and the key set, as at prepare. **On demand**:
while a fresh listing names no
attested instance with an unused nonce and names one not yet decided, another round attests up
to ``MAX_ROUND_INSTANCES`` of its newly listed instances, and the call goes to one that passed.
Rounds go on until the call has an instance, a listing names none left to decide (an instance
the round's evidence answer left out counts as decided for the rest of that call), or the run's
evidence budget is spent or the call's deadline comes first; in the last two cases the call's
``AttestationUnavailable`` names which (the gate's ``ATTESTATION_BUDGET_EXHAUSTED`` form, or
``DEADLINE_BEFORE_INSTANCE``) with ``model_attestation_unavailable``, and the trial's result
carries it. A call with no usable attested instance waits for the next listing until its deadline
("A call waits for an instance" below); at the deadline it raises the gate's
``AttestationUnavailable``: the trial latches, nothing is sent.

**Evidence budget and rate** (``EvidencePacer``, one per run): every evidence request, prepare's
and each resend included (Chutes counts each against the route's bucket, a refused one too), takes
one unit of ``MAX_EVIDENCE_CALLS`` (a request answered 429 gives it back and counts against
``MAX_EVIDENCE_429`` instead: "Evidence 429s" below) and goes only while fewer than
``EVIDENCE_RATE`` of the run's went in the last ``EVIDENCE_WINDOW`` seconds. The evidence routes allow 60 a minute for every
caller of a bucket together (one global bucket at Chutes' 3b5609f4; per caller, keyed by the
source address for a keyless request, in a later chutes-api revision), and every runner TD
sends its evidence requests keyless and directly, so all runs count against
one bucket and no limiter is shared between them (each run is its own runner TD;
nothing passes through the sandbox API). The share is static: at most ``MAX_CONCURRENT_RUNS``
runs at once (chutes-api's ``RUNNER_SLOTS_MAX``) times ``EVIDENCE_RATE`` stays below the
bucket's 60 (16 x 3 = 48: the rest for the bucket's other callers and for the skew between our
send times and Chutes' minute counters). The budget covers attesting every instance of a
29-instance pool once (15 rounds of 2) with room for resends and churn; the reasoning is at the
constants.

**Evidence 429s** (``EvidencePacer.answered_429``): the chute's evidence route answers 429 when
the caller's one fetch a minute per chute is taken (with a Retry-After of
the seconds left) or the per-caller or global rate is spent. The request is keyless,
so the caller is the source address. A 429 gives its unit back to
``MAX_EVIDENCE_CALLS`` and counts against ``MAX_EVIDENCE_429`` instead (both per run). Its wait
(``evidence_429_wait``) is its Retry-After plus up to ``EVIDENCE_429_JITTER`` seconds, never
sooner, at most ``EVIDENCE_429_WAIT_CAP``; a Retry-After that is not a finite, non-negative number
counts as none, and with none the wait is a backoff with full jitter from
``EVIDENCE_429_BACKOFF_FLOOR`` up to ``EVIDENCE_429_BACKOFF_FIRST`` doubling to at most
``EVIDENCE_429_BACKOFF_CAP``. At prepare the call is sent again after each wait while it fits in
its room: ``PREPARE_EVIDENCE_429_SECONDS`` at most, and no more than the run start's allowance
(``RUN_START_SECONDS``, ``budgets.RUN_OVERHEAD_PARTS`` ``run_start``) leaves after prepare's time
so far and the next call's ``PREPARE_RETRY_SECONDS``; with no room left it is not sent again.
Then prepare stops the run (``model_attestation_unavailable``, "no listed instance could
be checked"). In a trial's round a 429 ends the round at once, nothing sent again under the run's
lock: the run's next round waits for the 429's wait (``EvidencePacer.hold``), the call waits for
it with the lock released (other calls take attested instances meanwhile), and the 429 cap ends
the call as the evidence budget does. Each run fetches its own evidence, with its own run nonce;
nothing is shared between runs.

**The route's minute** (``EVIDENCE_INTERVAL_SECONDS``): Chutes keeps a caller's one fetch a minute
per chute once a request reached the route's work, which a 200 and a 5xx both did (it gives the
minute back only for a 4xx); a request without an answer may have. After any of these the run's
next evidence request waits out the minute (``EvidencePacer.hold``), so the run never spends a 429
on its own pacing. A 502, 503, 504, 529 or no answer is sent again only after it: at prepare
within the call's ``PREPARE_RETRY_SECONDS``; in a trial's round not at all, the round ending as
for a 429 and the next round waiting out the minute. Every other answer keeps the attestation
calls' rule.

**Listing rate** (``ListingPacer``, one per run): every instance listing (``GET /e2e/instances/{chute_id}``, prepare's and every
later one, each wire attempt, resends included) goes only while none of the run's went in the last
``LISTING_WINDOW`` seconds. The listing is the one call made with the program key, which every run
shares; Chutes' documentation states 10 a minute per key for the route, while its code (chutes-api
3b5609f4 ``api/e2e/router.py`` ``get_e2e_instances``) applies no limit, so the runner bounds itself.
One a minute is the least a run can live on (a listing's nonces are good for its
``nonce_expires_in``, 60 s, less ``NONCE_MARGIN``), so all runs together send at most one listing
a minute per concurrent Chutes TEE model run: at most ``LISTING_SHARE_RUNS`` (10, the stack's
``SANDBOX_RUNNER_SLOTS``) in any minute, the documented figure. A wait the listing rate
asks for counts against the call's deadline; a listing it puts past the deadline latches the
trial as the evidence rate does (``DEADLINE_BEFORE_INSTANCE``). The reasoning is at the
constants.

**Cool-down** (``cool``):
an instance that answered a call with an instance failure
(a 5xx other than 502, 503, 504 and 529, a stream's error event with a 5xx code or none, or a
stream that ended cleanly without its sealed end) or gave no reply by the call's deadline is out
of the run's candidates for ``COOL_DOWN_SECONDS``, and after that until a listing fetched since
names it again with the key it was verified under; its verdict is not changed, and it is never
used without it. While another attested instance is listed, no call goes to it. Once a call has
had an instance failure, none of its wire attempts until its next wait goes to an instance
cooling down, nor to any instance that failed that call (``choose``'s ``others_only`` and
``exclude``) while another attested instance is listed; when none is, ``choose`` raises
``NO_OTHER_INSTANCE`` (at once with ``others_now``) and the gate waits its backoff and allows
those instances again. When every attested instance listed is cooling down, any other call goes
to the one whose cool-down ends first (equal ends ranked as in "Per call"), with an unused
nonce.

**At capacity** (``at_capacity``): an instance the invoke route answered 429 "Instance is at
maximum capacity" for (it holds the chute's concurrency, or itself answered 429) is no instance
failure: it is not cooled down and its verdict stands. For ``CAPACITY_BACKOFF_SECONDS`` the run's
calls prefer every other attested instance to it (``_pick``); it is still used when no other is
listed. The gate sends that call again at once to another attested instance that is free and has
an unused nonce (``has_other``), or, with none, after its retry wait.

**Gone, then listed again**:
an instance the invoke route answered 404, 409 or 410 for in chutes-api's own form ("Instance not
found", the gate's ``instance_named``; ``drop``) is out of the run's candidates only until a
listing fetched after that answer names it again (``gone``, by listing generation), and the call
that had the answer does not send to it again until the call's next wait (the gate's
``exclude``, as for an instance failure; ``_unusable`` names ``NO_OTHER_INSTANCE`` when only
excluded or cooling instances are left, and the gate then waits and allows them again). Chutes'
edge can answer 404 ``{"error":"not found"}`` for every attested instance of a chute for minutes
while its listings go on naming them; that answer names no instance, so the gate drops nothing
for it and waits its backoff (the gate's module docstring, "Route outages").

**A call waits for an instance**: when a fresh listing names no attested instance
the call may use (none listed, each gone, cooling down only for a call that may not use one, or
excluded by the call) and none left to decide, or the listing could not be refreshed (other than
the billing answers 401 and 402), the call does not latch at once: it waits, the run's lock
released, for the next listing it may make (``_relist_wait``: the listing rate's next slot, and
never sooner than one listing interval after its own last look), lists again and tries again, until
its deadline. Only the deadline ends it, and the latch then names what the call stood on
(``"no listed instance is attested with an unused nonce"``, ``NO_OTHER_INSTANCE`` or the listing's
problem), also when a later look meets the deadline itself. A call that excludes an instance
(the gate's ``others_now``, which it sets whenever it excludes one) has ``NO_OTHER_INSTANCE``
raised at once instead, and the gate waits its backoff and allows those instances again. The
evidence budget's and the evidence rate's refusals end the call at once.

**No wait under the run's lock**: a look never
sleeps holding the run's lock. When the listing rate holds the call's next listing, when the
evidence rate holds a round, when a listing answered 429, 502, 503, 504, 529 or nothing is to be
sent again, and when a round's evidence answered 429, the look stops there and ``choose`` waits
outside the lock (the rate's next slot, or the resend's or the 429's Retry-After or backoff and
then the slot), so the run's other calls take instances from a fresh listing meanwhile. A resent listing stays one logical call (its next wire attempt at the
call's next look, within the same bounds), and a 429's Retry-After holds every listing of the run
until it ends (``ListingPacer.hold``); a round held by the evidence rate decides on a listing made
after the wait. A round's own resends (evidence after a 502, 503, 504, 529 or no answer,
collateral, NVIDIA, each within its bounds and the evidence budget), a billed run's renewal asked
after a listing 401, and the network calls themselves still run under the lock.

**Billed runs list faster**: a run that calls Chutes with its user's own
credential (``billing``; the gate's ``renewal`` is set) lists at most
``LISTING_RATE_BILLED`` (3) times in any ``LISTING_WINDOW``: the program key's shared bound does
not apply to a user's key. Nonces per listing are Chutes' (10 per instance, at most 5 instances; no
parameter asks for more), and a run's trials already share its one listing.

``Deps`` holds what tests replace: the wall clock, the quote verifier (chutes-attest's offline
DCAP), the NVIDIA policy, the quote reader (dcap-qvl's), the monotonic clock and the sleep.
Nothing here logs a body, a nonce token or the key.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import random
import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, nras
from chutes_sandboxes.e2ee import checks as e2ee_checks
from chutes_sandboxes.e2ee import collateral as e2ee_collateral
from chutes_sandboxes.e2ee.chute_evidence import ChuteEvidence, parse_chute_evidence
from chutes_sandboxes.e2ee.listing import ListedInstance, Listing, ModelEntry, parse_listing
from chutes_sandboxes.e2ee.measurements import MeasurementList, parse_measurements
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.gate import (
    ATTESTATION_BUDGET_EXHAUSTED,
    DEADLINE_BEFORE_INSTANCE,
    NO_OTHER_INSTANCE,
    AttestationUnavailable,
    Fetched,
)

LOG = logging.getLogger("chutes_sandboxes_runner.attest")
FAILED = "model_attestation_failed"
UNAVAILABLE = "model_attestation_unavailable"
# Instances checked per verification round.
MAX_ROUND_INSTANCES = 2
# The chute's evidence requests a run makes in all (``EvidencePacer``): prepare's and
# every later round's, each wire attempt, since Chutes counts each against the route's bucket.
# A bound of 4 rounds (8 instances) is too few: a listing can name 5 of about 29 instances of
# Qwen/Qwen3.8-27B-TEE and none of those 8, and its trials latch. Attesting every instance of
# such a pool once takes 15 rounds of 2; rotating 5-of-29 listings need at most 10 rounds for a
# 40-call trial even with a fresh listing per call (p99 9; 11 with 6 of the 29 missing from the
# evidence answer) and at most 14 over 1,000 listings (20,000 simulated runs each; a round finds
# no candidate at most 3 times then). 24 leaves 9 for resends (429, 5xx, no answer) and
# for instances that come and go during a run; each evidence answer is stored (about 2.2-2.7 MB
# for that chute), so a run stores at most about 65 MB of them (chutes-api's bound per run is
# 4 GiB of bodies).
MAX_EVIDENCE_CALLS = 24
# The evidence routes' bucket (60 a minute), the most runs the API holds at
# once (chutes-api ``api/sandbox/settings.py`` RUNNER_SLOTS_MAX = 16, ``schema.sql``'s
# ``runs.runner_slot`` CHECK < 16; each run is its own runner TD), and
# each run's static share: at most EVIDENCE_RATE evidence requests in any EVIDENCE_WINDOW seconds,
# so that all runs together send at most 48 in any minute (16 x 3). A round's calls take
# seconds each (the evidence answer
# about 5 s, eight collateral GETs, two NRAS calls), so a run's rounds rarely meet the rate; it
# binds resends (MAX_FETCH_ATTEMPTS per request) and back-to-back rounds.
EVIDENCE_ROUTE_LIMIT = 60
# An unavailable latch's trial result names the refused instances the listing named
# (``listed_refusals``): this many, then "and N more".
MAX_NAMED_REFUSALS = 3
REFUSALS_PREFIX = "the listing named instances refused at I1-I7 (never called): "
MAX_CONCURRENT_RUNS = 16
EVIDENCE_RATE = 3
EVIDENCE_WINDOW = 60.0
# A listing is refreshed when its nonces are this close to expiring (models_e2ee.NONCE_MARGIN).
NONCE_MARGIN = 10.0
# The instance listing's rate (module docstring, "Listing rate"). LISTING_ROUTE_LIMIT: Chutes'
# documented limit for ``GET /e2e/instances/{chute_id}``, 10 a minute per API key
# (docs/tee-verification.md, "Get E2E Instances", "Rate Limit"); no limiter applies it in
# chutes-api's code (3b5609f4 ``api/e2e/router.py``: the route has no ``rate_limit``), so it is the
# runner's own bound. Every run lists with the one program key. A run needs a listing about once
# per ``nonce_expires_in`` (60 s; ``NONCE_MARGIN`` short of it, so nonces are good for 50 s) while
# its trials make calls, more often when the nonces run out (10 per instance, at most 5
# instances a listing), after a refused nonce (403), an instance failure, and in on-demand
# rounds. Uncoordinated runs (one runner TD each, no shared limiter) cannot share a minute below
# one listing each: a run allowed 1 per W > 60 s still sends one in some minute, and runs that
# fall into the same minute add up; so the share is one listing in any LISTING_WINDOW (60 s) per
# run, and all runs together send at most as many in any minute as Chutes TEE model runs are
# active, at most the stack's runner slots. LISTING_SHARE_RUNS is that count at the stack's setting
# (SANDBOX_RUNNER_SLOTS = 10), the documented figure; slots above it may exceed the figure by
# one listing a minute each. What it costs a run: a call that needs a listing within 60 s of the
# run's last waits for the rest of the minute (at most 60 s, inside the call's 540 s deadline), and
# a run's trials together send at most 10 calls a minute per instance its listings name (10
# nonces each, 50 for a chute with five or more instances).
LISTING_ROUTE_LIMIT = 10
LISTING_SHARE_RUNS = 10
LISTING_RATE = 1
LISTING_WINDOW = 60.0
# A billed run's listing rate (module docstring, "Billed runs list faster"):
# the documented 10 a minute per key, shared by the user's own runs (a user rarely has more than
# three at once), with every listing still counted per wire attempt. Never below ``LISTING_RATE``.
LISTING_RATE_BILLED = 3
# How long an instance that failed a call stays out of the run's candidates (seconds; ``cool``).
# 15 minutes: longer than a call's 540 s deadline, so a call sent away from a
# stalled instance is not followed back into the same stall by the next calls; longer than a
# Chutes instance's observed stall (no answer for about 13 minutes, then a 500 to the calls still
# waiting); counted from the latest
# failure, which for a stall is already a whole deadline after it began; and short beside a sweep
# run's wall (1-2 h expected), so an instance cooled down for a long reply that missed the
# deadline is back within a quarter hour. With no other attested instance it changes nothing.
COOL_DOWN_SECONDS = 900.0
# How long the run's calls prefer other instances to one the invoke route answered at capacity
# (``at_capacity``): a few seconds, as a slot frees when any call on it ends; never a cool-down.
CAPACITY_BACKOFF_SECONDS = 5.0
# How long a call that found no usable instance waits before it looks again
# (module docstring, "A call waits for an instance"): one listing interval at the billed rate, so a
# waiting call never asks for listings faster than a billed run may make them; the run's listing
# rate may hold it longer (a program-key run's minute). Inside the call's 540 s deadline.
RELIST_INTERVAL = LISTING_WINDOW / LISTING_RATE_BILLED
# A listing refresh's problem that names a billed run's 401 or 402 (the gate's billing latches).
_BILLING_PROBLEM = re.compile(r"upstream (?:401|402)\b")
# Prepare's bound on one call's resends after 429, 502, 503, 504, 529 or no answer.
PREPARE_RETRY_SECONDS = 120.0
# A 429 on the instance listing
# (a listing 429 backs off and retries within the run's budget,
# it does not fail the run). The listing is retried at the run's listing rate (``ListingPacer``:
# one a minute on the program key, ``LISTING_RATE_BILLED`` a minute on a billed run), after the
# answer's Retry-After when it asks for longer, as further wire attempts of the one logical call:
# within the call's deadline on a trial's refresh, and within PREPARE_LISTING_SECONDS at prepare
# (before any trial; inside the run start's 300 s allowance of the run bound,
# ``budgets.RUN_OVERHEAD_PARTS``, with a minute left for prepare's other calls), at most
# LISTING_MAX_ATTEMPTS (the call's 540 s deadline holds at most ten at the program key's one a
# minute). Only when that bound is spent does the listing fail: the call latches naming
# the 429, or prepare stops the run ``model_attestation_unavailable``. Every other refusal keeps
# the attestation calls' rule (PREPARE_RETRY_SECONDS, ``gate.MAX_FETCH_ATTEMPTS``). On a trial's
# refresh each resend's wait (the Retry-After or backoff, and the rate's next slot) is waited out
# with the run's lock released (``ModelAttestation.choose``).
PREPARE_LISTING_SECONDS = 240.0
LISTING_MAX_ATTEMPTS = 10
LISTING_RATE_LIMITED = 429
# The evidence route's 429 (module docstring, "Evidence 429s"): the most 429 answers a run takes
# (each gives its unit back to MAX_EVIDENCE_CALLS), the jitter added to a Retry-After, the backoff
# without one (full jitter from the floor up to the first ceiling, which doubles to the cap), and
# prepare's room for the waits: the run start's allowance less PREPARE_RETRY_SECONDS (300 - 120 =
# 180 s, two waits of a 60 s Retry-After and their jitter, so three attempts).
EVIDENCE_LIMITED = 429
MAX_EVIDENCE_429 = 24
EVIDENCE_429_JITTER = 5.0
EVIDENCE_429_BACKOFF_FLOOR = 5.0
EVIDENCE_429_BACKOFF_FIRST = 10.0
EVIDENCE_429_BACKOFF_CAP = 60.0
RUN_START_SECONDS = budgets.RUN_OVERHEAD_PARTS["run_start"]
PREPARE_EVIDENCE_429_SECONDS = RUN_START_SECONDS - PREPARE_RETRY_SECONDS
# The longest wait a 429 (or the route's minute) holds the run's evidence requests.
EVIDENCE_429_WAIT_CAP = 120.0
# The route's one fetch a minute per caller and chute (module docstring, "The route's
# minute").
EVIDENCE_INTERVAL_SECONDS = 60.0
# Each call's own bound (seconds) and its answer's bound (bytes): the bounds J13 reads.
TIMEOUTS = {
    "measurements": 30.0,
    "evidence": 60.0,
    "e2e_instances": 30.0,
    "collateral": 30.0,
    "gpu_verdict": 120.0,
    "gpu_keys": 30.0,
}
MAX_BYTES = {
    "measurements": ss.MAX_MEASUREMENTS_BYTES,
    "evidence": ss.MAX_EVIDENCE_BYTES,
    "e2e_instances": ss.MAX_LISTING_BYTES,
    "collateral": ss.MAX_COLLATERAL_BODY_BYTES,
    "gpu_verdict": nras.MAX_ANSWER_BYTES,
    "gpu_keys": nras.MAX_KEYS_BYTES,
}


def evidence_429_wait(retry_after: str | None, limited: int, draw: float) -> float:
    """The wait after the run's ``limited``-th evidence 429 (module docstring, "Evidence 429s"):
    its Retry-After (delta-seconds or an HTTP date) plus ``draw`` (from [0, 1]) times
    ``EVIDENCE_429_JITTER``, never sooner than the Retry-After; without a usable one (not a finite,
    non-negative number), from ``EVIDENCE_429_BACKOFF_FLOOR`` up to ``EVIDENCE_429_BACKOFF_FIRST``
    doubled per earlier 429, at most ``EVIDENCE_429_BACKOFF_CAP``, at ``draw`` of the way. At most
    ``EVIDENCE_429_WAIT_CAP`` either way."""
    draw = min(max(draw, 0.0), 1.0)
    seconds = gate_module._retry_after_seconds((retry_after or "").strip())
    if math.isfinite(seconds) and seconds >= 0:  # inf, NaN and the unparsable (-1) fall through
        wait = seconds + draw * EVIDENCE_429_JITTER
    else:
        ceiling = min(
            EVIDENCE_429_BACKOFF_CAP,
            EVIDENCE_429_BACKOFF_FIRST * 2 ** min(max(limited - 1, 0), 16),
        )
        wait = EVIDENCE_429_BACKOFF_FLOOR + draw * (ceiling - EVIDENCE_429_BACKOFF_FLOOR)
    return min(wait, EVIDENCE_429_WAIT_CAP)


class _EvidenceLimited(Exception):
    """A trial's round whose evidence answered 429, or a 502, 503, 504, 529 or nothing inside the
    route's minute: it ends, nothing sent again under the run's lock; the run is held ``seconds``."""

    def __init__(self, seconds: float) -> None:
        super().__init__(f"the evidence request is held {seconds:.1f} s")
        self.seconds = seconds


class AttestationStop(Exception):
    """Prepare established no attested instance: the run's stop ``cause`` (``FAILED`` or
    ``UNAVAILABLE``) and a one-line reason (no body, no key)."""

    def __init__(self, cause: str, reason: str) -> None:
        super().__init__(reason)
        self.cause = cause
        self.reason = reason


def _now() -> datetime:
    return datetime.now(UTC)


def listing_retry_after(header: str | None) -> float:
    """The wait a listing's 429 asks for: its Retry-After as delta-seconds or an HTTP date, not
    capped (the listing rate spaces the attempts by a minute anyway); 0 when it names none."""
    seconds = gate_module._retry_after_seconds((header or "").strip())
    return seconds if seconds > 0 else 0.0


@dataclass
class Deps:
    """What the attestation reads besides the network (tests replace each)."""

    now: Callable[[], datetime] = _now
    verify_quote: Any = None  # None: chutes-attest's offline DCAP (checks.offline_quote_verifier)
    # None: the packaged nv-attest policies by claims version (nras.load_policies)
    nvidia_policy: Any = None
    quote_identity: Callable[[bytes], tuple[str, str]] = e2ee_collateral.quote_identity
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep
    # One draw per candidate of a pick: the random order among instances that rank equal
    # (``ModelAttestation._pick``).
    draw: Callable[[], float] = random.random
    # One draw in [0, 1) per evidence 429's wait (``evidence_429_wait``).
    jitter: Callable[[], float] = random.random


def load_verifiers(deps: Deps | None = None) -> tuple[Any, Any]:
    """The runner TD's in-TD verifiers, the e2ee extra's (``chutes-sandboxes[e2ee]``, which the
    runner images' environments install): chutes-attest's offline DCAP over dcap-qvl for I3, the
    packaged nv-attest policies (its copies read NRAS's tokens with PyJWT) for I7, and pqcrypto's
    ML-KEM-768 for the envelope. Returns ``(verify_quote, nvidia_policy)``, ``deps``' own when
    given; ``AttestationStop`` (unavailable) when one is missing. The runner build runs the same
    function in the image (``tools/check_runner_verifiers.py``)."""
    from chutes_sandboxes.e2ee import crypto
    from chutes_sandboxes.trust import MissingExtra

    deps = deps or Deps()
    try:
        verify_quote = deps.verify_quote or e2ee_checks.offline_quote_verifier()
        policy = deps.nvidia_policy or nras.load_policies()
        crypto._mlkem()
    except (MissingExtra, E2EEError, RuntimeError) as exc:
        raise AttestationStop(
            UNAVAILABLE, f"the runner lacks an in-TD verifier ({type(exc).__name__})"
        ) from None
    return verify_quote, policy


class EvidencePacer:
    """A run's evidence requests (module docstring, "Evidence budget and rate"): at most
    ``budget`` in all, and one goes only while fewer than ``rate`` went in the last ``window``
    seconds of ``monotonic`` (so any ``window`` seconds hold at most ``rate``). The run's one
    pacer is used under its lock (prepare, then ``ModelAttestation.choose``)."""

    def __init__(
        self,
        *,
        monotonic: Callable[[], float],
        sleep: Callable[[float], Awaitable[Any]],
        budget: int | None = None,
        rate: int | None = None,
        window: float | None = None,
        limited_cap: int | None = None,
    ) -> None:
        # The module's values unless given (read here, so a test may scale them).
        self.budget = MAX_EVIDENCE_CALLS if budget is None else budget
        self.rate = EVIDENCE_RATE if rate is None else rate
        self.window = EVIDENCE_WINDOW if window is None else window
        self.limited_cap = MAX_EVIDENCE_429 if limited_cap is None else limited_cap
        self._monotonic = monotonic
        self._sleep = sleep
        self.sent: list[float] = []  # each request's time, in order
        # The requests answered 429 (module docstring, "Evidence 429s"): given back to the
        # budget, counted against ``limited_cap``.
        self.limited = 0
        # A 429's wait: no evidence request of the run before it (``hold``), on ``monotonic``.
        self.not_before = float("-inf")
        # Why ``take`` last refused: ATTESTATION_BUDGET_EXHAUSTED or DEADLINE_BEFORE_INSTANCE.
        self.refusal: str | None = None

    @property
    def used(self) -> int:
        """The budget's units taken: every request but those answered 429."""
        return len(self.sent) - self.limited

    def _spent(self) -> bool:
        return self.used >= self.budget or self.limited >= self.limited_cap

    def answered_429(self) -> None:
        """The last request was answered 429: its unit given back, a 429 counted."""
        self.limited += 1

    def hold(self, seconds: float) -> None:
        """No evidence request of the run before ``seconds`` from now, at most
        ``EVIDENCE_429_WAIT_CAP`` (a later answer only moves the end later); a value that is not
        a finite positive number holds nothing."""
        if math.isfinite(seconds) and seconds > 0:
            seconds = min(seconds, EVIDENCE_429_WAIT_CAP)
            self.not_before = max(self.not_before, self._monotonic() + seconds)

    def delay(self) -> float:
        """Seconds until the next request may go (0: now): the rate's slot, and no sooner than a
        429's hold or the route's minute."""
        now = self._monotonic()
        held = max(0.0, self.not_before - now)
        if len(self.sent) < self.rate:
            return held
        return max(held, self.sent[-self.rate] + self.window - now)

    def due(self) -> float | None:
        """``delay``, or None when the budget or the 429 cap is spent (``refusal`` then names
        it, as ``take`` does): what a look reads before a round, so it never waits for the rate
        under the run's lock."""
        if self._spent():
            self.refusal = ATTESTATION_BUDGET_EXHAUSTED
            return None
        return self.delay()

    async def take(self, room: float) -> bool:
        """One evidence request may go now: True, and it is counted. False, and nothing is
        counted, when the budget is spent or the next request could not go within ``room``
        seconds (the call's deadline or its resend bound); ``refusal`` says which. Waits out the
        rate otherwise."""
        while True:
            if self._spent():
                self.refusal = ATTESTATION_BUDGET_EXHAUSTED
                return False
            wait = self.delay()
            if wait <= 0:
                self.sent.append(self._monotonic())
                self.refusal = None
                return True
            if wait >= room:
                self.refusal = DEADLINE_BEFORE_INSTANCE
                return False
            LOG.warning("evidence rate: the run's next evidence request waits %.1f s", wait)
            await self._sleep(wait)
            room -= wait

    def cause(self) -> str:
        """The latch cause of the last refusal: "attestation_budget_exhausted: N evidence
        requests" (N every request the run sent, those answered 429 included) or the call's
        deadline."""
        if self.refusal == ATTESTATION_BUDGET_EXHAUSTED:
            return f"{ATTESTATION_BUDGET_EXHAUSTED}: {len(self.sent)} evidence requests"
        return DEADLINE_BEFORE_INSTANCE


class ListingPacer:
    """A run's instance listings (module docstring, "Listing rate"): one goes only while fewer
    than ``rate`` went in the last ``window`` seconds of ``monotonic``, so any ``window`` seconds
    hold at most ``rate`` of the run's. No total budget: the rate bounds a run's listings (a run
    of 24 h sends at most 1,440). A listing answered 429 with a Retry-After also holds every
    listing of the run until that wait ends, at most to the answered call's bound (``hold``:
    the run as a whole backs off, not only the call that
    was answered). Used under the run's lock (prepare,
    then ``ModelAttestation.choose``)."""

    def __init__(
        self,
        *,
        monotonic: Callable[[], float],
        sleep: Callable[[float], Awaitable[Any]],
        rate: int | None = None,
        window: float | None = None,
    ) -> None:
        # The module's values unless given (read here, so a test may scale them).
        self.rate = LISTING_RATE if rate is None else rate
        self.window = LISTING_WINDOW if window is None else window
        self._monotonic = monotonic
        self._sleep = sleep
        self.recent: list[float] = []  # the last ``rate`` listings' times, in order
        self.used = 0
        self.waited = 0.0  # seconds the rate held this run's listings, in all
        self.not_before = float("-inf")  # ``hold``'s end, on ``monotonic``

    def delay(self) -> float:
        """Seconds until the next listing may go (0: now): the rate's slot, and no sooner than
        the end of a 429's hold (``hold``)."""
        now = self._monotonic()
        held = self.not_before - now
        if len(self.recent) < self.rate:
            return max(0.0, held)
        return max(0.0, held, self.recent[-self.rate] + self.window - now)

    def hold(self, seconds: float) -> None:
        """A listing of the run was answered 429 asking for ``seconds``: no listing of the run
        goes before that wait ends (a later answer only moves the end later)."""
        if seconds > 0:
            self.not_before = max(self.not_before, self._monotonic() + seconds)

    async def take(self, room: float) -> bool:
        """One listing may go now: True, and it is counted. False, and nothing is counted, when
        the next listing could not go within ``room`` seconds (the call's deadline or its resend
        bound). Waits out the rate otherwise."""
        while True:
            wait = self.delay()
            if wait <= 0:
                self.recent = [*self.recent, self._monotonic()][-self.rate :]
                self.used += 1
                return True
            if wait >= room:
                return False
            LOG.warning("listing rate: the run's next instance listing waits %.1f s", wait)
            await self._sleep(wait)
            self.waited += wait
            room -= wait


@dataclass(frozen=True)
class Choice:
    """The instance and the invocation nonce one encrypted call goes to."""

    chute_id: str
    instance_id: str
    e2e_pubkey: str
    key_sha256: str
    evidence_call_id: str
    token: str


@dataclass
class _Gathered:
    """One candidate's checks' inputs, as recorded."""

    listed: ListedInstance
    collateral_ids: list[str] = field(default_factory=list)
    collateral: e2ee_collateral.Collateral | None = None
    gpu_request: bytes | None = None
    gpu: Fetched | None = None


@dataclass(frozen=True)
class _Due:
    """A look stopped before a request it would have had to wait for (module docstring,
    "No wait under the run's lock"): ``choose`` waits ``seconds`` (``Deps.sleep``, the pacers'
    clock) with the run's lock released, then looks again: the listing rate or the evidence rate
    holds the next request, or a listing is to be sent again (its answer is the pending
    listing's ``refusal``)."""

    seconds: float


@dataclass
class _Relisting:
    """A trial's instance listing across a call's looks: one logical ``e2e_instances``
    call whose wire attempts go one per look, as ``_list`` sends them in one go at prepare. Its
    bounds are on the loop's clock from its first attempt (``short_stop`` for a 502, 503, 504, 529
    or no answer, ``long_stop`` for a 429); ``stop`` and ``fetched`` are the resend in hand's bound
    and last answer; ``used`` the key generation its first attempt carried; ``renewed`` when it
    is the listing made again once after a billed run's 401 brought a newer key. ``refusal``: the
    resend in hand's answer as the call's reason, which stands for the call only while this
    listing is pending (``choose``: a listing made again after a
    renewal starts without one)."""

    began: float
    short_stop: float
    long_stop: float
    used: int
    renewed: bool = False
    logical: str | None = None
    wire: int = 0
    stop: float = 0.0
    fetched: Fetched | None = None
    refusal: AttestationUnavailable | None = None


@dataclass
class _Looks:
    """What one call (``choose``) keeps across its looks: the (instance, key) pairs a round of
    this call could not decide (``absent``), the listing generation after its last look
    (``looked``), and its listing in progress (``relisting``)."""

    absent: set[tuple[str, str]] = field(default_factory=set)
    looked: int | None = None
    relisting: _Relisting | None = None


class ModelAttestation:
    """A run's attested instances (module docstring). ``gate`` is the run's ``ModelGate``,
    ``model`` the run's model, ``chute_id`` its chute from the TD's own model list, and
    ``session_sha256`` the runner session's digest the evidence nonce derives from."""

    def __init__(
        self,
        *,
        gate: Any,
        model: str,
        chute_id: str,
        session_sha256: str,
        deps: Deps | None = None,
    ) -> None:
        self.gate = gate
        self.model = model
        self.chute_id = chute_id
        self.deps = deps or Deps()
        self.entry = ModelEntry(model, chute_id, True, None)
        self.nonce = ss.model_evidence_nonce(session_sha256, chute_id)
        self.measurements: MeasurementList | None = None
        self.measurements_call: Fetched | None = None
        self.listing: Listing | None = None
        self.listing_call_id: str | None = None
        # Why the last listing refresh gave no listing (``_list``): its answer's status ("upstream
        # 529"), its error, or the listing's refusal; the trial's latch names it.
        self.list_problem = ""
        self.listed_at = 0.0
        self.verified: dict[tuple[str, str], str] = {}  # (instance, key text) -> evidence call
        self.refused: dict[tuple[str, str], str] = {}  # (instance, key text) -> its verdict
        # (instance, key text) -> the checks that failed, for a refused (``fail``) verdict.
        self.refused_checks: dict[tuple[str, str], list[str]] = {}
        # Instance -> the listing generation its gone answer (404, 409, 410) came in (``drop``): it
        # is out of the candidates until a listing of a later generation names it (``is_gone``).
        self.gone: dict[str, int] = {}
        # Each listing made (``_list``) is a new generation; 0 before the first.
        self.generation = 0
        # Instance -> the monotonic time its cool-down ends (``cool``).
        self.cooling: dict[str, float] = {}
        # Instance -> the monotonic time its capacity back-off ends (``at_capacity``).
        self.busy: dict[str, float] = {}
        # Instance -> the run's count of choices when it was last chosen (``_pick``: the least
        # recently chosen first).
        self.picked: dict[str, int] = {}
        self.picks = 0
        self.used: set[str] = set()
        # The run's evidence requests (``EvidencePacer``: the budget and the rate).
        self.pacer = EvidencePacer(monotonic=self.deps.monotonic, sleep=self.deps.sleep)
        # The run's instance listings (``ListingPacer``: the program key's listing rate, or a billed
        # run's).
        billed = getattr(gate, "renewal", None) is not None
        self.listing_pacer = ListingPacer(
            monotonic=self.deps.monotonic,
            sleep=self.deps.sleep,
            rate=max(LISTING_RATE, LISTING_RATE_BILLED) if billed else None,
        )
        # The last listing refresh was not sent: the listing rate put it past the call's room.
        self.list_paced = False
        self.lock = asyncio.Lock()
        self._verify_quote: Any = None
        self._policy: Any = None
        self._seq = 0
        # When prepare began, on the event loop's clock (the evidence 429s' room at prepare).
        self._prepare_began: float | None = None

    # ---------------------------------------------------------------------------- records

    def record(self) -> dict[str, Any]:
        """``run_limits.model_attestation`` (the shared module's form): the run's list, its call,
        digest and size, all three null when no list was recorded."""
        call = self.measurements_call
        stored = call.stored if call is not None and call.ok else None
        return {
            "required": True,
            "measurements_call_id": call.call_id if stored is not None and call else None,
            "measurements_sha256": hashlib.sha256(stored).hexdigest() if stored else None,
            "measurements_bytes": len(stored) if stored is not None else None,
        }

    def _logical(self, name: str) -> str:
        self._seq += 1
        return f"{name}-{self._seq}"

    async def _fetch(
        self,
        purpose: str,
        url: str,
        *,
        trial: tuple[str | None, int | None],
        retry: float,
        **kw: Any,
    ) -> Fetched:
        trial_id, attempt = trial
        return await self.gate.fetch_retrying(
            budget=retry,
            sleep=self.deps.sleep,
            purpose=purpose,
            url=url,
            logical_call_id=self._logical(purpose),
            trial_id=trial_id,
            attempt=attempt,
            timeout=kw.pop("timeout", TIMEOUTS[purpose]),
            max_bytes=MAX_BYTES[purpose],
            **kw,
        )

    # ---------------------------------------------------------------------------- prepare

    def _verifiers(self) -> None:
        """The in-TD verifiers (``load_verifiers``); a missing one stops the run as unavailable
        before any call."""
        self._verify_quote, self._policy = load_verifiers(self.deps)

    async def prepare(self) -> None:
        """Prepare (module docstring); ``AttestationStop`` when no instance passed."""
        self._prepare_began = asyncio.get_running_loop().time()
        self._verifiers()
        run = (None, None)
        listed = await self._fetch(
            "measurements", ss.MEASUREMENTS_URL, trial=run, retry=PREPARE_RETRY_SECONDS
        )
        self.measurements_call = listed
        if not listed.ok or listed.stored is None:
            raise AttestationStop(UNAVAILABLE, "Chutes' measurement list could not be fetched")
        try:
            self.measurements = parse_measurements(listed.stored, via="direct")
        except E2EEError as exc:
            raise AttestationStop(
                UNAVAILABLE, f"Chutes' measurement list is refused ({exc.code})"
            ) from None
        verdicts = await self._round(run, listing=None, retry=PREPARE_RETRY_SECONDS) or []
        if any(v.verdict == "pass" for v in verdicts):
            return
        if any(v.verdict == "fail" for v in verdicts):
            raise AttestationStop(FAILED, "no listed instance passed I1-I7")
        raise AttestationStop(UNAVAILABLE, "no listed instance could be checked")

    async def _list(
        self,
        trial: tuple[str | None, int | None],
        retry: float,
        room: float | None = None,
        *,
        renewed: bool = False,
    ) -> Listing | None:
        """Prepare's recorded ``e2e_instances`` call (before any trial, so it may wait); its
        listing becomes the current one. Each wire attempt is the run's ``listing_pacer``'s: None,
        and nothing is sent, when it puts the first past ``retry`` (``list_paced``). A 429 is sent
        again at the listing rate, after its Retry-After, within ``room`` seconds
        (``PREPARE_LISTING_SECONDS`` at prepare; ``retry`` when not given) and
        ``LISTING_MAX_ATTEMPTS``; a 502, 503, 504, 529 or no answer within ``retry`` and
        ``gate.MAX_FETCH_ATTEMPTS``, as every attestation call's (``_resend``). A billed
        run's listing answered 401 asks the run's renewal; when a newer key came (that ask or the
        poll) the listing is made again once with it, at the pacer's next slot within what is left
        of ``retry`` and ``room`` (``renewed``); only a 401 without a newer key, or a second 401,
        stays the listing's problem (the gate names it ``credential_expired``). A trial's listing
        is ``_relist``'s, one wire attempt per look."""
        loop = asyncio.get_running_loop()
        began, budget = loop.time(), retry
        used = getattr(self.gate, "key_generation", 0)
        self.list_paced = False
        if not await self.listing_pacer.take(retry):
            self.list_paced = True
            self.list_problem = DEADLINE_BEFORE_INSTANCE
            return None
        short_stop = began + retry
        long_stop = began + max(retry, room if room is not None else retry)
        logical = self._logical("e2e_instances")
        wire = 0
        while True:
            wire += 1
            fetched = await self._list_attempt(trial, logical, wire)
            again = self._resend(fetched, wire, short_stop, long_stop)
            if again is None:
                break
            stop, delay = again
            await self.deps.sleep(delay)
            if not await self.listing_pacer.take(stop - loop.time()):
                break
        listing = self._listed(fetched)
        if listing is None and await self._renewed_for(fetched, used, renewed):
            spent = loop.time() - began
            left = max(0.0, budget - spent)
            room_left = None if room is None else max(0.0, room - spent)
            return await self._list(trial, left, room_left, renewed=True)
        return listing

    async def _relist(
        self, trial: tuple[str | None, int | None], deadline: float, call: _Looks
    ) -> Listing | _Due | None:
        """A look's listing (module docstring, "No wait under the run's lock"): at most
        one wire attempt now, never a wait under the run's lock. The listing when it came (the
        current one from now); a ``_Due`` when the listing rate holds the next attempt, or when a
        429, 502, 503, 504, 529 or no answer is to be sent again after its Retry-After or backoff
        (``call.relisting`` keeps the logical call: the call's next look sends its next wire
        attempt, within the bounds ``_list`` keeps at prepare: the call's deadline and
        ``LISTING_MAX_ATTEMPTS`` for a 429, ``PREPARE_RETRY_SECONDS`` and
        ``gate.MAX_FETCH_ATTEMPTS`` for the others); None when the listing failed
        (``list_problem``). A billed run's listing answered 401 asks the run's renewal (a call to
        the API, under the lock) and is made again once with a newer key, at the
        listing rate's next slot: now, or at the call's next look."""
        loop = asyncio.get_running_loop()
        self.list_paced = False
        while True:
            now = loop.time()
            pending = call.relisting
            wait = self.listing_pacer.delay()
            if pending is not None and pending.wire and wait >= pending.stop - now:
                # The rate puts the resend past its bound: the listing fails on its last answer,
                # as ``_list``'s does when its pacer refuses the resend.
                call.relisting = None
                assert pending.fetched is not None
                return self._listed(pending.fetched)
            if wait > 0:
                return _Due(wait)
            if pending is None:
                # A new listing: its bounds count from its first attempt, as ``_list``'s do.
                retry = min(max(0.0, deadline - now), PREPARE_RETRY_SECONDS)
                pending = call.relisting = _Relisting(
                    began=now,
                    short_stop=now + retry,
                    long_stop=max(now + retry, deadline),
                    used=getattr(self.gate, "key_generation", 0),
                )
            taken = await self.listing_pacer.take(0.0)  # the slot is free: no wait
            assert taken
            if pending.logical is None:
                pending.logical = self._logical("e2e_instances")
            pending.wire += 1
            fetched = await self._list_attempt(trial, pending.logical, pending.wire)
            again = self._resend(fetched, pending.wire, pending.short_stop, pending.long_stop)
            if again is not None:
                pending.stop, delay = again
                pending.fetched = fetched
                self.list_problem = self._problem(fetched)
                pending.refusal = AttestationUnavailable(self._list_failure())
                return _Due(delay)
            call.relisting = None
            listing = self._listed(fetched)
            if listing is not None or not await self._renewed_for(
                fetched, pending.used, pending.renewed
            ):
                return listing
            now = loop.time()
            spent = now - pending.began
            retry = max(0.0, (pending.short_stop - pending.began) - spent)
            call.relisting = _Relisting(
                began=now,
                short_stop=now + retry,
                long_stop=max(now + retry, deadline),
                used=getattr(self.gate, "key_generation", 0),
                renewed=True,
            )

    async def _list_attempt(
        self, trial: tuple[str | None, int | None], logical: str, wire: int
    ) -> Fetched:
        """One wire attempt of the logical listing call ``logical``, recorded (``gate.fetch``,
        with the run's key)."""
        return await self.gate.fetch(
            purpose="e2e_instances",
            url=ss.e2e_instances_url(self.chute_id),
            logical_call_id=logical,
            wire_attempt=wire,
            trial_id=trial[0],
            attempt=trial[1],
            timeout=TIMEOUTS["e2e_instances"],
            max_bytes=MAX_BYTES["e2e_instances"],
            auth=True,
            headers={"Accept": "application/json"},
            e2ee={**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": self.chute_id},
        )

    def _resend(
        self, fetched: Fetched, wire: int, short_stop: float, long_stop: float
    ) -> tuple[float, float] | None:
        """Whether a listing's wire attempt ``wire`` is sent again (the attestation calls'
        rule): ``(stop, delay)``, the bound on the loop's clock its next attempt must go within and
        the wait before it (a 429's Retry-After, else ``gate.retry_delay_from``); None when the
        answer is final (any other, or nothing sent) or the bound or the attempt count is spent."""
        status = fetched.status
        if fetched.call_id is None or not (status is None or status in gate_module.RETRY_STATUSES):
            return None
        if status == LISTING_RATE_LIMITED:
            stop, most = long_stop, LISTING_MAX_ATTEMPTS
            delay = listing_retry_after(fetched.retry_after)
            # The run's every listing waits it out, at most to this call's
            # bound (a Retry-After far past it does not hold the run's later calls).
            now = asyncio.get_running_loop().time()
            self.listing_pacer.hold(min(delay, max(0.0, long_stop - now)))
        else:
            stop, most = short_stop, gate_module.MAX_FETCH_ATTEMPTS
            delay = gate_module.retry_delay_from(status or 503, fetched.retry_after, wire)
        if wire >= most or asyncio.get_running_loop().time() + delay >= stop:
            return None
        if status == LISTING_RATE_LIMITED:
            LOG.warning(
                "instance listing answered 429 (attempt %d); sent again at the listing rate", wire
            )
        return stop, delay

    @staticmethod
    def _problem(fetched: Fetched) -> str:
        """Why a listing's wire attempt gave no listing: its answer's status ("upstream 529"), or
        its error."""
        if fetched.status is not None and fetched.status != 200:
            return f"upstream {fetched.status}"
        return fetched.error or "no usable answer"

    def _listed(self, fetched: Fetched) -> Listing | None:
        """The listing a refresh's last wire attempt gave, made the current one (a new
        generation); None with ``list_problem`` naming why there is none."""
        if not fetched.ok or fetched.stored is None:
            self.list_problem = self._problem(fetched)
            return None
        try:
            listing = parse_listing(fetched.stored, self.chute_id)
        except E2EEError as exc:
            LOG.warning("instance listing refused (%s)", exc.code)
            self.list_problem = f"refused ({exc.code})"
            return None
        self.listing, self.listing_call_id = listing, fetched.call_id
        self.listed_at = self.deps.monotonic()
        self.generation += 1
        return listing

    async def _renewed_for(self, fetched: Fetched, used: int, renewed: bool) -> bool:
        """A billed run's listing answered 401 (its credential was refused) is made again
        once when a newer key than generation ``used`` came, asked now or the poll's;
        never after the listing made again (``renewed``)."""
        renewal = getattr(self.gate, "renewal", None)
        if fetched.status != 401 or renewal is None or renewed:
            return False
        if getattr(self.gate, "key_generation", 0) <= used:
            await renewal.renew()
        return getattr(self.gate, "key_generation", 0) > used

    async def _round(
        self,
        trial: tuple[str | None, int | None],
        *,
        listing: Listing | None,
        retry: float,
        absent: set[tuple[str, str]] | None = None,
    ) -> list[e2ee_checks.InstanceVerdict] | None:
        """One verification round: the chute's evidence (its outcome appended last, with the
        verdicts), the listing at prepare (``listing`` None) or the caller's fresh one, then
        each candidate's collateral and NRAS answer, the key set and I1-I7. Each evidence request
        is the run's ``pacer``'s (within ``retry`` seconds); None, and nothing is sent, when it
        refuses the round's first (``pacer.refusal``: the budget, or no request in time). A look
        starts a round only when its first request may go at once (``_look``), so that
        ``take`` never waits under the run's lock. ``absent`` gains the listed (instance, key)
        pairs the answer names no entry for (failed, excluded or left out), which this round could
        not decide."""
        loop = asyncio.get_running_loop()
        began = loop.time()
        if not await self.pacer.take(retry):
            return None
        retry = max(0.0, retry - (loop.time() - began))  # less the rate's wait
        evidence = await self._evidence(trial, retry, prepare=listing is None)
        if not evidence.ok:
            return []
        records: list[dict[str, Any]] = []
        verdicts: list[e2ee_checks.InstanceVerdict] = []
        try:
            if listing is None:
                listing = await self._list(trial, retry, room=PREPARE_LISTING_SECONDS)
            if listing is None or self.listing_call_id is None:
                return verdicts
            try:
                answer = parse_chute_evidence(evidence.stored or b"", self.chute_id)
            except E2EEError as exc:
                LOG.warning("chute evidence refused (%s)", exc.code)
                return verdicts
            if absent is not None:
                absent.update(
                    (item.instance_id, item.e2e_pubkey)
                    for item in listing.instances
                    if answer.status(item.instance_id) != "entry"
                )
            candidates = [
                item
                for item in listing.instances
                if answer.status(item.instance_id) == "entry"
                and not self.is_gone(item.instance_id)
                and (item.instance_id, item.e2e_pubkey) not in self.verified
                and (item.instance_id, item.e2e_pubkey) not in self.refused
            ][:MAX_ROUND_INSTANCES]
            assert evidence.call_id is not None
            gathered = [
                await self._gather(item, answer, evidence.call_id, trial, retry)
                for item in candidates
            ]
            keys, keys_call = await self._keys(gathered, trial, retry)
            # I1-I7 are decided at one instant, the one the export records for them: the
            # evidence outcome that carries these verdicts is appended right after (``finally``
            # below; sandboxd stamps its wall_time from the same TD clock), after the round's
            # last call, and R7 decides I3 again at that recorded time. Not the evidence answer's
            # arrival, which no record carries.
            at = self.deps.now()
            for item in gathered:
                verdict = self._verdict(item, answer, listing, keys, at)
                verdicts.append(verdict)
                records.append(self._record(item, verdict, keys_call))
                pair = (item.listed.instance_id, item.listed.e2e_pubkey)
                if verdict.admitted:
                    self.verified[pair] = evidence.call_id
                else:
                    self.refused[pair] = verdict.verdict
                    if verdict.verdict == "fail":
                        self.refused_checks[pair] = [
                            name
                            for name, result in verdict.outcome()["checks"].items()
                            if result == "fail"
                        ]
            return verdicts
        finally:
            await self.gate.append_deferred(evidence, e2ee={"instances": records})

    async def _evidence(
        self, trial: tuple[str | None, int | None], retry: float, *, prepare: bool
    ) -> Fetched:
        """The round's chute evidence, one logical call: its first request taken from the
        ``pacer`` by the caller. Any answer that reached the route (a 200 or a 5xx) or none holds
        the run's next request for the route's minute (module docstring, "The route's minute").
        A 502, 503, 504, 529 or no answer is sent again as every attestation call is
        (``gate.ModelGate.fetch_retrying``'s rule: within ``retry`` seconds, at most
        ``gate.MAX_FETCH_ATTEMPTS``, each resend the pacer's), never inside that minute: at
        prepare after it, in a trial's round not at all (``_EvidenceLimited``). A 429 (module
        docstring, "Evidence 429s"): at prepare sent again after ``evidence_429_wait`` while it
        fits in its room and the 429 cap; in a trial's round the run is held that long and
        ``_EvidenceLimited`` raised, nothing sent again."""
        loop = asyncio.get_running_loop()
        began = loop.time()
        # Prepare's room for 429 waits: at most PREPARE_EVIDENCE_429_SECONDS, and what the run
        # start's allowance leaves after prepare's time so far and the next call's bound.
        elapsed = began - (self._prepare_began if self._prepare_began is not None else began)
        room = min(
            PREPARE_EVIDENCE_429_SECONDS, RUN_START_SECONDS - elapsed - PREPARE_RETRY_SECONDS
        )
        stop, limited_stop = began + retry, began + room
        trial_id, attempt = trial
        logical = self._logical("evidence")
        wire = faults = 0
        while True:
            wire += 1
            result = await self.gate.fetch(
                purpose="evidence",
                url=ss.chute_evidence_url(self.chute_id, self.nonce),
                logical_call_id=logical,
                wire_attempt=wire,
                trial_id=trial_id,
                attempt=attempt,
                timeout=TIMEOUTS["evidence"],
                max_bytes=MAX_BYTES["evidence"],
                headers={"Accept": "application/json"},
                e2ee={
                    **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
                    "chute_id": self.chute_id,
                    "nonce": self.nonce,
                },
                defer=True,
            )
            if result.call_id is None:
                return result
            if result.status is None or result.status == 200 or result.status >= 500:
                # The request reached the route's work (or may have): its minute is taken.
                self.pacer.hold(EVIDENCE_INTERVAL_SECONDS)
            if result.status == EVIDENCE_LIMITED:
                self.pacer.answered_429()
                wait = evidence_429_wait(result.retry_after, self.pacer.limited, self.deps.jitter())
                LOG.warning(
                    "chute evidence answered 429 (%d of the run's %d); the next request waits "
                    "%.1f s",
                    self.pacer.limited,
                    self.pacer.limited_cap,
                    wait,
                )
                if not prepare:
                    self.pacer.hold(wait)
                    raise _EvidenceLimited(wait)
                if self.pacer.limited >= self.pacer.limited_cap:
                    return result
                if loop.time() + wait >= limited_stop:
                    return result
                await self.deps.sleep(wait)
                if not await self.pacer.take(limited_stop - loop.time()):
                    return result
                continue
            faults += 1
            again = result.status in gate_module.RETRY_STATUSES or result.status is None
            if not again or faults >= gate_module.MAX_FETCH_ATTEMPTS:
                return result
            if not prepare:
                # Not sent again under the run's lock, nor inside the route's minute: the round
                # ends, and the call's next round waits the minute out with the lock released.
                raise _EvidenceLimited(self.pacer.delay())
            delay = gate_module.retry_delay_from(result.status or 503, result.retry_after, faults)
            if loop.time() + max(delay, self.pacer.delay()) >= stop:
                return result
            await self.deps.sleep(delay)
            if not await self.pacer.take(stop - loop.time()):  # waits out the rest of the minute
                return result

    async def _gather(
        self,
        listed: ListedInstance,
        answer: ChuteEvidence,
        evidence_call_id: str,
        trial: tuple[str | None, int | None],
        retry: float,
    ) -> _Gathered:
        """One candidate's collateral calls and its NRAS call (naming the round's evidence
        call, whose entry gave the GPU evidence and the GPU nonce)."""
        item = _Gathered(listed)
        entry = answer.entry(listed.instance_id)
        assert entry is not None
        quote = entry.quote
        try:
            fmspc, ca = self.deps.quote_identity(quote.raw)
            urls = list(e2ee_collateral.collateral_urls(fmspc, ca).values())
        except (E2EEError, RuntimeError) as exc:
            LOG.warning("no collateral requests for a quote (%s)", type(exc).__name__)
            urls = []
        bodies: list[bytes] = []
        for url in urls:

            def form(reply: Any, url: str = url) -> bytes:
                return e2ee_collateral.collateral_body(url, reply.status, reply.headers, reply.body)

            fetched = await self._fetch(
                "collateral",
                url,
                trial=trial,
                retry=retry,
                stored_form=form,
            )
            if fetched.call_id is not None:
                item.collateral_ids.append(fetched.call_id)
            if fetched.ok and fetched.stored is not None:
                bodies.append(fetched.stored)
        if len(bodies) == len(e2ee_collateral.KINDS):
            try:
                item.collateral = e2ee_collateral.assemble(bodies)
            except E2EEError as exc:
                LOG.warning("collateral not assembled (%s)", exc.code)
        # The GPU reports' nonce: REPORTDATA[0:32], or n in the VM image 1.6.0 form.
        rd0 = e2ee_checks.gpu_nonce(entry, self.nonce, listed.e2e_pubkey)
        try:
            item.gpu_request = nras.gpu_request(entry.gpu_evidence, rd0)
        except E2EEError as exc:
            LOG.warning("no NRAS request for an instance's GPUs (%s)", exc.code)
            return item
        item.gpu = await self._fetch(
            "gpu_verdict",
            nras.NRAS_ATTEST_URL,
            trial=trial,
            retry=retry,
            method="POST",
            content=item.gpu_request,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            e2ee={
                **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
                "chute_id": self.chute_id,
                "instance_id": listed.instance_id,
                "evidence_call_id": evidence_call_id,
                "nonce": rd0,
            },
        )
        return item

    async def _keys(
        self, gathered: Sequence[_Gathered], trial: tuple[str | None, int | None], retry: float
    ) -> tuple[nras.GpuKeys | None, str | None]:
        """NRAS's key set, once, after the answers it verifies (none when there is none)."""
        if not any(item.gpu is not None and item.gpu.ok for item in gathered):
            return None, None
        fetched = await self._fetch(
            "gpu_keys",
            nras.NRAS_JWKS_URL,
            trial=trial,
            retry=retry,
            headers={"Accept": "application/json"},
        )
        if not fetched.ok or fetched.stored is None:
            return None, None
        try:
            return nras.parse_gpu_keys(fetched.stored), fetched.call_id
        except E2EEError as exc:
            LOG.warning("NRAS key set refused (%s)", exc.code)
            return None, None

    def _verdict(
        self,
        item: _Gathered,
        answer: ChuteEvidence,
        listing: Listing,
        keys: nras.GpuKeys | None,
        at: datetime,
    ) -> e2ee_checks.InstanceVerdict:
        gpu = None
        if item.gpu is not None and item.gpu.call_id is not None and item.gpu_request is not None:
            fetched = item.gpu
            answered = fetched.answered_at or at
            gpu = nras.GpuAnswer(
                request=item.gpu_request,
                status=fetched.status if fetched.error is None else None,
                body=fetched.stored if fetched.stored is not None else b"",
                answered_at=int(answered.timestamp()),
                keys=keys,
                error=fetched.error,
            )
        return e2ee_checks.verify_instance(
            model=self.entry,
            listing=listing,
            instance_id=item.listed.instance_id,
            evidence=answer.entry(item.listed.instance_id),
            chute_id_asked=answer.chute_id,
            requested_nonce=self.nonce,
            expected_nonce=self.nonce,
            collateral=item.collateral.document if item.collateral is not None else None,
            measurements=self.measurements,
            gpu=gpu,
            at=at,
            verify_quote=self._verify_quote,
            nvidia_policy=self._policy,
        )

    def _record(
        self, item: _Gathered, verdict: e2ee_checks.InstanceVerdict, keys_call: str | None
    ) -> dict[str, Any]:
        """The evidence outcome's verdict (the shared module's ``INSTANCE_VERDICT_KEYS``)."""
        outcome = verdict.outcome()
        record = {
            "instance_id": item.listed.instance_id,
            "e2e_pubkey_sha256": item.listed.e2e_pubkey_sha256,
            "listing_call_id": self.listing_call_id,
            "verdict": outcome["verdict"],
            "checks": outcome["checks"],
            "quote_sha256": outcome["quote_sha256"],
            "tcb_status": outcome["tcb_status"],
            "collateral": outcome["collateral"],
            "collateral_sha256": item.collateral.sha256 if item.collateral is not None else None,
            "collateral_call_ids": list(item.collateral_ids),
            "measurements_call_id": (
                self.measurements_call.call_id if self.measurements_call is not None else None
            ),
            "measurement": outcome["measurement"],
            "gpu_count": outcome["gpu_count"],
            "gpu": outcome["gpu"],
            "gpu_call_id": item.gpu.call_id if item.gpu is not None else None,
            "gpu_keys_call_id": keys_call,
            "detail": outcome["detail"],
        }
        return {name: record[name] for name in ss.INSTANCE_VERDICT_KEYS}

    # ---------------------------------------------------------------------------- per call

    def drop(self, instance_id: str) -> None:
        """An instance the invoke route answered 404, 409 or 410 for: out of the run's candidates
        until a listing fetched after this answer names it again (module
        docstring, "Gone, then listed again"). The call that had the answer does not send to it
        again until the call's next wait (the gate's ``exclude``)."""
        self.gone[instance_id] = self.generation
        LOG.warning(
            "instance %s answered gone; out until a later listing names it again", instance_id
        )

    def is_gone(self, instance_id: str) -> bool:
        """The instance answered gone (``drop``) and no listing has been made since."""
        at = self.gone.get(instance_id)
        return at is not None and self.generation <= at

    @property
    def dropped(self) -> set[str]:
        """The instances out of the candidates now for a gone answer (``is_gone``)."""
        return {instance for instance in self.gone if self.is_gone(instance)}

    def cool(self, instance_id: str) -> None:
        """An instance that failed a call (an instance failure: the gate's
        ``INSTANCE_FAILURE_STATUSES`` answer, a stream's error event with a 5xx code or none, a
        stream that ended cleanly without its sealed end, or no reply by the call's deadline):
        out of the
        run's candidates for ``COOL_DOWN_SECONDS`` from now (a later failure extends it), then
        until a listing fetched after that names it (module docstring, "Cool-down")."""
        until = self.deps.monotonic() + COOL_DOWN_SECONDS
        self.cooling[instance_id] = max(until, self.cooling.get(instance_id, until))
        LOG.warning(
            "instance %s cooling down for %.0f s after an instance failure",
            instance_id,
            COOL_DOWN_SECONDS,
        )

    def cooling_down(self, instance_id: str) -> bool:
        """The instance is out of the run's candidates (``cool``): its cool-down has not ended,
        or the current listing was fetched before it ended."""
        until = self.cooling.get(instance_id)
        if until is None:
            return False
        return self.deps.monotonic() < until or self.listed_at < until

    def capacity(self, instance_id: str) -> None:
        """The invoke route answered the instance at capacity (module docstring, "At capacity"):
        the run's calls prefer other instances to it for ``CAPACITY_BACKOFF_SECONDS`` from now.
        No cool-down, no verdict change."""
        self.busy[instance_id] = self.deps.monotonic() + CAPACITY_BACKOFF_SECONDS
        LOG.warning(
            "instance %s answered at capacity; other instances first for %.0f s",
            instance_id,
            CAPACITY_BACKOFF_SECONDS,
        )

    def at_capacity(self, instance_id: str) -> bool:
        """The instance's capacity back-off (``capacity``) has not ended."""
        until = self.busy.get(instance_id)
        return until is not None and self.deps.monotonic() < until

    def has_other(
        self,
        avoid: set[str] | frozenset[str],
        exclude: set[str] | frozenset[str] = frozenset(),
    ) -> bool:
        """Whether the current, fresh listing names an attested instance (with the key it was
        verified under) that is not gone, not cooling down, not at capacity, in neither ``avoid``
        nor ``exclude``, and that has an unused nonce: one a call answered at capacity may go to
        at once, which ``choose`` then picks (``_pick`` ranks it first). A stale listing names
        none (the call waits, and its next look lists again)."""
        listing = self.listing
        if listing is None or not self._fresh():
            return False
        return any(
            (item.instance_id, item.e2e_pubkey) in self.verified
            and not self.is_gone(item.instance_id)
            and not self.cooling_down(item.instance_id)
            and not self.at_capacity(item.instance_id)
            and item.instance_id not in avoid
            and item.instance_id not in exclude
            and any(token not in self.used for token in item.nonces)
            for item in listing.instances
        )

    def refresh(self) -> None:
        """The invoke route refused a nonce (403: invalid, expired or already used): the current
        listing's nonces are no longer taken as live, so the next call takes a fresh
        listing."""
        self.listed_at = float("-inf")

    def _fresh(self) -> bool:
        listing = self.listing
        return listing is not None and self.deps.monotonic() < (
            self.listed_at + listing.nonce_expires_in - NONCE_MARGIN
        )

    def _pick(
        self,
        avoid: set[str],
        others_only: bool = False,
        exclude: frozenset[str] | set[str] = frozenset(),
        prefer: str | None = None,
    ) -> Choice | None:
        """An attested instance of the current, fresh listing with an unused nonce, never one in
        ``exclude`` (the instances that failed the call). One cooling down (``cooling_down``)
        only when no other attested instance is listed, and never for ``others_only`` (a call that
        has had an instance failure); then the one whose cool-down ends first. Among the
        candidates: one not in ``avoid`` first, then one not at capacity (``at_capacity``), then
        (all cooling down) the earliest-ending cool-down, then ``prefer`` (the instance that
        answered the trial's previous call), then the least recently chosen by the run (module
        docstring, "Per call"), a random draw (``Deps.draw``) breaking ties."""
        if not self._fresh():
            return None
        assert self.listing is not None
        usable: list[tuple[ListedInstance, str, str]] = []
        cooling: list[tuple[ListedInstance, str, str]] = []
        other_listed = False  # an attested instance listed that is not cooling down
        for item in self.listing.instances:
            evidence_call = self.verified.get((item.instance_id, item.e2e_pubkey))
            if evidence_call is None or self.is_gone(item.instance_id):
                continue
            if item.instance_id in exclude:
                continue
            cooled = self.cooling_down(item.instance_id)
            other_listed = other_listed or not cooled
            token = next((t for t in item.nonces if t not in self.used), None)
            if token is not None:
                (cooling if cooled else usable).append((item, token, evidence_call))
        cooled_only = not usable and not others_only and not other_listed
        if cooled_only:
            # Every attested instance listed is cooling down: the earliest-ending cool-down
            # first, so a new call does not follow the listing's random order back to the
            # instance that failed last.
            usable = cooling
        if not usable:
            return None

        draws = {entry[0].instance_id: self.deps.draw() for entry in usable}

        def rank(
            entry: tuple[ListedInstance, str, str],
        ) -> tuple[bool, bool, float, bool, int, float]:
            instance = entry[0].instance_id
            return (
                instance in avoid,
                self.at_capacity(instance),
                self.cooling[instance] if cooled_only else 0.0,
                instance != prefer,
                self.picked.get(instance, -1),
                draws[instance],
            )

        item, token, evidence_call = min(usable, key=rank)
        self.picks += 1
        self.picked[item.instance_id] = self.picks
        self.used.add(token)
        return Choice(
            chute_id=self.chute_id,
            instance_id=item.instance_id,
            e2e_pubkey=item.e2e_pubkey,
            key_sha256=item.e2e_pubkey_sha256,
            evidence_call_id=evidence_call,
            token=token,
        )

    async def choose(
        self,
        state: Any,
        deadline: float,
        avoid: set[str],
        *,
        others_only: bool = False,
        exclude: frozenset[str] | set[str] = frozenset(),
        waiting: Any = None,
        others_now: bool = False,
    ) -> Choice:
        """The instance and nonce of one encrypted call (module docstring, "Per call"); the
        gate's ``AttestationUnavailable`` when none can be had by the call's deadline.
        ``others_only``: the call has had an instance failure, so never to an instance cooling
        down; ``exclude``: never to an instance that failed this call or answered it gone;
        ``others_now``: ``NO_OTHER_INSTANCE`` is raised on the look that finds it, not waited out
        to the deadline (the gate then waits its backoff and allows those instances again).
        ``waiting``: the gate's mark of this call's instance wait
        (``gate.InstanceWait``): its ``began`` is set when the call first waits here, so a seal
        names the wait only once the call waited.

        Each look (``_look``, under the run's lock) picks from a fresh listing, lists again and
        attests newly listed instances on demand. A look never waits under the lock
        (module docstring, "No wait under the run's lock"): when the listing rate or the evidence
        rate holds its next request, or a listing is to be sent again after its Retry-After or
        backoff, it stops there (``_Due``) and the call waits with the lock released, then looks
        again. When a look finds no usable instance and nothing left to decide, or the listing
        could not be refreshed, the call waits for the next listing with the lock released
        (``_relist_wait``) and looks again, until its deadline (module
        docstring, "A call waits for an instance"); the reason the last look stood on is raised at
        the deadline: ``NO_OTHER_INSTANCE`` when only instances cooling down or excluded by the
        call are attested and listed and the call may not use them, else "no listed instance is
        attested with an unused nonce", or the listing's problem. The evidence budget, a billed
        run's listing answered 401 or 402 and a listing naming only instances refused at I1-I7
        (``model_attestation_failed``) end the call at once. The call's deadline ends
        it at once on its first look (``DEADLINE_BEFORE_INSTANCE``: it passed, or a rate or a
        round puts it past); on a later look it ends on the reason the call stood on, as when the
        deadline falls between looks. A listing resend in flight
        stands for the call only until its listing comes or is given up: a
        call whose resent listing came and whose round then met the deadline ends on the deadline,
        never on the listing's earlier answer."""
        loop = asyncio.get_running_loop()
        call = _Looks()
        # The reason the call's last complete look stood on (a refusal a wait may cure). While a
        # listing resend is in flight, its answer (``call.relisting.refusal``) stands instead, and
        # only as long as that pending listing does (a listing that
        # came on its resend, or that a renewal made again, is no failure of the call).
        found: AttestationUnavailable | None = None

        def stood() -> AttestationUnavailable | None:
            pending = call.relisting
            return (pending.refusal if pending is not None else None) or found

        # The room the waits for a request have left, counted as ``ListingPacer.take`` counts it
        # (each wait taken off), so the loop ends even on a sleep that does not move the loop's
        # clock (a test's).
        room = float("inf")
        while True:
            try:
                async with self.lock:
                    result = await self._look(state, deadline, avoid, others_only, exclude, call)
                    call.looked = self.generation
            except AttestationUnavailable as exc:
                reason = stood()
                if reason is not None and exc.reason == DEADLINE_BEFORE_INSTANCE:
                    raise reason from None
                raise
            if isinstance(result, Choice):
                return result
            left = deadline - loop.time()
            if isinstance(result, _Due):
                # The run's listing or evidence rate holds the look's next request, or a listing
                # is to be sent again: waited out with the run's lock released,
                # on the pacers' clock as ``take`` waits.
                reason = stood()
                room = min(room, left)
                if result.seconds >= room:
                    if reason is None:
                        # As when the rate put the call's listing past its room (``list_paced``).
                        raise AttestationUnavailable(DEADLINE_BEFORE_INSTANCE)
                    if left > 0:
                        self._waits(waiting)
                        await asyncio.sleep(left)
                    raise reason
                if result.seconds > 0:
                    self._waits(waiting)
                await self.deps.sleep(result.seconds)
                room -= result.seconds
                continue
            room = float("inf")
            found = result
            if others_now and found.reason == NO_OTHER_INSTANCE:
                raise found
            wait = self._relist_wait()
            if wait >= left:
                if left > 0:
                    LOG.warning(
                        "no usable instance (%s); the call waits out its deadline (%.1f s)",
                        found.reason,
                        left,
                    )
                    self._waits(waiting)
                    await asyncio.sleep(left)
                raise found
            LOG.warning(
                "no usable instance (%s); the call lists again in %.1f s", found.reason, wait
            )
            self._waits(waiting)
            await asyncio.sleep(wait)

    @staticmethod
    def _waits(waiting: Any) -> None:
        """The call starts to wait (``choose``): the gate's mark gets its start, once."""
        start = getattr(waiting, "start", None)
        if callable(start):
            start()

    def _relist_wait(self) -> float:
        """Seconds a call that found no usable instance waits before it looks again: one
        ``RELIST_INTERVAL``, or longer when the run's listing rate holds its next listing."""
        return max(RELIST_INTERVAL, self.listing_pacer.delay())

    def _waitable_list_failure(self) -> bool:
        """A listing refresh that gave no listing and that a wait may cure: not one the listing
        rate put past the call's room (the deadline's), and not a billed run's 401 or 402 (the
        gate names those ``credential_expired`` and ``billing_refused``)."""
        return not self.list_paced and not _BILLING_PROBLEM.match(self.list_problem)

    async def _look(
        self,
        state: Any,
        deadline: float,
        avoid: set[str],
        others_only: bool,
        exclude: frozenset[str] | set[str],
        call: _Looks,
    ) -> Choice | AttestationUnavailable | _Due:
        """One look under the run's lock (``choose``): the instance and nonce, the
        ``AttestationUnavailable`` a wait for the next listing may cure (returned, not raised), or
        a ``_Due`` (a request the look did not wait for); every other refusal is raised.

        A look never waits under the lock (module docstring, "No wait under the run's
        lock"): its listing is ``_relist``'s (one wire attempt at most, a ``_Due`` when the
        listing rate holds it or a resend is due after its Retry-After or backoff), and a round
        the evidence rate holds is not started (a ``_Due``; after the wait the next look lists
        again before the round, so the round's instances are listed with live nonces).
        A look for which another call has listed since the call's last look (``call.looked``),
        with nothing on that fresh listing left to decide, decides the call's refusal on it
        without listing again. Every other call of the run takes the lock meanwhile.

        On demand: while a fresh listing names no attested instance with an unused
        nonce and names one not yet decided, a round attests its newly listed instances, and the
        call takes the next fresh listing's attested instance. That ends when an instance is had,
        when the listing names none left to decide (returned), or when the run's evidence budget
        is spent or the call's deadline comes first (``pacer.cause()``, with
        ``model_attestation_unavailable``: a round was wanted, so an undecided instance was
        listed; raised). A listed instance the round's evidence answer names no entry
        for (failed, excluded or left out) is not decided again in this call (``call.absent``):
        a later call may try it. Every round either decides an instance, marks one
        absent or takes one of the budget's requests without an answer, so the loop ends."""
        loop = asyncio.get_running_loop()
        trial = (state.trial_id, state.attempt)
        choice = self._pick(avoid, others_only, exclude, state.last_instance)
        if choice is not None:
            call.relisting = None
            return choice
        listing = self.listing
        if (
            call.looked is not None
            and self.generation > call.looked
            and listing is not None
            and self._fresh()
            and not self._undecided(listing, call.absent)
        ):
            call.relisting = None
            return self._unusable(others_only, exclude)
        while True:
            if deadline - loop.time() <= 0:
                raise AttestationUnavailable(DEADLINE_BEFORE_INSTANCE)
            listed = await self._relist(trial, deadline, call)
            if isinstance(listed, _Due):
                return listed
            if listed is None:
                failure = AttestationUnavailable(self._list_failure())
                if self._waitable_list_failure():
                    return failure
                raise failure
            listing = listed
            choice = self._pick(avoid, others_only, exclude, state.last_instance)
            if choice is not None:
                return choice
            if not self._undecided(listing, call.absent):
                break
            left = deadline - loop.time()
            if left <= 0:
                raise AttestationUnavailable(DEADLINE_BEFORE_INSTANCE)
            due = self.pacer.due()
            if due is None:
                raise AttestationUnavailable(self.pacer.cause())
            if due > 0:
                # The round would wait out the evidence rate: waited for outside the lock, then a
                # fresh listing at the next look.
                return _Due(due)
            try:
                verdicts = await self._round(
                    trial,
                    listing=listing,
                    retry=min(left, PREPARE_RETRY_SECONDS),
                    absent=call.absent,
                )
            except _EvidenceLimited as limited:
                # The round's evidence answered 429, or a resent answer came inside the route's
                # minute (module docstring, "Evidence 429s", "The route's minute"): nothing is sent
                # again under the run's lock; the call waits for the hold with it released (or
                # ends as the budget does once the budget or the 429 cap is spent).
                if self.pacer.due() is None:
                    raise AttestationUnavailable(self.pacer.cause()) from None
                return _Due(max(limited.seconds, self.pacer.delay()))
            spent = self.pacer.refusal == ATTESTATION_BUDGET_EXHAUSTED
            if verdicts is None or (not verdicts and spent):
                # The run's evidence budget is spent (the round's first request, or a resend
                # of it, refused), or the round's first request could not go before the
                # call's deadline (the rate): nothing more was sent. (A resend the rate puts
                # past its own resend bound ends that round only.)
                raise AttestationUnavailable(self.pacer.cause())
            if deadline - loop.time() <= 0:
                # The round took the rest of the call's deadline: named as the deadline.
                raise AttestationUnavailable(DEADLINE_BEFORE_INSTANCE)
            choice = self._pick(avoid, others_only, exclude, state.last_instance)
            if choice is not None:
                return choice
        return self._unusable(others_only, exclude)

    def _unusable(
        self, others_only: bool, exclude: frozenset[str] | set[str]
    ) -> AttestationUnavailable:
        """The refusal of a look whose fresh listing names no instance the call may use and none
        left to decide: ``NO_OTHER_INSTANCE`` when only instances cooling down or excluded by the
        call are attested and listed and the call may not use them (it excludes some, or may not
        use one cooling down: the gate then waits and allows them again),
        else "no listed instance is attested with an unused nonce"; returned, for the call waits.
        Raised at once when the listing names only instances refused at I1-I7 (none attested, none
        undecided): an attestation failure, fail closed and never waited out."""
        note = self._note()
        if (others_only or exclude) and self._listed_cooling(exclude):
            return AttestationUnavailable(NO_OTHER_INSTANCE, note)
        refusal = AttestationUnavailable(
            "no listed instance is attested with an unused nonce", note
        )
        if note == FAILED:
            raise refusal
        return refusal

    def _list_failure(self) -> str:
        """The latch cause of a listing refresh that gave no listing: the call's deadline when
        the listing rate put the listing past it (``DEADLINE_BEFORE_INSTANCE``, as the evidence
        rate names it), else the refresh's own problem."""
        if self.list_paced:
            return DEADLINE_BEFORE_INSTANCE
        return f"the instance listing could not be refreshed: {self.list_problem}"

    def _undecided(
        self,
        listing: Listing,
        absent: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset(),
    ) -> list[ListedInstance]:
        """The listed instances without a verdict for their listed key, not dropped and not
        ``absent`` (left out of an evidence answer in this call): what a round may attest."""
        return [
            item
            for item in listing.instances
            if not self.is_gone(item.instance_id)
            and (item.instance_id, item.e2e_pubkey) not in self.verified
            and (item.instance_id, item.e2e_pubkey) not in self.refused
            and (item.instance_id, item.e2e_pubkey) not in absent
        ]

    def _note(self) -> str:
        """``FAILED`` when an instance the current listing names was refused (its I1-I7 failed)
        and it names none attested and none without a verdict (an absent one included),
        else ``UNAVAILABLE``."""
        pairs = self._listed_pairs()
        failed = any(self.refused.get(pair) == "fail" for pair in pairs)
        open_ = any(
            not self.is_gone(pair[0]) and pair not in self.verified and pair not in self.refused
            for pair in pairs
        )
        return FAILED if failed and not self._listed_verified() and not open_ else UNAVAILABLE

    def listed_refusals(self) -> str | None:
        """The refused instances (their I1-I7 failed; never called) the current listing names, in
        its order, for an unavailable latch's trial result
        (the trial records the refusal by name): "the listing named instances refused
        at I1-I7 (never called): <instance> (<failed checks>), ..." with the first
        ``MAX_NAMED_REFUSALS`` and "and N more"; None when it names none."""
        refused = [
            (pair[0], self.refused_checks.get(pair) or [])
            for pair in self._listed_pairs()
            if self.refused.get(pair) == "fail"
        ]
        if not refused:
            return None
        named = ", ".join(
            f"{instance} ({', '.join(checks) or 'fail'})"
            for instance, checks in refused[:MAX_NAMED_REFUSALS]
        )
        more = len(refused) - MAX_NAMED_REFUSALS
        tail = f" and {more} more" if more > 0 else ""
        return f"{REFUSALS_PREFIX}{named}{tail}"

    def _listed_pairs(self) -> list[tuple[str, str]]:
        listing = self.listing
        if listing is None:
            return []
        return [(item.instance_id, item.e2e_pubkey) for item in listing.instances]

    def _listed_verified(self) -> bool:
        return any(pair in self.verified for pair in self._listed_pairs())

    def _listed_cooling(self, exclude: frozenset[str] | set[str] = frozenset()) -> bool:
        """An attested instance the current listing names is cooling down (``cool``) or in
        ``exclude`` (it failed the call)."""
        return any(
            pair in self.verified
            and not self.is_gone(pair[0])
            and (pair[0] in exclude or self.cooling_down(pair[0]))
            for pair in self._listed_pairs()
        )


def decision(body: bytes | None, model: str) -> Mapping[str, Any]:
    """J13's TEE decision over the run's recorded ``models`` answer
    (``model_attestation_decision``; undecided when there is no answer)."""
    if body is None:
        return {"required": None, "chute_id": None, "detail": "no completed models lookup"}
    return ss.model_attestation_decision(body, model)


__all__ = [
    "COOL_DOWN_SECONDS",
    "EVIDENCE_RATE",
    "EVIDENCE_ROUTE_LIMIT",
    "EVIDENCE_WINDOW",
    "FAILED",
    "LISTING_RATE",
    "LISTING_RATE_BILLED",
    "LISTING_ROUTE_LIMIT",
    "LISTING_SHARE_RUNS",
    "LISTING_WINDOW",
    "MAX_CONCURRENT_RUNS",
    "MAX_EVIDENCE_CALLS",
    "MAX_NAMED_REFUSALS",
    "MAX_ROUND_INSTANCES",
    "REFUSALS_PREFIX",
    "RELIST_INTERVAL",
    "UNAVAILABLE",
    "AttestationStop",
    "Choice",
    "Deps",
    "EvidencePacer",
    "ListingPacer",
    "ModelAttestation",
    "decision",
    "load_verifiers",
]
