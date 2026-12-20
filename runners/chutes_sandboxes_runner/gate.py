"""The runner TD's model gate.

One object in the runner TD holds the provider key (from the SL-19 handover; never in
``os.environ``, a file, argv, Harbor config or a trajectory) and forwards only the run's model to
the run's provider. Custody: model keys enter only the verified runner TD.

- **Fixed provider URL**: ``PROVIDER_BASE_URLS`` per provider in this code; the sandbox API
  supplies neither the URL nor the host. The provider's certificate is checked against the CA
  bundle in the runner image (``certifi``'s, read through an explicit SSL context, so no
  environment variable selects another), never against the sandbox API's stack CA. **No
  redirects, no proxies**: a 3xx is a failed attempt and no proxy variable is read
  (``trust_env=False``).
- **One TLS connection per wire attempt**: every ``chat`` or ``models`` attempt opens its own
  client and connection, so the measured egress service witnesses each one (J6(b)).
- **Write before send, per wire attempt**: the exact request bytes are serialized once
  and hashed; the secret scan runs (the provider key and the run credential, exact substrings);
  a ``chat`` attempt reserves against the per-trial caps and the run grant; the request body is
  ``PUT`` to the sandbox API (kind ``model_request``); the ``model_call`` accept is appended;
  then exactly those bytes are sent with ``content=``. On a reply the received bytes are hashed,
  scanned and bounded, ``PUT`` (``model_response``, and ``model_delivered`` when the loopback
  route hands Terminus-2 other bytes), and only then is the outcome appended and the reply
  returned. A reply's reasoning is read from either field providers use (``REASONING_FIELDS``:
  ``reasoning_content`` and Ergo's ``reasoning``); both are kept in the stored bytes as
  received. A timeout or a connection lost before a complete response gives ``outcome_unknown``
  (the reservation is kept; a response is never fabricated). A response that fails the scan or the
  16 MiB bound is **withheld**: not stored, ``withheld`` set, the trial latched (``trial_latch``).
  A step that fails before the send sends nothing, appends a ``trial_latch`` where it can and
  latches the trial (``secret_in_body``, ``body_too_large``, ``budget``, ``store_failed``).
- **The one metadata lookup**: ``lookup_context_window`` sends the fixed ``GET /models``
  without ``Authorization``, records it as ``purpose: "models"`` (run-level, reserved 0/0), stores
  its body, and parses the context window from the stored bytes only
  (``sandbox_session.parse_context_length``). No substitute and no built-in fallback. A 429, 502,
  503, 504, 529 or no answer is resent as a new wire attempt of the same logical call
  (``lookup_models``).
- **Budgets**: the per-trial caps (500 requests / 20M tokens, the spec's
  ``budget.trial``) and the run's grant (``budget.run``) as the run cap, both reserved in memory
  before each ``chat`` attempt; no day ledger (``UsageLedger`` is gone from the TD). A known 429,
  503 or 529 (its body stored) settles to 0 tokens and stays one request; a 502 or 504 and an
  unknown outcome keep their full reservation, as the shared settlement charges them.
- The latch, the trial scope and sealing, the 540 s logical-call deadline, the resend waits and
  the loopback route are the pinned gate's:
  one deadline per logical call (``CALL_DEADLINE``), each 429, 502, 503,
  504 or 529 a ``failed`` outcome with its stored body followed by the next wire attempt of the
  same ``logical_call_id`` while the deadline allows, any other failure latching the trial at
  once. The provider's gateway answers 502 and 504 transiently,
  and Chutes answers 529 when overloaded. The status alone decides: a gateway's HTML 429 page
  (no JSON body) is a 429 like any other. Each chat call's retry wait takes a bounded random
  jitter on top (``jittered``: up to ``RETRY_JITTER`` of the wait, never past ``RETRY_WAIT_CAP``
  and never below the wait, so a ``Retry-After`` still holds), so trials refused together do not
  all come back together. A resend that then completes leaves its logical call completed: the
  trial's ``model_calls`` counts a call failed only when no wire attempt of it completed.
  A trial latched by a 529 that lasted to the deadline (or to the trial's end
  during its wait) keeps that cause (``GateState.latch_cause``), and its result's message names
  it (``GateState.overloaded_cause``).
- **An encrypted call's 429s** (Chutes' invoke route answers three kinds, ``refusal_kind``):
  each attempt's outcome names its kind in ``error_code`` (``upstream_429_nginx_html``,
  ``_api_user_json``, ``_api_instance_json`` or ``_other``; the shared module allows any detail
  code there) and the runner journal says it with the instance, so a pilot reads which limit binds
  from the chain alone; the stored body is the kind's evidence. The edge's per-address page and
  the per-user limit wait and are resent as every 429 is (jittered, within the deadline). An
  instance at capacity is no instance failure: no cool-down and no run-wide hold; the run prefers
  other instances to it for a few seconds (``attest.ModelAttestation.capacity``) and the call
  goes at once to another attested instance that has not answered it so and is free with an
  unused nonce (``has_other``), never at once to one that already did; with none it waits as
  for any 429, after which each may take it again. So a call makes at most one attempt per
  instance between two waits, and its waits (2, 4, 8, 16, then 30 s) and its deadline bound the
  rest. No instance served a capacity answer, so its attempt takes none of the trial's or the
  run's requests (its reservation, tokens and request, is given back; the chain still records
  the attempt, and the shared settlement charges what it charges): a saturated chute never
  spends the trial's request cap, and the call ends at its deadline as "upstream 429 after N"
  (a provider cause, ``provider_overloaded``), never as a budget latch. Every resend is a wire
  attempt of the same logical call, so a call that then completes is no failed call. The
  plaintext path's outcomes keep ``upstream_429``.
- **A Chutes TEE model**: ``e2ee`` is the run's
  ``attest.ModelAttestation``, set before any trial once the TD's own recorded model list marks
  the model TEE and an instance passed I1-I7. Every chat call is then the same plaintext body,
  stored as its request, encrypted to an attested instance under a fresh response key and sent
  non-streaming to ``https://api.chutes.ai/e2e/invoke`` with an unused invocation nonce; the
  reply is decrypted (bounded decompression), checked (I8 and the checks above) and stored as its
  response (``_complete_e2ee``). There is no plaintext path for such a run. ``fetch`` makes the
  attestation calls: each a recorded ``model_call`` of its purpose on a connection of its own,
  keyless except the listing.
- **An instance failure counts like a 529**. On the
  encrypted path an instance failure is an answer with a 5xx status other than the resent 502,
  503, 504 and 529 (``INSTANCE_FAILURE_STATUSES``), or no reply when the call's deadline passed.
  The instance cools down (``attest.ModelAttestation.cool``: out of the run's candidates for
  ``attest.COOL_DOWN_SECONDS`` while another attested instance is listed). A failed answer is
  sent again at once, inside the call's deadline and its ``MAX_PROMPT_RETRIES``, to another
  attested instance (or one a fresh listing gives); with none, the trial latches. A
  trial that latches while its call stands on an instance failure names it in a fixed form
  (``GateState.instance_failure_cause``), beside the 529 forms. An encrypted call without a reply
  is settled ``outcome_unknown`` with the chat call's E2EE form, no blob opened
  (``E2EE_UNOPENED``), as J6 requires of every encrypted call's outcome.
- **Failed instances, seals and resends**:
  - An instance that failed a call is never chosen again for that call, and once a call
    has had an instance failure none of its later wire attempts goes to an instance cooling
    down (``_complete_e2ee``'s per-call ``failed`` set); with no other attested instance the
    trial latches naming the call's last instance failure.
  - A trial sealed while an attempt's request was being stored or its accept appended
    sends nothing more: the attempt is settled ``outcome_unknown`` ("the trial ended before the
    call was sent", in the E2EE form on the encrypted path) before any byte goes out.
  - A trial latched while its call stood on a 429, 502, 503 or 504 names it
    (``GateState.resent_cause``), in the same forms as a 529.
- **Connections ended before a reply**:
  - On the encrypted path a call whose connection ended before any response arrived (before
    its status line and headers were read: closed unanswered, or reset, which includes a reset
    while the request was still being written) is an instance failure too (the
    instance did not answer). The instance cools down, the call is not
    sent again (its outcome is unknown), and the trial latches naming it in the fixed form
    ``"instance failure: the connection ended before a reply"``, which the trial result's message
    carries (``named_cause``) and batch rule ``one_rerun_v2`` re-runs. A response cut after its
    head arrived (a cut 429 included) and a malformed response latch unnamed; a failed
    connect is resent (below).
  - The run-wide hold (``RunHold``): a chat attempt answered 429 or 529 with ``Retry-After``
    holds every trial's next wire attempts until that wait ends (at most ``RETRY_WAIT_CAP``), on
    either path and for either provider; on the encrypted path it is read again once the
    instance is chosen. A call already sent is never cut; no call waits past its own deadline
    (it ends as at that deadline) and a hold adds no attempt to any bound. The runner journal
    names each hold and each wait; no record kind changes. The call path's clock and sleep are
    the event loop's unless the gate is given others (``monotonic``, ``sleep``: a test's
    virtual time).
- **Provider faults are resent, then named**
  (as instance failures count like a
  529: a resend inside the deadline, a cool-down and one re-run). A wire attempt whose request
  could not be sent (``NOT_SENT``: the connect failed, or httpcore saw a write of the request
  fail, so it was never wholly sent and never processed; ``_exchange``'s ``unsent``) is recorded
  ``outcome_unknown`` (nothing was received; ``REQUEST_NOT_SENT`` its error code) without a latch,
  and sent again after the backoff, inside the call's deadline and ``MAX_PROMPT_RETRIES``, on
  either path (non-TEE Chutes models and OpenRouter; and Chutes TEE models, where the failure is at
  Chutes' gateway and says nothing of the chosen instance: no cool-down, no exclusion).
  On the plaintext path
  a 5xx answer other than the resent 502, 503, 504 and 529 (``SERVER_ERROR_STATUSES``) is a
  ``failed`` outcome with its stored body, keeping its reservation as a 502 does, sent again after
  the backoff within the same bounds. A trial that latches while its call stands on one names it
  in a fixed form (``GateState.fault_cause``): ``"the request could not be sent after N"``
  (on the encrypted path also, e.g., ``"...after N; the deadline passed before the send"``) and
  ``"upstream 500 after N"``; batch rule ``one_rerun_v2`` re-runs them. A connection that ended after the whole request was written
  (no reply, a cut or malformed response) is never resent: it may have been delivered.
- **The attestation's cause reaches the result**:
  a latch that carries the attestation's
  note (``model_attestation_unavailable`` or ``_failed``) names the cause it came with
  (``GateState.attestation_cause``: ``AttestationUnavailable``'s reason, with the refusal the
  call stood on), so the trial result's message is the note and that cause, never the note
  alone. A call that found no attested instance once the run's on-demand attestation was
  exhausted (``attest.ModelAttestation.choose``) names it in a fixed form: the run's evidence
  budget spent (``"attestation_budget_exhausted: N evidence requests"``) or the call's deadline
  (``"the call's deadline passed before an instance"``, also when the run's evidence rate puts
  its next evidence request past the deadline); batch rule ``one_rerun_v2`` re-runs them.
- **The QA harness** (shared module revision 5's names):
  - The trial's admission lock covers a call's admission only (the latch, the seal, the model,
    the body's form), never its wire attempts, waits or resends. A ``concurrent`` gate (a QA
    run's run and judge gates) runs a trial's calls at once (a QA item's samples and judge
    calls); an agent's trial gate still runs one call at a time (``_lock``: calls still waiting
    when the trial ends are refused, never forwarded). Every wire attempt is
    refused once its trial has latched (checked before it is written and again right before its
    accept is appended), so no attempt of a trial is written after the trial's latch.
  - ``call_deadline``: the gate's logical-call deadline (``CALL_DEADLINE``, 540 s, for agent runs
    and the judge; a QA run's own calls take the spec's ``set.qa.call_deadline_seconds``, 1,800 s;
    a card-mode trial's gate the spec's ``limits.call_deadline_seconds``, ``trial_mode``).
  - ``rate`` (``RateShare``): the run's share of the stack-wide QA call rate, taken by every wire
    attempt on the Chutes key, resends included, before it is written; a share that cannot come
    before the call's deadline ends the call as a hold that long does.
  - ``key_scan``: before every wire attempt to the run's model every string of the request is
    scanned for the set's key strings; a hit latches the trial ``answer_key_in_prompt`` (the latch first,
    then its ``trial_latch``) and nothing is stored or sent.
  - ``purpose``: ``chat`` (the run's model) or ``judge`` (a QA run's judge, through a gate of its
    own bound to the judge model); ``model_role`` ``judge`` marks the judge gate's ``models`` and
    attestation calls; ``request_digests`` puts ``messages_sha256`` and ``envelope_sha256``
    (``sandbox_session.request_digests`` of the exact bytes) on each chat or judge accept.
- **Billed runs** (``renewal``): a run spec v5 with
  ``billing`` calls Chutes with the signed-in user's own credential. The gate's one key seam is a
  cell every gate of the run shares (``for_trial``, ``judge_gate``): ``set_key`` swaps the key in
  memory for every later wire attempt, and each generation joins the scan's secrets. With
  ``renewal`` set (the run's ``renewal.CredentialRenewal``), a chat or judge attempt answered 401
  asks for a renewal: when the key is newer than the one the attempt carried, the call is sent
  again at once (at most ``MAX_PROMPT_RETRIES`` times), else the trial latches with the note
  ``credential_expired``; an attempt answered 402 latches with the note ``billing_refused`` and is
  never sent again; an instance listing answered 401 lists again once when a newer key came
  (``attest``), and a listing still answered 401 (or 402) names the same notes. The trial
  result's message then opens "the model gate latched: credential_expired" (or
  "billing_refused"), then the cause ("upstream 401 after N"), which no batch re-run rule names.
  The run's first such latch fails the run's later trials fast (``billing_refusal``):
  ``billing_refused`` for the rest of the run, ``credential_expired`` until a newer key
  comes. Without ``billing`` (the program key) a 401 or 402 latches the trial.
- **Provider failures** never count against the model:
  - An instance answered 404, 409 or 410 is out until a later listing names it again, not for the
    rest of the run, and the call that had the answer never sends to it again (``gone_here`` in
    ``_complete_e2ee``, beside the instance failures' ``failed``); a call with no usable instance
    waits for the next listing until its deadline (``attest.ModelAttestation.choose``). Every wire
    attempt is still written before it is sent and settled after.
  - The run's circuit breaker (``ModelHealth``, shared by every trial gate of the run like the
    hold): when ``threshold`` trials of the run latched on a provider cause
    (``GateState.provider_latched``) since the run's last completed call, new trials wait
    (``child.run_trials``) ``BREAKER_HOLD_FIRST``, then one trial goes as a probe; a completed call
    closes the breaker, another provider latch opens it again for twice as long (at most
    ``BREAKER_HOLD_MAX``), and a trial that ends with neither lets the next trial go as the probe.
    A provider latch is counted when it happens (on the run's clock,
    ``ModelHealth.clock``), not after the trial's verifier and teardown. After ``BREAKER_GIVE_UP``
    of the model's unavailability the run stops holding trials until a call completes again (they
    then end not scored, with their cause, and the user may run them again). A trial in flight is
    never held or cut; no record kind changes (the runner journal names each hold).
  - No early resend of a silent encrypted call: it is non-streaming, so a long generation and a
    stall look the same until the call's 540 s deadline (GLM-5.2-TEE's completed calls in a
    measured sample: median 36 s, p95 307 s, p99 485 s, max 503 s).
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import logging
import random
import re
import ssl
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, NoReturn, Protocol
from urllib.parse import urlsplit

import httpx

from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss

# The provider URL is fixed per provider in the runner code.
PROVIDER_BASE_URLS = {
    "chutes": "https://llm.chutes.ai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}
TEMPLATE_ALLOWANCE = 512  # tokens for the chat template
MAX_BODY_BYTES = 16 * 1024 * 1024  # the sandbox API's per-body bound (SL-04 bodies route)
LATCH_MESSAGE = "model gate latched: a sent call failed; nothing more is forwarded this trial"
FINISHED_MESSAGE = "model gate: the trial has ended; nothing more is forwarded for it"
DEADLINE_MESSAGE = "model gate: the call's deadline passed"
TEXT_PART_TYPES = frozenset({"text"})
# The two fields a chat reply's message carries its reasoning in: vLLM's and DeepSeek's ``reasoning_content``, and ``reasoning``
# (Amazon-FMR/Ergo-TEE on Chutes, OpenRouter). Read in this order (``reasoning_of``), as pinned
# LiteLLM reads them for Terminus-2; both are checked (``completion_problem``), kept in the stored
# and delivered bytes as received, and sent back by the function-calling agent under the name the
# provider used (``tool_agent``).
REASONING_FIELDS = ("reasoning_content", "reasoning")
# An upstream refusal before processing is retried until the
# call's deadline, which stays below the pinned client's 600 s loopback timeout. The
# provider gateway's transient 502 and 504 are resent too; only the
# known refusals (ss.KNOWN_REFUSAL_STATUSES, 429, 503 and 529) settle to 0 tokens. 529 is Chutes'
# "overloaded": resent
# like 429 and 503, within the same deadline and waits.
OVERLOADED = 529
RETRY_STATUSES = frozenset({429, 502, 503, 504, OVERLOADED})
# A latch cause a 529 gave (``GateState.overloaded_cause``): it names the refusal's own text,
# "upstream 529" (a chat attempt's, or the instance listing's on the encrypted path).
_OVERLOADED_CAUSE = re.compile(rf"\bupstream {OVERLOADED}\b")
# The other resent refusals (429, 502, 503 and 504), named the same way when one of them gave the
# latch (``GateState.resent_cause``:
# the runner's ``named_cause`` for 429/502/503/504).
RESENT_NAMED_STATUSES = tuple(sorted(RETRY_STATUSES - {OVERLOADED}))
_RESENT_CAUSE = re.compile(
    r"\bupstream (?:" + "|".join(str(status) for status in RESENT_NAMED_STATUSES) + r")\b"
)
# The 429 kinds Chutes' invoke route answers (``refusal_kind``): the edge's per-address limit
# (nginx's HTML page, the ingress llm.chutes.ai shares), chutes-api's per-instance limit (JSON
# ``detail`` "Instance is at maximum capacity, try again later": the instance holds the chute's
# concurrency, or itself answered 429), any other JSON ``detail`` (the per-user limit, a quota),
# and anything else. An encrypted call's 429 outcome names its kind in ``error_code``
# (``upstream_429_<kind>``) and in the runner journal; its body is stored by digest as always.
NGINX_HTML = "nginx_html"
API_USER_JSON = "api_user_json"
API_INSTANCE_JSON = "api_instance_json"
OTHER_429 = "other"
INSTANCE_CAPACITY_DETAIL = "Instance is at maximum capacity"
MAX_CLASSIFIED_BYTES = 64 * 1024  # a 429 body larger than this is ``other``, never parsed
CALL_DEADLINE = 540.0  # seconds from a call's arrival, every attempt and wait included
RETRY_WAIT_CAP = 30.0  # each wait, from Retry-After or the backoff, and each run-wide hold
# A chat call's retry wait takes up to this fraction of itself again at random (``jittered``).
RETRY_JITTER = 0.25
# The answers whose Retry-After holds the whole run's new model calls (``RunHold``): a rate
# limit (the provider's, or the user's OpenRouter key's) and Chutes' "overloaded".
HOLD_STATUSES = frozenset({429, OVERLOADED})
CONNECT_TIMEOUT = 15.0
MODELS_TIMEOUT = 30.0  # the metadata lookup's whole exchange
# An end-to-end encrypted call: the invoke answers sent again at once, to a
# nonce of a fresh listing or to another instance (403: the nonce refused; 404, 409 or 410: the
# instance gone or draining), at most this many times per logical call; then the trial latches as
# having no usable attested instance (a call with no usable instance waits for
# the next listing until its deadline: ``attest.ModelAttestation.choose``).
MAX_PROMPT_RETRIES = 6
# The invoke answers that take the instance out until a later listing names it again (404 or
# 410, the instance gone; never again for the call that had the answer), and 409, which a later
# chutes-api revision answers for an instance not ready or draining ("discover a fresh E2E
# target"; not in upstream 3b5609f4) should api.chutes.ai ever serve it: the resend goes at
# once to another instance or a fresh listing.
INSTANCE_GONE_STATUSES = frozenset({404, 409, 410})
# An instance failure on the encrypted path:
# every 5xx answer but the resent 502, 503, 504 and 529, which keep their own handling. Chutes'
# invoke route relays an instance's own status ("Instance returned status <S>") and answers 500
# when the relay itself failed; the instance cools down and the call goes at once to another
# attested instance. The plaintext path has no instance to choose: a 5xx there is no
# instance failure.
INSTANCE_FAILURE_STATUSES = frozenset(range(500, 600)) - RETRY_STATUSES
# The fixed word that opens the latch cause of a call that stood on an instance failure
# (``GateState.instance_failure_cause``), e.g. "instance failure: upstream 500 after 1; no other
# attested instance" or "instance failure: no reply by the call's deadline".
INSTANCE_FAILURE = "instance failure"
NO_REPLY = "no reply by the call's deadline"
# An encrypted call whose connection ended before any response arrived, that is before the
# response's status line and headers were read:
# the instance did not answer, an instance failure as no reply by the
# deadline is. ``_exchange`` decides it (``_NoResponse.before_reply``): the far
# end closed the connection without sending a response (httpcore's ``RemoteProtocolError``
# "Server disconnected without sending a response", ``NOT_ANSWERED``), or reset it while the
# response was awaited (``ReadError``). A reset while the request is still being written counts
# too when httpcore does not see the write fail (it reads on and reports the read); one it sees is
# ``NOT_SENT``, as is a connection that could not be made. Not named: a
# response whose head arrived and whose body was cut (a cut 429 included), and a
# malformed response.
CONNECTION_ENDED = "the connection ended before a reply"
NOT_ANSWERED = "Server disconnected without sending a response"
# A wire attempt whose request could not be sent: the connect failed
# (httpx ``ConnectError``/``ConnectTimeout``: refused, unreachable, the TLS handshake), or a write
# of the request did as httpcore saw it (its ``send_request_headers``/``send_request_body`` trace
# event ``failed``, e.g. on a connection already closed, or a ``WriteError`` or ``WriteTimeout``
# raised as such), and no response head was read. The request was never wholly sent, so it was not
# processed and sending it again never duplicates a delivered one. A write the event loop accepts
# after the far end reset (usual on loopback) is not seen as failed: httpcore reads on and that end
# is ``CONNECTION_ENDED``, never resent. The outcome is ``outcome_unknown`` (nothing was received),
# with this error code.
NOT_SENT = "the request could not be sent"
REQUEST_NOT_SENT = "request_not_sent"
_NOT_SENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.WriteError, httpx.WriteTimeout)
_SEND_FAILED = ("send_request_headers.failed", "send_request_body.failed")
# The plaintext path's server errors: a 5xx other than the resent 502, 503, 504 and 529,
# from the provider's gateway (Chutes, OpenRouter); on the encrypted path the same statuses are
# instance failures (``INSTANCE_FAILURE_STATUSES``).
SERVER_ERROR_STATUSES = INSTANCE_FAILURE_STATUSES
# A plaintext latch cause that names one of them, or a request that could not be sent
# (``GateState.fault_cause``): "upstream 500 after 3", "the request could not be sent after 7",
# or either with "; the trial ended during the retry wait".
# On the encrypted path a request not sent stands as on the plaintext path, and its
# latch may say why the next attempt was not sent ("; the deadline passed before the send", an
# attestation reason).
_FAULT_CAUSE = re.compile(
    r"upstream (?P<status>5[0-9][0-9])(?: after [1-9][0-9]*|; the trial ended during the retry wait)"
    rf"|{NOT_SENT}(?: after [1-9][0-9]*(?:; .+)?|; the trial ended during the retry wait)"
)
_INSTANCE_FAILURE_CAUSE = re.compile(rf"{INSTANCE_FAILURE}: ")
# Provider failures the result names, so that the
# class table (batch_rules.not_scored_cause) and the circuit breaker (``GateState.provider_latched``)
# see them (``GateState.provider_cause``). The reply faults the gate saw: a response cut after its status line and headers arrived,
# "reply cut after headers (<exception class>)"; one that is not HTTP, "malformed reply (<exception
# class>)"; any other end without a complete reply (the connection's own timeout), "no complete
# reply (<exception class>)". A 200 whose body is not a usable completion keeps its "upstream 200:
# <problem>" form, named too (a malformed reply).
REPLY_CUT = "reply cut after headers"
MALFORMED_REPLY = "malformed reply"
NO_COMPLETE_REPLY = "no complete reply"
# A trial sealed while its encrypted call waited for an instance (``attest.ModelAttestation.choose``):
# with the note ``model_attestation_unavailable``, after the refusal the call stood on.
INSTANCE_WAIT_ENDED = "the trial ended while the call waited {seconds} s for an instance"
_PROVIDER_CAUSE = re.compile(
    rf"{NO_REPLY}"
    rf"|(?:{REPLY_CUT}|{MALFORMED_REPLY}|{NO_COMPLETE_REPLY}) \([A-Za-z_][A-Za-z0-9_]*\)"
    r"|upstream 200: .+"
    r"|upstream (?:403: the invocation nonce was refused|(?:404|409|410): the instance is gone)"
    r" after [1-9][0-9]*(?:; the deadline passed before the send)?"
)
# The model's own refusals and replies the gate names: a 4xx the provider answered
# for the request (e.g. a context too long), and a reply withheld for a secret in it or its size.
# Named so the class table can tell them from a bare latch, which is a provider's fault; scored.
REPLY_WITHHELD = "the reply was withheld"
# Shared module revision 6 (batch_rules ``RECORD_NOT_APPENDED``, ``DEADLINE_PASSED``): the
# platform's own failures the trial's message names, not scored and re-run as platform causes: a
# model_call record the runner could not append ("accept not appended (<code>)", "outcome not
# appended (<code>)"), and a first wire attempt whose run hold or QA rate turn fell past the call's
# deadline (``DEADLINE_MESSAGE``; an agent trial's gate latches on it, a QA trial's message is
# the text).
_PLATFORM_CAUSE = re.compile(r"(?:accept|outcome) not appended \([^()]*\)")
_REFUSAL_CAUSE = re.compile(r"upstream 4[0-9][0-9](?: after [1-9][0-9]* attempts)?")
_WITHHELD_CAUSES = ("secret_in_body", "body_too_large")
# ``attest.ModelAttestation.choose``'s reason when a call resent after an instance failure finds
# only attested instances that are cooling down (``others_only``).
NO_OTHER_INSTANCE = "no other attested instance"
# ``choose``'s reasons when the run's on-demand attestation is exhausted before the call has an
# attested instance: the call's deadline (it passed, or the run's evidence rate puts the
# next evidence request past it), and the run's evidence budget, named as
# "attestation_budget_exhausted: N evidence requests". The trial latches
# ``model_attestation_unavailable`` with the reason as its cause (re-runnable by ``one_rerun_v2``).
DEADLINE_BEFORE_INSTANCE = "the call's deadline passed before an instance"
UNAVAILABLE_NOTE = "model_attestation_unavailable"
# A billed run's named latches. 401: the user's credential expired or was
# revoked and no renewal came (the user signs in again); 402: Chutes refused to bill the user's
# account (no balance or quota). Neither is re-run by a batch rule.
CREDENTIAL_EXPIRED = "credential_expired"
BILLING_REFUSED = "billing_refused"
BILLING_STATUSES = {401: CREDENTIAL_EXPIRED, 402: BILLING_REFUSED}
_LISTING_BILLING = re.compile(r"the instance listing could not be refreshed: upstream (401|402)\b")
ATTESTATION_BUDGET_EXHAUSTED = "attestation_budget_exhausted"
# The cause of an attempt accepted but not sent because the trial was sealed meanwhile,
# the same words as the encrypted path's seal during ``choose``.
SEALED_BEFORE_SEND = "the trial ended before the call was sent"
# An attestation call's wire attempts after 429, 502, 503, 504, 529 or no answer
# (``fetch_retrying``).
MAX_FETCH_ATTEMPTS = 5
# The models lookup's resends (``lookup_models``): as an attestation call's, at most
# MAX_FETCH_ATTEMPTS wire attempts within this many seconds.
LOOKUP_RETRY_SECONDS = 120.0
INVOKE_HEADERS = {
    "Content-Type": "application/octet-stream",
    "Accept": "application/octet-stream",
    "Accept-Encoding": "identity",
    "X-E2E-Stream": "false",
    "X-E2E-Path": ss.E2EE_PATH,
}
# The chat form of an encrypted call's outcome when no 200 answer's blob was opened.
E2EE_UNOPENED = {
    "aead": None,
    "ciphertext_sha256": None,
    "ciphertext_bytes": None,
    "response_model": None,
}
LOG = logging.getLogger("chutes_sandboxes_runner.gate")
# The purposes a gate's own calls take (the run's model, a QA run's judge), and the
# key scan's refusal (the trial's detail code and its latch reason, ``ss.ANSWER_KEY_IN_PROMPT``).
GATE_PURPOSES = ("chat", ss.JUDGE_PURPOSE)
KEY_IN_PROMPT_MESSAGE = "model gate: a key string is in the request; nothing is sent"


class RateShare:
    """The run's share of the stack-wide QA call rate (the spec's
    ``qa.calls_per_minute``): at most ``per_minute`` wire attempts in any 60 s, one every
    ``60 / per_minute`` s with no burst, taken by each wire attempt on the Chutes key (the run's
    chat calls and a Chutes judge's, resends included) before it is written. ``reserve`` hands out
    the next start time; a call whose start would come at or after its deadline takes none.
    ``qa_run.RateBucket`` stays the outer bound on logical calls."""

    def __init__(self, per_minute: int) -> None:
        if not isinstance(per_minute, int) or isinstance(per_minute, bool) or per_minute < 1:
            raise ValueError("a rate share is at least 1 call a minute")
        self.per_minute = per_minute
        self.interval = 60.0 / per_minute
        self.next_at: float | None = None
        self.taken = 0

    def reserve(self, now: float, deadline: float, not_before: float = 0.0) -> float | None:
        """Seconds until this attempt's turn (0: now), its turn taken; None, and nothing taken,
        when the turn would come at or after ``deadline``. ``not_before``: the run's hold's end
        (a turn never falls inside a hold)."""
        start = max(now, not_before) if self.next_at is None else max(now, not_before, self.next_at)
        if start >= deadline:
            return None
        self.next_at = start + self.interval
        self.taken += 1
        return start - now


@dataclass(frozen=True)
class Budget:
    requests: int
    tokens: int


# Runaway guards only; the run cap is the spec's grant, at
# most RUN_BUDGET.
TRIAL_BUDGET = Budget(500, 20_000_000)
RUN_BUDGET = Budget(20_000, 400_000_000)


_LOGICAL_ID = re.compile(r"l-[0-9a-f]{12}")


def _logical_id(given: str | None) -> str:
    """A logical call id: ``given`` (``l-`` and 12 hex digits), or a fresh one."""
    if given is None:
        return "l-" + uuid.uuid4().hex[:12]
    if not isinstance(given, str) or _LOGICAL_ID.fullmatch(given) is None:
        raise ValueError("a logical call id is l- and 12 lowercase hex digits")
    return given


def provider_url(provider: str, path: str) -> str:
    return PROVIDER_BASE_URLS[provider] + path


def models_request(provider: str) -> bytes:
    """The canonical request the ``models`` lookup hashes and stores: method and
    path, no transport headers, no body."""
    path = urlsplit(provider_url(provider, "/models")).path
    return ss.canonical({"method": "GET", "path": path})


class BodyStore(Protocol):
    """The sandbox API's ``PUT /internal/v1/runs/{run_id}/bodies/{kind}/{sha256}`` (201 new,
    200 existing);
    raises on any other outcome."""

    async def put(self, kind: str, data: bytes) -> None: ...


class GateRefused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class _KeyCell:
    """The run's provider key, shared by every gate of the run: ``generation`` counts the
    swaps, so an attempt answered 401 knows whether a newer key came since it was sent.
    ``refused``: the run's first billing latch (``credential_expired`` or ``billing_refused``),
    which fails the run's later trials fast (``ModelGate.billing_refusal``), with the key
    generation it was refused at."""

    __slots__ = ("generation", "refused", "refused_at", "value")

    def __init__(self, value: str) -> None:
        self.value = value
        self.generation = 0
        self.refused: str | None = None
        self.refused_at = 0

    def __repr__(self) -> str:
        return f"_KeyCell(generation={self.generation})"


class AttestationUnavailable(Exception):
    """No attested instance can take a call of a Chutes TEE model: the trial
    latches ``model_provider_error`` with ``note`` (``model_attestation_unavailable``, or
    ``model_attestation_failed`` when every candidate was refused) and nothing is sent."""

    def __init__(self, reason: str, note: str = "model_attestation_unavailable") -> None:
        super().__init__(reason)
        self.reason = reason
        self.note = note


class _NoResponse(Exception):
    """A wire attempt with no complete response (a timeout or a connection lost). ``cause`` is
    the exception's class name; ``unsent`` is True when the request could not be sent
    (``NOT_SENT``: the connect or a write of it failed before any response head); ``before_reply``
    is True when the request was sent and the connection ended before any response arrived
    (``CONNECTION_ENDED``: no status line and headers were read, and the far end closed the
    connection unanswered or reset it). Both are False for every other end."""

    def __init__(
        self, cause: str, before_reply: bool = False, unsent: bool = False, head: bool = False
    ) -> None:
        super().__init__(cause)
        self.cause = cause
        self.before_reply = before_reply
        self.unsent = unsent
        # The response's status line and headers had arrived (a reply cut after them).
        self.head = head

    @property
    def fault(self) -> str:
        """The fixed name of an end without a complete reply: "reply cut
        after headers (<class>)" when the head had arrived, "malformed reply (<class>)" for a
        response that is not HTTP (httpx's ``RemoteProtocolError`` before any head, the far end
        not having merely closed or reset the connection unanswered), else "no complete reply
        (<class>)" (the connection's own timeout, or on the plaintext path a connection ended
        before any reply, which the encrypted path names an instance failure)."""
        if self.head:
            return f"{REPLY_CUT} ({self.cause})"
        if self.cause == "RemoteProtocolError" and not self.before_reply:
            return f"{MALFORMED_REPLY} ({self.cause})"
        return f"{NO_COMPLETE_REPLY} ({self.cause})"


@dataclass
class _Reply:
    status: int
    body: bytes
    too_large: bool
    peer_spki_sha256: str | None
    retry_after: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass
class Fetched:
    """One recorded attestation call's wire attempt (``ModelGate.fetch``). ``call_id`` is None
    when nothing was sent (a refused request, a store or append failure: ``error`` says which);
    ``status`` None when no complete answer arrived; ``body`` the answer as received; ``stored``
    the body stored as the purpose's kind (a collateral call's canonical body), None when none
    was stored; ``answered_at`` the TD's clock when the answer arrived. ``deferred`` holds a
    completed call's outcome fields until ``ModelGate.append_deferred`` appends them (an
    evidence call's outcome carries the verdicts made after it)."""

    purpose: str
    url: str
    request: bytes
    logical_call_id: str
    wire_attempt: int
    call_id: str | None = None
    status: int | None = None
    body: bytes | None = None
    stored: bytes | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    retry_after: str | None = None
    error: str | None = None
    answered_at: datetime | None = None
    deferred: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.stored is not None and self.error is None


@dataclass
class RunUsage:
    """The run's in-memory reservations, shared by every trial state of the run (the grant)."""

    requests: int = 0
    tokens: int = 0


@dataclass
class RunHold:
    """The run-wide hold of new model calls.
    A chat attempt answered 429 or 529 with a
    ``Retry-After`` that names a wait holds every trial's next wire attempts until that wait ends
    (``run_hold_seconds``: at most ``RETRY_WAIT_CAP``, as every wait); a later answer only moves
    the end later. Every trial gate of the run (``ModelGate.for_trial``) shares the one hold. A
    call already sent is never cut, and no call waits past its own deadline
    (``ModelGate._await_hold``). ``until`` is on the event loop's clock; ``cause`` names the answer
    ("upstream 429")."""

    until: float = 0.0
    cause: str | None = None

    def extend(self, until: float, cause: str) -> bool:
        """Hold until ``until`` when that is later than the current end; True when it moved."""
        if until <= self.until:
            return False
        self.until, self.cause = until, cause
        return True


@dataclass
class BodyTally:
    """The bodies this TD stored, for the manifest's ``bodies {count, bytes}``: one per
    ``(kind, sha256)`` reference."""

    count: int = 0
    bytes: int = 0
    seen: set[tuple[str, str]] = field(default_factory=set)

    def add(self, kind: str, data: bytes) -> None:
        key = (kind, rec.sha256_hex(data))
        if key not in self.seen:
            self.seen.add(key)
            self.count += 1
            self.bytes += len(data)

    def summary(self) -> dict[str, int]:
        return {"count": self.count, "bytes": self.bytes}


@dataclass(eq=False)  # each call's own mark: removed by identity, never by an equal one
class InstanceWait:
    """An encrypted call of a trial choosing an instance (``attest.ModelAttestation.choose``):
    the refusal the call stood on and its wire attempt, and ``began``, the
    gate's clock (``clock``) when the call first waited for an instance (``choose`` calls ``start``
    before its first wait); None while it has not waited (an instant pick, a look behind
    the run's lock or in a network call), and a seal then latches as for any open call."""

    refusal: str
    wire: int
    clock: Callable[[], float]
    began: float | None = None

    def start(self) -> None:
        """The call waits for an instance from now (the first wait only)."""
        if self.began is None:
            self.began = self.clock()


@dataclass
class GateState:
    """One trial's gate state. ``start_trial`` replaces it; a call keeps the state it reserved
    in, so its settlement or failure never reaches another trial."""

    trial_id: str | None = None
    attempt: int = 1
    trial_requests: int = 0
    trial_tokens: int = 0
    latched: bool = False
    latch_detail: str | None = None
    # A fixed word for the trial result's message when the latch is the model attestation's:
    # ``model_attestation_failed`` or ``model_attestation_unavailable`` (the
    # trial latches ``model_provider_error`` with the attestation cause as its detail).
    latch_note: str | None = None
    # The first latch's cause, as the runner journal line gives it (e.g. "upstream 529 after 9").
    latch_cause: str | None = None
    # The cause of the latch that gave ``latch_note`` (``attestation_cause``).
    latch_note_cause: str | None = None
    # When that note is ``model_attestation_unavailable`` on the encrypted path: the refused
    # instances the current listing then named (``attest.ModelAttestation.listed_refusals``), for
    # a detail of their own in the trial result (``results.ClaimInputs.gate_refusals``),
    # or None.
    latch_refusals: str | None = None
    run: RunUsage = field(default_factory=RunUsage)
    # Upstream sends of this trial without an outcome yet, and a refused call's retry wait.
    sends: set[asyncio.Future[Any]] = field(default_factory=set)
    # The refusal a call of this trial is waiting to retry, e.g. "upstream 429": the
    # latest of ``retry_waits``, one entry per call in a retry wait (a QA trial's calls
    # wait at once; one call's end of its wait leaves the others').
    retrying: str | None = None
    retry_waits: list[str] = field(default_factory=list)
    # Set when the trial is finalized: nothing more is forwarded or settled for it.
    sealed: bool = False
    # A sent call of this trial still without its outcome (it latches at the seal).
    open_calls: int = 0
    # A call's first attempt waiting out the run's hold (``RunHold``): nothing of it is written, so
    # the seal stops the wait and latches nothing.
    holds: set[asyncio.Future[Any]] = field(default_factory=set)
    # The run's breaker is told of the trial's provider latch when it
    # happens (``ModelGate._latch`` calls ``on_provider_latch`` once, as ``provider_latched`` turns
    # True; it answers whether the breaker counted it), not at the trial's end, after its verifier
    # and teardown; ``breaker_counted`` then keeps the trial's end from counting it again.
    on_provider_latch: Callable[[], bool] | None = field(default=None, repr=False, compare=False)
    breaker_counted: bool = False
    # The encrypted calls of this trial choosing an instance
    # (``attest.ModelAttestation.choose``, which may wait until the call's deadline). A seal while
    # one of them waits names the wait (``ModelGate._seal``: only once it has waited).
    instance_waits: list[InstanceWait] = field(default_factory=list)
    # The attested instance that answered this trial's latest encrypted call, which its next call
    # prefers (``attest.ModelAttestation._pick``); None before the first answer.
    last_instance: str | None = None

    @property
    def overloaded_cause(self) -> str | None:
        """The latch's cause when Chutes' 529 caused it, for the trial result's message: a call
        still answered 529 when its deadline left no room for another attempt ("upstream 529
        after N", also with "; the deadline passed before the send" or an attestation reason
        when the encrypted path's deadline passed while it stood on the 529), the trial ended
        while such a call waited to be resent ("upstream 529; the trial ended during the retry
        wait"), or the encrypted path's instance listing still answered 529 at its bound ("the
        instance listing could not be refreshed: upstream 529"). None for any other latch, or
        none."""
        cause = self.latch_cause
        if self.latched and cause is not None and _OVERLOADED_CAUSE.search(cause):
            return cause
        return None

    @property
    def instance_failure_cause(self) -> str | None:
        """The latch's cause when the call stood on an instance failure: it opens
        with "instance failure: ", then "no reply by the call's deadline", "the connection ended
        before a reply", or the instance's answer and the attempts ("upstream 500 after N")
        with why it was not sent again ("; the deadline passed before the send", "; no other
        attested instance" or an attestation reason). (A request that could not be sent is not
        an instance failure: ``fault_cause``.) The cause is returned whatever the latch's
        attestation note: when the note is ``model_attestation_failed`` (an instance refused while
        the call stood on an instance failure) the trial result's message opens with that
        note, which marks it an attestation failure, then this cause. None for a latch whose
        cause does not open with "instance failure: ", or none."""
        cause = self.latch_cause
        if self.latched and cause is not None and _INSTANCE_FAILURE_CAUSE.match(cause):
            return cause
        return None

    @property
    def resent_cause(self) -> str | None:
        """The latch's cause when a 429, 502, 503 or 504 gave it (the 529 forms of
        ``overloaded_cause`` with another status): a call still answered so when its deadline
        left no room for another attempt ("upstream 503 after N", also with "; the deadline
        passed before the send" or an attestation reason on the encrypted path), the trial ended
        while such a call waited to be resent ("upstream 503; the trial ended during the retry
        wait"), or the encrypted path's instance listing still answered so at its bound ("the
        instance listing could not be refreshed: upstream 503"). None for any other latch, or
        none."""
        cause = self.latch_cause
        if self.latched and cause is not None and _RESENT_CAUSE.search(cause):
            return cause
        return None

    @property
    def fault_cause(self) -> str | None:
        """The latch's cause when a call stood on a provider fault the gate resends:
        on the plaintext path a 5xx other than 502, 503, 504 and 529
        (``SERVER_ERROR_STATUSES``; "upstream 500 after N"), and on either path a request that
        could not be sent ("the request could not be sent after N", on the encrypted path also
        with why the next attempt was not sent, e.g. "; the deadline passed before the send"),
        each also with "; the trial ended during the retry wait". None for any other latch, or
        none."""
        cause = self.latch_cause
        if not self.latched or cause is None:
            return None
        found = _FAULT_CAUSE.fullmatch(cause)
        if found is None:
            return None
        status = found["status"]
        return cause if status is None or int(status) in SERVER_ERROR_STATUSES else None

    @property
    def attestation_cause(self) -> str | None:
        """The cause of the latch that gave the attestation note (``latch_note``, which
        found the note's cause dropped from the trial result): ``AttestationUnavailable``'s reason
        as the gate latched it (with the refusal the call stood on, ``_standing``), e.g.
        "attestation_budget_exhausted: 24 evidence requests", "the call's deadline passed before
        an instance" or "the instance listing could not be refreshed: refused (...)", or another
        attestation latch's cause ("upstream 400", "the reply does not decrypt (...)"). None for a
        latch without the note, or none."""
        return self.latch_note_cause if self.latched and self.latch_note is not None else None

    @property
    def named_cause(self) -> str | None:
        """The cause the trial result's message names (``results.ClaimInputs.gate_cause``): a
        529's (``overloaded_cause``), an instance failure's (``instance_failure_cause``), another
        resent refusal's (``resent_cause``), a plaintext provider fault's (``fault_cause``) or the
        attestation note's (``attestation_cause``), in that order, so a cause that names
        a 529 or opens "instance failure: " keeps that name; None for any other latch. The
        attestation note, when there is one, comes first in the message (a
        ``model_attestation_failed`` opening stays an attestation failure)."""
        return (
            self.overloaded_cause
            or self.instance_failure_cause
            or self.resent_cause
            or self.fault_cause
            or self.attestation_cause
            or self.provider_cause
            or self.platform_cause
            or self.refusal_cause
        )

    @property
    def platform_cause(self) -> str | None:
        """The latch's cause, without an attestation note, when it is the platform's own
        (shared module revision 6): a model_call record the runner could not append ("accept not
        appended (<code>)", "outcome not appended (<code>)") or a first wire attempt whose run hold
        or QA rate turn fell past the call's deadline (``DEADLINE_MESSAGE``). The batch rules read
        both as ``platform_fault`` (not scored, re-run); the breaker never counts them. None
        otherwise."""
        cause = self.latch_cause
        if (
            not self.latched
            or cause is None
            or self.latch_note is not None
            or self.latch_detail != "model_provider_error"
        ):
            return None
        return cause if cause == DEADLINE_MESSAGE or _PLATFORM_CAUSE.fullmatch(cause) else None

    @property
    def refusal_cause(self) -> str | None:
        """The latch's cause, without an attestation note, when it is the model's own: a 4xx
        refusal of the request ("upstream 400", "upstream 400 after 3 attempts"), or "the reply
        was withheld (secret_in_body)" / "(body_too_large)" for a reply the gate withheld. Named so
        a bare latch is only a provider's fault; the class table scores these. None otherwise."""
        cause = self.latch_cause
        if (
            not self.latched
            or cause is None
            or self.latch_note is not None
            or self.latch_detail != "model_provider_error"
        ):
            return None
        if cause in _WITHHELD_CAUSES:
            return f"{REPLY_WITHHELD} ({cause})"
        return cause if _REFUSAL_CAUSE.fullmatch(cause) else None

    @property
    def provider_cause(self) -> str | None:
        """The latch's cause, without an attestation note, when it is one of the provider failures
        the gate names (``_PROVIDER_CAUSE``): the plaintext path's "no
        reply by the call's deadline", "no complete reply (<exception class>)" on either path, and
        an encrypted call's deadline passing while it stood on a refused nonce (403) or an instance
        gone (404, 409, 410), e.g. "upstream 404: the instance is gone after 2". None otherwise."""
        cause = self.latch_cause
        if not self.latched or cause is None or self.latch_note is not None:
            return None
        return cause if _PROVIDER_CAUSE.fullmatch(cause) else None

    @property
    def provider_latched(self) -> bool:
        """The trial latched on a provider cause (``ModelHealth``): a
        ``model_provider_error`` latch with the attestation note ``model_attestation_unavailable``
        or a named cause (``named_cause``: a 529, an instance failure, a resent refusal, a provider
        fault). Not a billing latch (``credential_expired``, ``billing_refused``: the account's),
        not ``model_attestation_failed`` (a stop), not a latch the runner does not name (the trial
        ended before a reply, a withheld or unusable reply), not the platform's own failure
        (``platform_cause``, shared module revision 6)."""
        if not self.latched or self.latch_detail != "model_provider_error":
            return False
        if self.latch_note in (CREDENTIAL_EXPIRED, BILLING_REFUSED, "model_attestation_failed"):
            return False
        if self.latch_note == UNAVAILABLE_NOTE:
            return True
        return (
            self.named_cause is not None
            and self.refusal_cause is None
            and self.platform_cause is None
        )

    @property
    def run_requests(self) -> int:
        return self.run.requests

    @property
    def run_tokens(self) -> int:
        return self.run.tokens


def _loop_time() -> float:
    return asyncio.get_running_loop().time()


def _default_ssl() -> ssl.SSLContext:
    import certifi

    return ssl.create_default_context(cafile=certifi.where())


def _peer_spki(response: httpx.Response) -> str | None:
    """sha256 of the provider's leaf SubjectPublicKeyInfo (DER), when the attempt ran over TLS."""
    stream = response.extensions.get("network_stream")
    ssl_object = stream.get_extra_info("ssl_object") if stream is not None else None
    if ssl_object is None:
        return None
    der = ssl_object.getpeercert(binary_form=True)
    if not der:
        return None
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    key = x509.load_der_x509_certificate(der).public_key()
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return rec.sha256_hex(spki)


def usage_of(data: Any) -> dict[str, int] | None:
    """The outcome's ``usage``: the three counts when each is a non-negative integer, else null
    (the budget then charges the reservation)."""
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return None
    out = {}
    for name in ss.USAGE_KEYS:
        value = usage.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        out[name] = value
    return out


# The run's circuit breaker (module docstring; ``ModelHealth``): the first hold
# of new trials, its most after doubling, how often a held trial looks again, and how long the model
# may stay unavailable (from the breaker's first opening without a completed call since) before the
# run stops holding trials. A sweep run's wall is hours; an hour of holding is long beside a
# provider's outage (a burst of provider failures can last minutes) and short beside the run's
# 86,400 s bound.
BREAKER_HOLD_FIRST = 60.0
BREAKER_HOLD_MAX = 600.0
BREAKER_POLL = 5.0
BREAKER_GIVE_UP = 3600.0


class ModelHealth:
    """The run's circuit breaker (module docstring). ``closed``: new trials
    start. ``open``: they wait until ``until``. ``half_open``: one trial went as a probe; the rest
    wait until a completed call closes the breaker, a provider latch opens it again, or a trial
    ends with neither and the next trial goes as the probe (a probe
    that never reached the model, such as a sandbox start failure, does not close it). Times are
    the caller's seconds (``child.run_trials``: the run's clock, which it also sets as ``clock``
    so the gate counts a provider latch when it happens)."""

    def __init__(self, threshold: int = 2) -> None:
        self.threshold = max(1, threshold)
        self.failures = 0  # trials latched on a provider cause since the last completed call
        self.state = "closed"
        self.until = 0.0
        self.hold = BREAKER_HOLD_FIRST
        self.first_opened: float | None = None
        self.gave_up = False
        self.opened = 0  # how often it opened (the journal's count)
        # The run's clock (``child.run_trials``); None: a provider latch is counted at the trial's
        # end (``ModelGate._count_provider_latch``).
        self.clock: Callable[[], float] | None = None

    def __repr__(self) -> str:
        return f"ModelHealth(state={self.state!r}, failures={self.failures})"

    def success(self) -> None:
        """A call of the run's model completed: the model answers; new trials go again."""
        if self.state != "closed":
            LOG.warning("model health: a call completed; new trials start again")
        self.failures = 0
        self.state = "closed"
        self.hold = BREAKER_HOLD_FIRST
        self.first_opened = None
        self.gave_up = False  # the model is back: a later outage is held again

    def trial_ended(self, provider: bool, now: float) -> None:
        """A trial of the run latched on a provider cause (``provider``,
        ``GateState.provider_latched``: counted when the latch happens, or at the trial's end),
        or ended without one (``provider`` False)."""
        if self.gave_up:
            return
        if not provider:
            if self.state == "half_open":
                # The probe (or a trial in flight) ended with neither a provider latch nor a
                # completed call (which closes the breaker, ``success``): no sign either way, so
                # the next trial goes as the probe.
                LOG.warning(
                    "model health: a trial ended without a provider failure or a completed call;"
                    " the next trial goes as the probe"
                )
                self.state = "open"
                self.until = now
            return
        self.failures += 1
        if self.state == "half_open":
            self._open(now, min(self.hold * 2, BREAKER_HOLD_MAX))
        elif self.state == "closed" and self.failures >= self.threshold:
            self._open(now, self.hold)

    def _open(self, now: float, hold: float) -> None:
        if self.first_opened is None:
            self.first_opened = now
        if now - self.first_opened >= BREAKER_GIVE_UP:
            self.gave_up = True
            self.state = "closed"
            LOG.warning(
                "model health: the model has been unavailable for %.0f s; new trials are no longer"
                " held",
                now - self.first_opened,
            )
            return
        self.state = "open"
        self.hold = hold
        self.until = now + hold
        self.opened += 1
        LOG.warning(
            "model health: %d trials latched on a provider failure since the run's last completed"
            " call; new trials wait %.0f s",
            self.failures,
            hold,
        )

    def wait(self, now: float) -> float:
        """Seconds a new trial waits before it looks again (0: it starts now). The first look after
        an open hold ends takes the probe."""
        if self.state == "closed":
            return 0.0
        if self.state == "open":
            if now < self.until:
                return self.until - now
            self.state = "half_open"
            LOG.warning("model health: one trial starts as a probe")
            return 0.0
        return BREAKER_POLL


class ModelGate:
    """The run's gate; ``for_trial`` gives each concurrent trial its own state and lock on the
    shared key, provider connection rule, records, body store and grant."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        key: str,
        recorder: rec.Recorder,
        store: BodyStore,
        grant: Budget,
        trial_cap: Budget = TRIAL_BUDGET,
        secrets: Sequence[str] = (),
        max_output_tokens: int,
        transport: httpx.AsyncBaseTransport | Callable[[], httpx.AsyncBaseTransport] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        wall: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[Any]] | None = None,
        purpose: str = "chat",
        call_deadline: float | None = None,
        rate: RateShare | None = None,
        key_scan: Sequence[str] | None = None,
        request_digests: bool = False,
        model_role: str | None = None,
        concurrent: bool = False,
        jitter: Callable[[], float] | None = None,
    ) -> None:
        if provider not in PROVIDER_BASE_URLS:
            raise ValueError(f"no fixed URL for provider {provider!r}")
        if purpose not in GATE_PURPOSES:
            raise ValueError(f"a gate's calls are {' or '.join(GATE_PURPOSES)}")
        if model_role is not None and model_role not in ss.MODEL_ROLES:
            raise ValueError("model_role is run or judge")
        if call_deadline is not None and not call_deadline > 0:
            raise ValueError("a call deadline is positive")
        if grant.requests > RUN_BUDGET.requests or grant.tokens > RUN_BUDGET.tokens:
            raise ValueError("the grant exceeds the per-run cap")
        self.provider = provider
        self.model = model
        # The one key seam: a cell every gate of the run shares (``set_key``).
        self._keys = _KeyCell(key)
        # The run's judge gates with a key cell of their own (a judge on the other
        # provider, ``judge_gate``), shared by every gate of the run: ``billing_refusal`` reads
        # their cells too.
        self._judges: list[ModelGate] = []
        # A billed run's credential chain (``renewal.CredentialRenewal``), or None (the program key
        # or an OpenRouter key: a 401 or 402 latches the trial).
        self.renewal: Any = None
        self.recorder = recorder
        self.store = store
        self.grant = grant
        self.trial_cap = trial_cap
        # The exact substrings the scan looks for: the key, the credential.
        self._secrets = [s.encode() for s in (key, *secrets) if s]
        self.max_output_tokens = int(max_output_tokens)
        self._transport = transport
        self._ssl = ssl_context
        self.bodies = BodyTally()
        self.state = GateState()
        self._lock = asyncio.Lock()
        self._server_task: asyncio.Task | None = None
        self.url: str | None = None
        self._origin: str | None = None  # the loopback server's origin, once served
        self._trial_gates: dict[str, ModelGate] = {}
        # The run's context window from the recorded models lookup (Terminus-2's limit).
        self.context_window: int | None = None
        # The TD's wall clock: when an attestation answer arrived (a token must not have expired
        # by then; the evidence instant I3 reads the collateral at).
        self._wall = wall or (lambda: datetime.now(UTC))
        # The clock and the sleep of a chat call's deadline, its retry waits and the run-wide
        # hold: the event loop's own by default. A test may give a virtual time with its sleep;
        # a run of an attested model keeps the default, for its attestation's choice of an
        # instance reads the loop's clock against the call's deadline.
        self._clock = monotonic or _loop_time
        self._sleep = sleep or asyncio.sleep
        # The draw in [0, 1) of each chat retry wait's jitter (``jittered``); a test gives its own.
        self._jitter = jitter or random.random
        # The run-wide hold of new model calls after a 429 or 529 with Retry-After; every
        # gate ``for_trial`` gives shares it.
        self.hold = RunHold()
        # The run's circuit breaker (``ModelHealth``), shared the same way;
        # ``child.run_trials`` sets its threshold from the run's trial lanes.
        self.health = ModelHealth()
        # The run's attested end-to-end encryption (``attest.ModelAttestation``), set by
        # td_main's prepare once the TD's own recorded model list marks the model TEE and an
        # instance passed I1-I7. With it every chat call is encrypted to an attested instance
        # and sent to Chutes' invoke URL; there is no plaintext path for such a run (fail closed).
        self.e2ee: Any = None
        # The calls' purpose (``chat``, or a QA run's ``judge``), the
        # logical-call deadline, the run's QA rate share, the key scan, the accepts' request
        # digests and the ``model_role`` of this gate's models and attestation calls.
        self.purpose = purpose
        # None: the module's ``CALL_DEADLINE``, read at each call.
        self.call_deadline = float(call_deadline) if call_deadline is not None else None
        # A card-mode trial's gate (``trial_mode``): the model relay answers its calls under the
        # card's rule (``relay.card_decision``). The gate itself reads it nowhere.
        self.card_mode = False
        self.rate = rate
        self.key_scan: list[str] | None = list(key_scan) if key_scan is not None else None
        self.request_digests = request_digests
        self.model_role = model_role
        # A trial's calls run at once (a QA run's gates: its samples and judge calls), or one at
        # a time (an agent's trial: a call waits for the trial's previous one,
        # and calls still waiting when the trial ends are refused, never forwarded:
        # ``_lock``, held across such a call). Either way the admission lock (``_admit``) is
        # never held across a call's attempts.
        self.concurrent = concurrent
        self._admit = asyncio.Lock()

    def __repr__(self) -> str:
        return f"ModelGate(provider={self.provider!r}, model={self.model!r})"

    def _count_provider_latch(self) -> bool:
        """A trial of this gate latched on a provider cause (``GateState.on_provider_latch``):
        the run's breaker counts it now, on the run's clock; False,
        and nothing counted, when the breaker has no clock (the trial's end counts it)."""
        clock = self.health.clock
        if clock is None:
            return False
        self.health.trial_ended(True, clock())
        return True

    @property
    def _key(self) -> str:
        return self._keys.value

    @property
    def key_generation(self) -> int:
        """The run's key generation (0 the first key, one more per ``set_key``)."""
        return self._keys.generation

    async def billing_refusal(self) -> str | None:
        """A billed run's fail-fast rule: the note a new trial of the run is failed with
        at once, or None. After the run's first ``billing_refused`` every later trial is (final
        for the run); after ``credential_expired`` the run's renewal is asked once first, and a key
        newer than the refused one clears it (a re-sign-in's token reaches the running run).
        A QA judge on the other provider has a key cell and a renewal of its own;
        its billing latch fails the run's later trials the same way."""
        for gate in (self, *self._judges):
            cell = gate._keys
            if cell.refused == CREDENTIAL_EXPIRED and await gate._renewed(cell.refused_at):
                if cell.refused == CREDENTIAL_EXPIRED:
                    cell.refused = None
            if cell.refused is not None:
                return cell.refused
        return None

    def _billing_latch(self, state: GateState, note: str, cause: str, used: int) -> None:
        """A billing latch (``BILLING_STATUSES``'s notes): the trial's, and the run's flag for the
        fail-fast rule; ``billing_refused`` is never replaced by ``credential_expired``."""
        self._latch(state, "model_provider_error", cause, note)
        cell = self._keys
        if cell.refused != BILLING_REFUSED:
            cell.refused, cell.refused_at = note, used

    def set_key(self, value: str) -> None:
        """A billed run's renewed credential: every gate of the run sends it from the next
        wire attempt on; the scan refuses it like the first. The key the run already holds is no
        swap: no new generation, so a 401 is not sent again with the same key and
        a ``credential_expired`` fail-fast flag stays (an API restart's first push of the same
        token is renewal 1 of a new epoch)."""
        if not value:
            raise ValueError("a key is not empty")
        if value == self._keys.value:
            return
        self.add_secret(value)
        self._keys.value = value
        self._keys.generation += 1

    async def _renewed(self, used: int) -> bool:
        """Whether the run's key is newer than generation ``used`` once the run's renewal was
        asked (a 401's answer): a swap the poll made meanwhile counts too."""
        if self.renewal is None:
            return False
        if self._keys.generation <= used:
            await self.renewal.renew()
        return self._keys.generation > used

    async def _billing_answer(
        self, state: GateState, status: int, wire: int, used: int, resends: int
    ) -> None:
        """A billed run's 401 or 402 (module docstring): returns when the call is to be sent again
        with a renewed key; else latches the trial with the named note and raises."""
        if status == 401 and resends <= MAX_PROMPT_RETRIES and await self._renewed(used):
            LOG.warning(
                "model gate: trial %s: upstream 401; the renewed credential is sent", state.trial_id
            )
            return
        note = BILLING_STATUSES[status]
        self._billing_latch(state, note, f"upstream {status} after {wire}", used)
        raise GateRefused(502, "model_provider_error", f"the model gate latched: {note}")

    def add_secret(self, value: str) -> None:
        """A further exact substring the scan refuses in every request and answer (a trial's
        relay token, which no model call may carry). The scan list is shared with every gate
        ``for_trial`` gave, so it holds for the whole run."""
        if value:
            self._secrets.append(value.encode())

    def for_trial(self) -> ModelGate:
        """A gate for one of the run's concurrent trials: a fresh trial state and lock,
        and its own path on this gate's loopback server. The key, records, body store, run usage
        and run-wide hold are this gate's, so the grant is one budget for every trial of the run
        and a hold holds every trial."""
        gate = copy.copy(self)
        gate.state = GateState(run=self.state.run)
        gate._lock = asyncio.Lock()
        gate._admit = asyncio.Lock()
        gate._server_task = None
        gate._trial_gates = {}
        path = uuid.uuid4().hex
        self._trial_gates[path] = gate
        gate.url = f"{self._origin}/t/{path}/v1" if self._origin else None
        return gate

    def trial_mode(self, *, call_deadline: float | None = None, card_mode: bool = False) -> None:
        """A trial gate's own settings from the run spec's ``limits``, set on the gate
        ``for_trial`` gave before the trial's first call: ``call_deadline``, the trial's
        logical-call deadline in seconds instead of ``CALL_DEADLINE`` (a card-mode run's 1,800 s;
        None keeps the gate's), and ``card_mode``, which the model relay reads (the card's
        context rule). Neither reaches the run's gate or another trial's."""
        if call_deadline is not None:
            if isinstance(call_deadline, bool) or not call_deadline > 0:
                raise ValueError("a call deadline is positive")
            self.call_deadline = float(call_deadline)
        self.card_mode = bool(card_mode)

    def judge_gate(
        self,
        *,
        model: str,
        max_output_tokens: int,
        call_deadline: float | None = None,
        rate: RateShare | None = None,
        provider: str | None = None,
        key: str | None = None,
    ) -> ModelGate:
        """A QA run's judge gate: a gate of its own, bound to the
        judge ``model`` on this gate's provider and key (the handover's), whose calls are
        ``judge`` calls (``model_role`` ``judge`` on its models and attestation calls) and which
        forwards nothing but the judge model; this gate forwards nothing but the run's model, so
        the run's gate refuses the judge and the judge's gate refuses the run's model (unless
        the run is self-judged: then each still forwards only its own purpose). It shares this
        gate's records, body store and tally, secret list, run-wide hold and, for a Chutes judge,
        the run's grant usage (the grant covers chat and Chutes-judge calls); no
        key scan (the judge receives the keys). ``e2ee`` is set by its own attestation.

        ``provider``, the judge's when it is not this
        gate's (a QA run's judge on the other provider). The judge gate then takes that provider's
        fixed URL, a run-wide hold of its own (``RunHold``: one per provider and key) and a key
        cell of its own holding ``key``: the release's OpenRouter key for an
        OpenRouter judge, or nothing yet for a Chutes judge, whose key is the user's Chutes token
        from the run's renewal channel (the caller sets the judge's ``renewal``, which swaps this
        cell only). It has no renewal of this gate's and a grant usage of its own; the secret list
        stays the run's, so every gate's scan refuses both credentials. A judge on this gate's
        provider takes no ``key`` (it uses the run's)."""
        judge_provider = provider or self.provider
        if judge_provider not in PROVIDER_BASE_URLS:
            raise ValueError(f"no fixed URL for provider {judge_provider!r}")
        other = judge_provider != self.provider
        if not other and key is not None:
            raise ValueError("a judge on the run's provider uses the run's key")
        gate = copy.copy(self)
        gate.provider = judge_provider
        gate.purpose = ss.JUDGE_PURPOSE
        gate.model = model
        gate.max_output_tokens = int(max_output_tokens)
        gate.call_deadline = float(call_deadline) if call_deadline is not None else None
        gate.rate = rate
        gate.key_scan = None
        gate.request_digests = True
        gate.model_role = "judge"
        gate.concurrent = True
        gate.e2ee = None
        gate.health = ModelHealth()  # the judge model's own
        shared = judge_provider == self.provider == "chutes"
        gate.state = GateState(run=self.state.run if shared else RunUsage())
        gate._lock = asyncio.Lock()
        gate._admit = asyncio.Lock()
        gate._server_task = None
        gate._trial_gates = {}
        gate.url = None
        gate._origin = None
        gate.context_window = None
        if other:
            gate._keys = _KeyCell(key or "")
            gate.renewal = None
            # One run-wide hold per provider and key: one provider's 429 or
            # 529 never holds, or through the call's deadline ends, the other provider's calls.
            gate.hold = RunHold()
            if key:
                self.add_secret(key)
            self._judges.append(gate)
        return gate

    async def aclose(self) -> None:
        if self._server_task is not None:
            self._server_task.cancel()

    # ------------------------------------------------------------------ the provider wire

    def _client(self, timeout: float) -> httpx.AsyncClient:
        """A client of its own for one wire attempt: one new connection, no redirects, no proxy
        variables, the image's CA bundle."""
        transport = self._transport
        if callable(transport) and not isinstance(transport, httpx.AsyncBaseTransport):
            transport = transport()
        if transport is None:
            transport = httpx.AsyncHTTPTransport(
                retries=0,
                verify=self._ssl or _default_ssl(),
                trust_env=False,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
            )
        return httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(timeout, connect=min(CONNECT_TIMEOUT, timeout)),
            follow_redirects=False,
            trust_env=False,
        )

    async def _exchange(
        self, method: str, url: str, content: bytes | None, headers: dict[str, str], timeout: float
    ) -> _Reply:
        """Send exactly ``content`` and read the response, at most ``MAX_BODY_BYTES`` + 1 bytes
        of it. ``_NoResponse`` when no complete response arrived: with ``unsent`` when the request
        could not be sent and no response head was read (the connect
        failed, or a write of the request did, as httpcore's ``send_request_*`` trace events
        report; httpcore then reads on, so the error it raises is the read's), else with
        ``before_reply`` when the request was sent and the connection ended before the response's
        status line and headers were read: the far end closed it without a response
        (``NOT_ANSWERED``) or reset it (``ReadError``). A response whose head arrived and whose
        body was cut, a malformed response or a timeout is neither."""
        head = False  # the response's status line and headers were read
        write_failed = False  # a write of the request failed (httpcore's trace)

        async def trace(event: str, info: Mapping[str, Any]) -> None:
            nonlocal write_failed
            if event.endswith(_SEND_FAILED):
                write_failed = True

        try:
            async with self._client(timeout) as http:
                async with http.stream(
                    method, url, content=content, headers=headers, extensions={"trace": trace}
                ) as response:
                    head = True
                    spki = _peer_spki(response)
                    chunks: list[bytes] = []
                    size = 0
                    too_large = False
                    async for chunk in response.aiter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size > MAX_BODY_BYTES:
                            too_large = True
                            break
                    return _Reply(
                        response.status_code,
                        b"".join(chunks),
                        too_large,
                        spki,
                        response.headers.get("Retry-After"),
                        dict(response.headers.items()),
                    )
        except (httpx.HTTPError, TimeoutError, OSError) as exc:
            unsent = not head and (write_failed or isinstance(exc, _NOT_SENT_ERRORS))
            ended = isinstance(exc, httpx.ReadError) or (
                isinstance(exc, httpx.RemoteProtocolError) and str(exc).startswith(NOT_ANSWERED)
            )
            raise _NoResponse(
                type(exc).__name__,
                before_reply=ended and not head and not unsent,
                unsent=unsent,
                head=head,
            ) from None

    def _secret_in(self, data: bytes) -> bool:
        return any(secret in data for secret in self._secrets)

    async def _store(self, kind: str, data: bytes) -> bool:
        try:
            await self.store.put(kind, data)
        except Exception as exc:  # noqa: BLE001 - any failed PUT is store_failed
            LOG.warning("model gate: %s body not stored (%s)", kind, type(exc).__name__)
            return False
        self.bodies.add(kind, data)
        return True

    async def _latch_record(
        self, state: GateState, reason: str, logical_call_id: str | None, code: str
    ) -> None:
        """The gate's latch, then ``trial_latch {reason}`` where it can be appended: latched first,
        so no other call of the trial (a QA trial's run at once) writes an attempt after the
        record."""
        self._latch(state, code, reason)
        if state.trial_id is not None:
            try:
                await self.recorder.append(
                    rec.trial_latch(
                        trial_id=state.trial_id, reason=reason, logical_call_id=logical_call_id
                    )
                )
            except rec.RecordError as exc:
                LOG.warning("model gate: trial_latch not appended (%s)", exc.code)

    async def _outcome(self, call_id: str, **fields: Any) -> None:
        await self.recorder.append(rec.model_call_outcome(call_id=call_id, **fields))

    # ----------------------------------------------------------------------- model list

    async def lookup_context_window(self) -> tuple[int | None, str | None]:
        """The one recorded ``GET /models``, before the first trial of a Harbor model run,
        on its own connection and without the key. Returns the context window parsed from the
        stored response (``None`` when unknown) and the lookup's ``call_id`` (``None`` when its
        accept could not be appended). Never raises for the provider's answer."""
        body, call_id = await self.lookup_models()
        if body is None:
            return None, call_id
        return ss.parse_context_length(body, self.model), call_id

    async def lookup_models(
        self, *, budget: float = LOOKUP_RETRY_SECONDS, attempts: int = MAX_FETCH_ATTEMPTS
    ) -> tuple[bytes | None, str | None]:
        """The recorded ``GET /models`` itself (``lookup_context_window``): the stored answer's
        bytes when it completed (None otherwise) and the lookup's ``call_id`` (the completed
        attempt's, else the last one's). Every Chutes run makes it: its
        bytes give J13's TEE decision, and run_limits names it as ``source_call_id``.
        After a 429, 502, 503, 504 or 529 answer
        or no answer it is sent again as a new wire attempt of the one logical call ``models``, at
        most ``attempts`` attempts within ``budget`` seconds (each wait as ``retry_delay`` takes
        it), as the attestation calls are (``fetch_retrying``): one
        transient answer does not stop the run. It is charged nothing either way."""
        loop = asyncio.get_running_loop()
        stop_at = loop.time() + budget
        wire = 0
        while True:
            wire += 1
            body, call_id, status, retry_after = await self._lookup_attempt(wire)
            again = (
                body is None
                and call_id is not None
                and (status is None or status in RETRY_STATUSES)
            )
            if not again or wire >= attempts:
                return body, call_id
            delay = retry_delay_from(status or 503, retry_after, wire)
            if loop.time() + delay >= stop_at:
                return body, call_id
            await asyncio.sleep(delay)

    async def _lookup_attempt(
        self, wire: int
    ) -> tuple[bytes | None, str | None, int | None, str | None]:
        """One wire attempt of the lookup: ``(stored bytes or None, call_id, HTTP status or None
        without an answer, Retry-After)``; ``call_id`` None when the request was not stored."""
        request = models_request(self.provider)
        url = provider_url(self.provider, "/models")
        if not await self._store("model_request", request):
            return None, None, None, None
        call_id = self.recorder.next_call_id()
        await self.recorder.append(
            rec.model_call_accept(
                call_id=call_id,
                purpose="models",
                logical_call_id="models",
                wire_attempt=wire,
                trial_id=None,
                attempt=None,
                provider=self.provider,
                url=url,
                request=request,
                reserved_requests=0,
                reserved_tokens=0,
                model_role=self.model_role,
            )
        )
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        try:
            reply = await asyncio.wait_for(
                self._exchange("GET", url, None, headers, MODELS_TIMEOUT), MODELS_TIMEOUT
            )
        except (_NoResponse, TimeoutError) as exc:
            cause = exc.cause if isinstance(exc, _NoResponse) else "TimeoutError"
            LOG.warning("model list unavailable (%s)", cause)
            await self._outcome(
                call_id,
                status="outcome_unknown",
                http_status=None,
                response=None,
                error_code="model_provider_error",
            )
            return None, call_id, None, None
        withheld = self._withheld(reply)
        stored = withheld is None and await self._store("model_response", reply.body)
        ok = reply.status == 200 and stored
        error_code = None
        if not ok:
            error_code = withheld or (
                f"upstream_{reply.status}" if reply.status != 200 else "store_failed"
            )
        await self._outcome(
            call_id,
            status="completed" if ok else "failed",
            http_status=reply.status,
            response=reply.body,
            withheld=withheld,
            tls_peer_spki_sha256=reply.peer_spki_sha256,
            error_code=error_code,
        )
        if not ok:
            return None, call_id, reply.status, reply.retry_after
        return reply.body, call_id, reply.status, reply.retry_after

    # ------------------------------------------------------------- attestation calls

    async def fetch(
        self,
        *,
        purpose: str,
        url: str,
        logical_call_id: str,
        wire_attempt: int = 1,
        method: str = "GET",
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        auth: bool = False,
        trial_id: str | None = None,
        attempt: int | None = None,
        e2ee: Mapping[str, Any] | None = None,
        timeout: float = MODELS_TIMEOUT,
        max_bytes: int = MAX_BODY_BYTES,
        stored_form: Callable[[_Reply], bytes] | None = None,
        defer: bool = False,
    ) -> Fetched:
        """One wire attempt of an attestation call (the shared
        module's records), written before it is sent like every model call: the request (a GET's
        canonical ``{method, path}``, or a POST's exact body) is scanned for secrets and stored
        (``model_request``), the ``model_call`` accept is appended, then exactly one request goes
        out on a connection of its own (the program key only when ``auth``), and the answer is
        bounded (``max_bytes``), scanned, stored as the purpose's body kind
        (``MODEL_RESPONSE_KINDS``; ``stored_form`` turns the answer into the stored body, as a
        collateral call's canonical form) and its outcome appended: ``completed`` for an HTTP
        200 answer stored, else ``failed`` (``upstream_<status>``, ``upstream_unusable``, a
        withheld reason or ``store_failed``), or ``outcome_unknown`` without a complete answer.
        ``defer``: a completed call's outcome is kept in ``Fetched.deferred`` for
        ``append_deferred``. Never raises for what the far end does."""
        target = urlsplit(url)
        path = target.path + (f"?{target.query}" if target.query else "")
        request = content if content is not None else ss.canonical({"method": method, "path": path})
        result = Fetched(purpose, url, request, logical_call_id, wire_attempt)
        if len(request) > MAX_BODY_BYTES or self._secret_in(request):
            result.error = "body_too_large" if len(request) > MAX_BODY_BYTES else "secret_in_body"
            return result
        if not await self._store("model_request", request):
            result.error = "store_failed"
            return result
        call_id = self.recorder.next_call_id()
        try:
            await self.recorder.append(
                rec.model_call_accept(
                    call_id=call_id,
                    purpose=purpose,
                    logical_call_id=logical_call_id,
                    wire_attempt=wire_attempt,
                    trial_id=trial_id,
                    attempt=attempt,
                    provider=self.provider,
                    url=url,
                    request=request,
                    reserved_requests=0,
                    reserved_tokens=0,
                    e2ee=e2ee,
                    model_role=self.model_role,
                )
            )
        except rec.RecordError as exc:
            result.error = f"not recorded ({exc.code})"
            return result
        result.call_id = call_id
        sent = {"Accept-Encoding": "identity", **(headers or {})}
        if auth:
            sent["Authorization"] = f"Bearer {self._key}"
        try:
            reply = await asyncio.wait_for(
                self._exchange(method, url, content, sent, timeout), timeout
            )
        except (_NoResponse, TimeoutError, asyncio.CancelledError) as exc:
            result.error = exc.cause if isinstance(exc, _NoResponse) else "no answer"
            try:
                await asyncio.shield(
                    self._outcome(
                        call_id,
                        status="outcome_unknown",
                        http_status=None,
                        response=None,
                        error_code="model_provider_error",
                    )
                )
            except rec.RecordError as record_error:  # sandboxd settles it at close
                LOG.warning("attestation call: outcome not appended (%s)", record_error.code)
            if isinstance(exc, asyncio.CancelledError):
                raise
            return result
        result.status, result.body, result.headers = reply.status, reply.body, reply.headers
        result.retry_after = reply.retry_after
        result.answered_at = self._wall()
        withheld = "body_too_large" if len(reply.body) > max_bytes else self._withheld(reply)
        fields: dict[str, Any] = {
            "http_status": reply.status,
            "response": reply.body,
            "tls_peer_spki_sha256": reply.peer_spki_sha256,
        }
        if withheld is not None:
            result.error = withheld
            await self._outcome(
                call_id, status="failed", withheld=withheld, error_code=withheld, **fields
            )
            return result
        stored = reply.body
        error_code = None if reply.status == 200 else f"upstream_{reply.status}"
        if stored_form is not None:
            try:
                stored = stored_form(reply)
            except ValueError as exc:
                LOG.warning("attestation call %s: answer not in its form (%s)", call_id, exc)
                error_code = "upstream_unusable"
        fields["response"] = stored
        if not await self._store(ss.MODEL_RESPONSE_KINDS[purpose], stored):
            result.error = "store_failed"
            await self._outcome(call_id, status="failed", error_code="store_failed", **fields)
            return result
        result.stored = stored
        if error_code is not None:
            result.error = error_code if error_code == "upstream_unusable" else None
            await self._outcome(call_id, status="failed", error_code=error_code, **fields)
            return result
        if defer:
            result.deferred = {"status": "completed", **fields}
            return result
        await self._outcome(call_id, status="completed", **fields)
        return result

    async def append_deferred(self, result: Fetched, *, e2ee: Mapping[str, Any] | None) -> None:
        """The deferred outcome of a completed ``fetch`` (``defer``), with its ``e2ee`` form; a
        no-op when there is none to append."""
        if result.call_id is None or result.deferred is None:
            return
        fields, result.deferred = result.deferred, None
        await self._outcome(result.call_id, e2ee=e2ee, **fields)

    async def fetch_retrying(
        self,
        *,
        budget: float,
        sleep: Callable[[float], Awaitable[Any]] | None = None,
        attempts: int = MAX_FETCH_ATTEMPTS,
        pace: Callable[[float], Awaitable[bool]] | None = None,
        **kw: Any,
    ) -> Fetched:
        """``fetch`` again, as a new wire attempt of the same logical call, after a 429, 502, 503,
        504 or 529 answer or no answer, while ``budget`` seconds allow (each wait as ``retry_delay``
        takes it) and at most ``attempts`` attempts in all; the last attempt is returned.
        ``pace`` (the run's evidence requests, ``attest.EvidencePacer.take``) is awaited
        before each resend with the seconds ``budget`` leaves; False ends the call there (the
        caller paces the first attempt)."""
        loop = asyncio.get_running_loop()
        stop_at = loop.time() + budget
        pause = sleep or asyncio.sleep
        wire = 0
        while True:
            wire += 1
            result = await self.fetch(wire_attempt=wire, **kw)
            again = result.call_id is not None and (
                result.status in RETRY_STATUSES or result.status is None
            )
            if not again or wire >= attempts:
                return result
            delay = retry_delay_from(result.status or 503, result.retry_after, wire)
            if loop.time() + delay >= stop_at:
                return result
            await pause(delay)
            if pace is not None and not await pace(stop_at - loop.time()):
                return result

    def _withheld(self, reply: _Reply) -> str | None:
        if reply.too_large:
            return "body_too_large"
        if self._secret_in(reply.body):
            return "secret_in_body"
        return None

    # ---------------------------------------------------------------------- trial scope

    def start_trial(self, trial_id: str, attempt: int = 1) -> None:
        """A fresh trial state; run accounting carries over. The previous trial is sealed
        first, like ``finish_trial`` (its open sends stopped, its unsettled calls latched)."""
        previous = self.state
        self._seal(previous)
        self.state = GateState(
            trial_id=trial_id,
            attempt=attempt,
            run=previous.run,
            on_provider_latch=self._count_provider_latch,
        )

    async def finish_trial(self, wait_seconds: float = 5.0) -> None:
        """Trial finalization: seal the current trial,
        then wait (bounded) until each of its calls has left the gate. Sealing is final, so a
        call that leaves after the deadline still forwards and settles nothing."""
        state = self.state
        self._seal(state)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait_seconds
        while state.sends and loop.time() < deadline:
            await asyncio.sleep(0.01)

    def end_agent_phase(self) -> None:
        """A Harbor trial's agent phase has ended: the trial is
        sealed as at finalization, synchronously, before anything is awaited."""
        self._seal(self.state)

    def _seal(self, state: GateState) -> None:
        """End a trial at the gate: nothing more is forwarded; a sent call without an
        outcome is a failed sent call whose outcome is unknown (its reservation kept), and the
        trial latches ``model_provider_error``; its open sends and retry wait are stopped. A first
        attempt waiting out the run's hold is stopped without a latch (nothing of it was
        written)."""
        state.sealed = True
        marks = [(mark, mark.began) for mark in state.instance_waits if mark.began is not None]
        if marks:
            # The trial ended while a call waited for an
            # instance; nothing of that attempt was written. Named, with the attestation's note,
            # after the refusal the call stood on, so the trial reads as a provider's failure.
            # Only a call that has waited; N is that wait.
            mark, began = marks[-1]
            waited = INSTANCE_WAIT_ENDED.format(seconds=int(max(0.0, self._clock() - began)))
            self._latch(
                state,
                "model_provider_error",
                _standing(mark.refusal, mark.wire, waited),
                UNAVAILABLE_NOTE,
            )
        elif state.sends or state.open_calls:
            cause = "the trial ended before the call's outcome"
            if state.retrying:
                cause = f"{state.retrying}; the trial ended during the retry wait"
            self._latch(state, "model_provider_error", cause)
        for send in list(state.sends):
            send.cancel()
        for wait in list(state.holds):
            wait.cancel()

    # ------------------------------------------------------------------------- reservation

    def _remaining(self, state: GateState) -> tuple[int, int]:
        requests = min(
            self.trial_cap.requests - state.trial_requests,
            self.grant.requests - state.run.requests,
        )
        tokens = min(
            self.trial_cap.tokens - state.trial_tokens, self.grant.tokens - state.run.tokens
        )
        return requests, tokens

    def run_exhausted(self) -> bool:
        """The grant can no longer cover one request (the run's ``budget`` stop)."""
        return (
            self.grant.requests - self.state.run.requests < 1
            or self.grant.tokens - self.state.run.tokens <= TEMPLATE_ALLOWANCE
        )

    @staticmethod
    def _reserve(state: GateState, tokens: int) -> None:
        state.trial_requests += 1
        state.run.requests += 1
        state.trial_tokens += tokens
        state.run.tokens += tokens

    @staticmethod
    def _settle_tokens(state: GateState, reserved: int, actual: int) -> None:
        delta = actual - reserved
        state.trial_tokens += delta
        state.run.tokens += delta

    @staticmethod
    def _non_text(body: dict[str, Any]) -> bool:
        for message in body.get("messages") or []:
            content = message.get("content") if isinstance(message, dict) else None
            if isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict) or part.get("type") not in TEXT_PART_TYPES:
                        return True
        return False

    def _model_ok(self, requested: Any) -> bool:
        if not isinstance(requested, str):
            return False
        names = {self.model, f"openai/{self.model}", f"{self.provider}/{self.model}"}
        return requested in names

    # ------------------------------------------------------------------------- forwarding

    async def complete(
        self,
        body: dict[str, Any],
        *,
        reply_check: Callable[[Any], str | None] | None = None,
        logical_call_id: str | None = None,
        via: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """``_complete``, one call at a time for a trial unless the gate is ``concurrent``. The
        call's trial state and deadline are bound on its arrival, before it waits for the trial's
        previous call: a call queued behind an open call stays its trial's (sealed
        with it) and keeps the deadline it arrived with."""
        arrival = (
            self.state,
            self._clock()
            + (self.call_deadline if self.call_deadline is not None else CALL_DEADLINE),
        )
        if self.concurrent:
            return await self._complete(
                body,
                reply_check=reply_check,
                logical_call_id=logical_call_id,
                via=via,
                result=result,
                arrival=arrival,
            )
        async with self._lock:
            return await self._complete(
                body,
                reply_check=reply_check,
                logical_call_id=logical_call_id,
                via=via,
                result=result,
                arrival=arrival,
            )

    async def _complete(
        self,
        body: dict[str, Any],
        *,
        reply_check: Callable[[Any], str | None] | None = None,
        logical_call_id: str | None = None,
        via: str | None = None,
        result: dict[str, Any] | None = None,
        arrival: tuple[GateState, float] | None = None,
    ) -> dict[str, Any]:
        """Forward one chat completion (one logical call); raises ``GateRefused`` when it
        returns nothing. ``reply_check`` is the consumer's own reply check (the loopback route:
        it renders the bytes Terminus-2 receives; the OpenShell model relay: the Messages or
        Responses bytes the agent receives); a reply it rejects is a failed sent call.
        ``logical_call_id`` names the logical call (``l-`` and 12 hex digits; the relay's, so its
        ``relay_call`` record and reply id can name it), a fresh one by default; ``via``
        (``"relay"``, the relay's calls only) is written on every wire attempt's accept. The
        call has one deadline, ``call_deadline`` (``CALL_DEADLINE``, or a QA run's own) from its
        arrival, over every attempt and wait. An upstream 429, 502, 503, 504 or 529 is a
        ``failed`` outcome with its stored body, sent again after a wait whenever the next
        attempt can start before the deadline. The trial's admission lock covers the call's
        admission only: its wire attempts, waits and resends run outside it, so a
        ``concurrent`` gate's calls run at once; each wire attempt is refused once the trial has
        latched. ``result``, when
        given, receives the completed attempt's ``call_id`` and ``response_sha256`` (the QA
        harness's ``qa_grade`` names them)."""
        if arrival is None:
            arrival = (
                self.state,
                self._clock()
                + (self.call_deadline if self.call_deadline is not None else CALL_DEADLINE),
            )
        state, deadline = arrival
        async with self._admit:
            if state.latched:
                raise GateRefused(401, state.latch_detail or "model_provider_error", LATCH_MESSAGE)
            if state.sealed or state.trial_id is None:
                raise GateRefused(401, "model_provider_error", FINISHED_MESSAGE)
            if not self._model_ok(body.get("model")):
                raise GateRefused(
                    400, "model_not_allowed", f"only the gate's {self.purpose} model is forwarded"
                )
            if self._non_text(body):
                await self._latch_record(state, "budget", None, "model_budget_exceeded")
                raise GateRefused(400, "model_budget_exceeded", "non-text content is refused")
            forward = {k: v for k, v in body.items() if k not in ("api_key",)}
            forward["model"] = self.model
            forward["stream"] = False
            requested = body.get("max_tokens") or body.get("max_completion_tokens")
            forward.pop("max_completion_tokens", None)
            logical = _logical_id(logical_call_id)
            if via is not None and via != ss.RELAY_VIA:
                raise ValueError("a chat call's via is the relay's or none")
        if self.e2ee is not None:
            return await self._complete_e2ee(
                state, forward, requested, deadline, reply_check, logical, via, result
            )
        url = provider_url(self.provider, "/chat/completions")
        headers = {
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        }
        billing_resends = 0  # The call's resends with a renewed key
        # The bound is the body as received, once per logical call, so every wire attempt
        # sends the same bytes while the caps allow.
        prompt_bound = len(json.dumps(forward).encode()) + TEMPLATE_ALLOWANCE
        refusal = ""
        wire = 0
        faults = 0  # the call's resends after a provider fault
        while True:
            wire += 1
            self._refuse_latched(state)
            left = deadline - self._clock()
            if left <= 0:
                if wire == 1:
                    raise GateRefused(504, "model_provider_error", DEADLINE_MESSAGE)
                # A retry wait overran the deadline: the last refusal stands.
                self._latch(state, "model_provider_error", f"{refusal} after {wire - 1}")
                raise GateRefused(502, "model_provider_error", DEADLINE_MESSAGE)
            # 0. The run's hold of new calls, never past this call's deadline, then the
            # run's QA rate share (each wire attempt on the Chutes key).
            await self._await_turn(state, deadline, wire, refusal)
            self._refuse_latched(state)
            left = deadline - self._clock()
            # 0b. The key scan: a key string in the messages latches, nothing sent.
            await self._scan_keys(state, forward)
            # 1. The exact bytes, serialized once for this attempt.
            remaining_requests, remaining_tokens = self._remaining(state)
            limits = [self.max_output_tokens, remaining_tokens - prompt_bound]
            if isinstance(requested, int) and requested > 0:
                limits.append(requested)
            max_tokens = min(limits)
            if remaining_requests < 1 or max_tokens < 1:
                await self._latch_record(state, "budget", logical, "model_budget_exceeded")
                raise GateRefused(400, "model_budget_exceeded", "the model budget is exhausted")
            forward["max_tokens"] = max_tokens
            try:
                request = json.dumps(forward, separators=(",", ":"), allow_nan=False).encode()
            except ValueError:
                raise GateRefused(400, "invalid_request", "the body is not JSON") from None
            # 2. The bound and the secret scan: nothing is stored or sent on a hit.
            if len(request) > MAX_BODY_BYTES:
                await self._latch_record(state, "body_too_large", logical, "harness_error")
                raise GateRefused(400, "body_too_large", "the request body is too large")
            if self._secret_in(request):
                await self._latch_record(state, "secret_in_body", logical, "harness_error")
                raise GateRefused(400, "secret_in_body", "the request carries a secret")
            # 3. Reserve against the trial caps and the grant.
            reserve = prompt_bound + max_tokens
            self._reserve(state, reserve)
            # 4. Store the request body.
            if not await self._store("model_request", request):
                self._unreserve(state, reserve)
                await self._latch_record(state, "store_failed", logical, "harness_error")
                raise GateRefused(502, "model_provider_error", "the request was not stored")
            # 5. The accept, before the first byte (none once the trial latched meanwhile).
            with self._unreserved_on_latch(state, reserve):
                self._refuse_latched(state)
            call_id = self.recorder.next_call_id()
            try:
                await self.recorder.append(
                    rec.model_call_accept(
                        call_id=call_id,
                        purpose=self.purpose,
                        logical_call_id=logical,
                        wire_attempt=wire,
                        trial_id=state.trial_id,
                        attempt=state.attempt,
                        provider=self.provider,
                        url=url,
                        request=request,
                        reserved_requests=1,
                        reserved_tokens=reserve,
                        via=via,
                        digests=self._digests(request),
                    )
                )
            except rec.RecordError as exc:
                self._latch(state, "model_provider_error", f"accept not appended ({exc.code})")
                raise GateRefused(502, "model_provider_error", "not recorded") from None
            # 5b. The trial may have been sealed while the request was stored or the accept
            # appended: nothing is in ``sends`` and ``open_calls`` is 0
            # then, so the seal latched nothing. Nothing is sent; the accepted attempt is
            # settled outcome_unknown and the trial latches.
            if state.sealed:
                await self._settle_unknown(state, call_id, SEALED_BEFORE_SEND)
                raise GateRefused(502, "model_provider_error", SEALED_BEFORE_SEND)
            # 6. Exactly those bytes, on a new connection, bounded by the deadline. The
            # call stays open (``open_calls``) until its outcome is appended. The key is the
            # run's current one (a billed run's renewal swaps it).
            used = self._keys.generation
            headers["Authorization"] = f"Bearer {self._key}"
            state.open_calls += 1
            reply: _Reply | None = None
            try:
                reply = await self._in_trial(
                    state,
                    asyncio.wait_for(self._exchange("POST", url, request, headers, left), left),
                    "the trial ended before the reply",
                )
            except (GateRefused, _NoResponse, TimeoutError, asyncio.CancelledError) as exc:
                state.open_calls -= 1
                if isinstance(exc, _NoResponse) and exc.unsent:
                    # 8a. The request could not be sent: its outcome_unknown, no
                    # latch; sent again after the backoff, below.
                    await self._record_unsent(state, call_id, exc.cause)
                    refusal = NOT_SENT
                else:
                    # 8. No complete response: outcome_unknown, the reservation kept.
                    cause = (
                        NO_REPLY
                        if isinstance(exc, TimeoutError)
                        else exc.fault
                        if isinstance(exc, _NoResponse)
                        else "the trial ended before the reply"
                    )
                    await self._settle_unknown(state, call_id, cause)
                    if isinstance(exc, asyncio.CancelledError):
                        raise
                    raise GateRefused(502, "model_provider_error", f"upstream: {cause}") from None
            if reply is not None:
                try:
                    refusal = await self._reply(state, call_id, reply, reserve, logical, wire)
                    if refusal is None:
                        return await self._settle(
                            state, call_id, reply, reserve, reply_check, wire, result=result
                        )
                finally:
                    state.open_calls -= 1
                if self.renewal is not None and reply.status in BILLING_STATUSES:
                    # Sent again at once with a renewed key, or latched by name.
                    billing_resends += 1
                    await self._billing_answer(state, reply.status, wire, used, billing_resends)
                    continue
                self._hold_after(state, reply)
            answered = f"upstream answered {reply.status}" if reply else f"upstream: {NOT_SENT}"
            if reply is None or reply.status in SERVER_ERROR_STATUSES:
                # A provider fault: at most MAX_PROMPT_RETRIES resends of a call.
                faults += 1
                if faults > MAX_PROMPT_RETRIES:
                    self._latch(state, "model_provider_error", f"{refusal} after {wire}")
                    raise GateRefused(502, "model_provider_error", answered)
            delay = jittered(
                _backoff(wire)
                if reply is None
                else retry_delay_from(reply.status, reply.retry_after, wire),
                self._jitter(),
            )
            if self._clock() + delay >= deadline:
                self._latch(state, "model_provider_error", f"{refusal} after {wire}")
                raise GateRefused(502, "model_provider_error", answered)
            with _retry_wait(state, refusal):
                await self._in_trial(
                    state, self._sleep(delay), "the trial ended during the retry wait"
                )

    # ------------------------------------------------- the QA harness's per-attempt rules

    def _refuse_latched(self, state: GateState) -> None:
        """A wire attempt of a latched trial is never written (a trial's calls may run
        at once, so another call's latch may land between this call's attempts)."""
        if state.latched:
            raise GateRefused(401, state.latch_detail or "model_provider_error", LATCH_MESSAGE)

    @staticmethod
    def _unreserve(state: GateState, reserve: int) -> None:
        """An attempt's reservation given back (nothing of it was accepted)."""
        ModelGate._settle_tokens(state, reserve, 0)
        state.trial_requests -= 1
        state.run.requests -= 1

    @staticmethod
    @contextlib.contextmanager
    def _unreserved_on_latch(state: GateState, reserve: int) -> Iterator[None]:
        """The reservation is given back when the body refuses the attempt (a latch that landed
        while its request was stored)."""
        try:
            yield
        except GateRefused:
            ModelGate._unreserve(state, reserve)
            raise

    async def _await_turn(self, state: GateState, deadline: float, wire: int, refusal: str) -> None:
        """Before a wire attempt is written: the run's hold (``_await_hold``), then the run's QA
        rate share (``_await_rate``, a turn no earlier than the hold's end); a hold that began while
        the attempt waited for its turn is waited out and a new turn taken, so held calls do not
        all go at the hold's end."""
        while True:
            await self._await_hold(state, deadline, wire, refusal)
            if self.rate is None:
                return
            await self._await_rate(state, deadline, wire, refusal)
            if self.hold.until <= self._clock():
                return

    async def _await_rate(self, state: GateState, deadline: float, wire: int, refusal: str) -> None:
        """The run's QA rate share (``RateShare``) for this wire attempt, before anything of it
        is written: its turn's wait, as a hold's (a resend's wait is part of its retry wait; a
        first attempt's ends with the trial's seal, latching nothing). A turn at or after the
        call's deadline ends the call as the deadline does (a first attempt: ``_past_deadline``)."""
        if self.rate is None:
            return
        wait = self.rate.reserve(self._clock(), deadline, self.hold.until)
        if wait is None:
            if wire == 1:
                self._past_deadline(state)
            self._latch(state, "model_provider_error", f"{refusal} after {wire - 1}")
            raise GateRefused(502, "model_provider_error", DEADLINE_MESSAGE)
        if wait <= 0:
            return
        if refusal:
            with _retry_wait(state, refusal):
                await self._in_trial(
                    state, self._sleep(wait), "the trial ended during the retry wait"
                )
        else:
            await self._held(state, wait)

    async def _scan_keys(self, state: GateState, forward: Mapping[str, Any]) -> None:
        """The key scan before a wire attempt to the run's model (the run's
        gate of a QA run only): every string of the request but its ``model`` value in the scan's
        normal form against the set's scan strings (``sandbox_session.qa_scan_hits``; J15(b) reads
        the messages). The model name is the spec's, set by the gate (J15's envelope rule binds it):
        it carries nothing from the pack, and a scan string that is part of it (a short answer such
        as a number in a model id) would latch every item of the run. A hit latches
        the trial ``answer_key_in_prompt`` (the latch first, so no other call of the trial
        writes an attempt after it, then its ``trial_latch`` with null ``logical_call_id`` and
        ``sandbox_id``) and nothing is stored or sent. Fail closed: messages that cannot be read
        are a hit."""
        if self.key_scan is None:
            return
        try:
            # Every string of the request but the model name: the messages and
            # the effort name the envelope rule allows besides them.
            scanned = {name: value for name, value in forward.items() if name != "model"}
            hit = bool(ss.qa_scan_hits(scanned, self.key_scan))
        except Exception:  # noqa: BLE001 - an unreadable request is never sent
            hit = True
        if not hit:
            return
        first = not state.latched
        self._latch(state, ss.ANSWER_KEY_IN_PROMPT, "a key string is in the request")
        if first and state.trial_id is not None:
            try:
                await self.recorder.append(
                    rec.trial_latch(trial_id=state.trial_id, reason=ss.ANSWER_KEY_IN_PROMPT)
                )
            except rec.RecordError as exc:
                LOG.warning("model gate: trial_latch not appended (%s)", exc.code)
        raise GateRefused(400, ss.ANSWER_KEY_IN_PROMPT, KEY_IN_PROMPT_MESSAGE)

    def _digests(self, request: bytes) -> dict[str, str] | None:
        """The accept's ``messages_sha256`` and ``envelope_sha256`` of the exact request bytes
        (``sandbox_session.request_digests``) for a gate that records them (a QA run's), else
        None."""
        if not self.request_digests:
            return None
        return ss.request_digests(request)

    # ------------------------------------------------------- end-to-end encrypted calls

    async def _complete_e2ee(
        self,
        state: GateState,
        forward: dict[str, Any],
        requested: Any,
        deadline: float,
        reply_check: Callable[[Any], str | None] | None,
        logical: str | None = None,
        via: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """``complete`` for a Chutes TEE model (``attest``'s "Per call"). Each
        wire attempt is the same plaintext body (``max_tokens`` recomputed as on the plaintext
        path) encrypted under a fresh response key to an instance whose I1-I7 passed, with an
        unused single-use invocation nonce from a listing (``attest.ModelAttestation.choose``:
        a stale or used-up listing is refreshed, a newly listed instance verified first, as
        the trial's attestation calls), and sent non-streaming to Chutes' invoke URL with the
        program key. The plaintext body is stored as the call's request and the decrypted
        reply, bounded and checked (I8 and the plaintext path's checks), as its response.
        Retries: 403 (the nonce refused: the listing is refreshed) and 404, 409 or 410
        (the instance gone or draining: out until a later listing names it again, and never again
        for this call) go at once to a fresh nonce or another instance;
        429, 502 (another instance
        preferred), 503, 504 and 529 wait as on the plaintext path; an answer that does not decrypt,
        an I8 mismatch, 400 or any other answer latch the trial, and so does having no attested
        instance. Nothing is ever sent on the plaintext route for such a run.
        An instance failure (an ``INSTANCE_FAILURE_STATUSES`` answer, or no reply
        when the deadline passed) cools the instance down; a failed answer goes at once, counted
        with 403's and 404's resends against ``MAX_PROMPT_RETRIES``, to another attested instance
        that is not cooling down (``choose``'s ``others_only``), and with none the trial latches
        ``"<refusal> after N; no other attested instance"``. Both hold for the rest of the
        logical call: every instance that failed it is in ``failed`` and never
        chosen again for it (``choose``'s ``exclude``), and no later attempt goes to an instance
        cooling down, whatever the call's later answers (a 403, 404 or 503 after the 500); with no
        other attested instance the latch names the call's last instance failure. A call without
        a complete reply is ``outcome_unknown`` with the chat form ``E2EE_UNOPENED`` (J6)."""
        from chutes_sandboxes.e2ee import E2EEError, crypto

        session = self.e2ee
        logical = logical or _logical_id(None)
        prompt_bound = len(json.dumps(forward).encode()) + TEMPLATE_ALLOWANCE
        refusal = ""
        wire = 0
        prompt_retries = 0
        avoid: set[str] = set()
        # The instances that failed this call (an instance failure answer), never chosen again
        # for it, and the last such refusal, which a latch for want of another instance names.
        failed: set[str] = set()
        last_failure = ""
        # The instances that answered this call gone (404, 409, 410): out of the run's candidates
        # until a later listing names them (``attest.ModelAttestation.drop``) and never sent this
        # call again.
        gone_here: set[str] = set()
        # The instances that answered this call at capacity since its last retry wait: the call
        # goes at once to another attested instance while one is listed, never back to these.
        full: set[str] = set()
        capacity_waits = 0  # the call's retry waits after a capacity answer (their backoff)
        billing_resends = 0  # The call's resends with a renewed key
        while True:
            wire += 1
            self._refuse_latched(state)
            left = deadline - self._clock()
            if left <= 0:
                if wire == 1:
                    raise GateRefused(504, "model_provider_error", DEADLINE_MESSAGE)
                self._latch(state, "model_provider_error", f"{refusal} after {wire - 1}")
                raise GateRefused(502, "model_provider_error", DEADLINE_MESSAGE)
            # 0. The run's hold of new calls, never past this call's deadline, then the
            # run's QA rate share (each wire attempt, resends included).
            await self._await_turn(state, deadline, wire, refusal)
            self._refuse_latched(state)
            # 0b. The key scan: a key string in the messages latches, nothing sent.
            await self._scan_keys(state, forward)
            # 1. The exact plaintext bytes, serialized once for this attempt.
            remaining_requests, remaining_tokens = self._remaining(state)
            limits = [self.max_output_tokens, remaining_tokens - prompt_bound]
            if isinstance(requested, int) and requested > 0:
                limits.append(requested)
            max_tokens = min(limits)
            if remaining_requests < 1 or max_tokens < 1:
                await self._latch_record(state, "budget", logical, "model_budget_exceeded")
                raise GateRefused(400, "model_budget_exceeded", "the model budget is exhausted")
            forward["max_tokens"] = max_tokens
            try:
                request = json.dumps(forward, separators=(",", ":"), allow_nan=False).encode()
            except ValueError:
                raise GateRefused(400, "invalid_request", "the body is not JSON") from None
            # 2. The bound and the secret scan: nothing is stored or sent on a hit.
            if len(request) > MAX_BODY_BYTES:
                await self._latch_record(state, "body_too_large", logical, "harness_error")
                raise GateRefused(400, "body_too_large", "the request body is too large")
            if self._secret_in(request):
                await self._latch_record(state, "secret_in_body", logical, "harness_error")
                raise GateRefused(400, "secret_in_body", "the request carries a secret")
            # 2b. Reserve now: step 1's check and this reservation have
            # nothing awaited between, so the calls of a trial that run at once (a QA item's) never
            # exceed its or the run's budget while the instance is chosen; every exit before the
            # accept gives the reservation back.
            reserve = prompt_bound + max_tokens
            self._reserve(state, reserve)
            accepted = False
            try:
                # 3. An attested instance and an unused invocation nonce: once the call has had an
                # instance failure, one that is not cooling down and did not fail it,
                # for the rest of the call.
                failed_on_instance = _instance_failure(refusal)
                while True:
                    waiting = InstanceWait(refusal, wire, self._clock)
                    state.instance_waits.append(waiting)
                    try:
                        choice = await self._in_trial(
                            state,
                            session.choose(
                                state,
                                deadline,
                                avoid | full,
                                others_only=bool(failed),
                                exclude=frozenset(failed | gone_here),
                                waiting=waiting,
                            ),
                            SEALED_BEFORE_SEND,
                        )
                    except AttestationUnavailable as exc:
                        # The deadline passed while the call stood on an earlier attempt's refusal: that
                        # refusal is named with the attestation's reason. So it is when the run's
                        # evidence rate put the next evidence request past the deadline.
                        cause = exc.reason
                        if self._clock() >= deadline or exc.reason == DEADLINE_BEFORE_INSTANCE:
                            cause = _standing(refusal, wire, cause)
                        elif failed_on_instance:
                            # So is an instance failure the call could not be sent away from.
                            cause = _standing(refusal, wire, cause)
                        note: str | None = exc.note
                        message = f"{exc.note}: no attested instance"
                        named = _LISTING_BILLING.search(cause) if self.renewal else None
                        if named is not None:
                            # The listing refused the user's credential (401, and no newer
                            # key came: ``attest._relist`` lists again once with one) or account
                            # (402): the trial's latch names it as a chat call's would.
                            note = BILLING_STATUSES[int(named.group(1))]
                            self._billing_latch(state, note, cause, self.key_generation)
                            raise GateRefused(
                                502, "model_provider_error", f"the model gate latched: {note}"
                            ) from None
                        if failed and exc.reason == NO_OTHER_INSTANCE:
                            # No other attested instance: the call's last instance failure latches the
                            # trial as it did before it was sent again, with no attestation note, even
                            # when a later answer (a 403 or 404 from another instance) is the one it
                            # stands on.
                            cause = _standing(last_failure, wire, NO_OTHER_INSTANCE)
                            note, message = None, f"{INSTANCE_FAILURE}: {NO_OTHER_INSTANCE}"
                        self._latch_e2ee(state, cause, note)
                        raise GateRefused(502, "model_provider_error", message) from None
                    except rec.RecordError as exc:
                        self._latch_e2ee(
                            state,
                            f"an attestation record was not appended ({exc.code})",
                            UNAVAILABLE_NOTE,
                        )
                        raise GateRefused(502, "model_provider_error", "not recorded") from None
                    finally:
                        state.instance_waits.remove(waiting)
                    # 3b. A hold that began while the instance was chosen (a listing refreshed, a
                    # new instance attested) is waited out before anything of the attempt is
                    # written, never past the call's deadline. After such a wait the instance
                    # is chosen again, with a new nonce: the wait may have
                    # taken the chosen nonce past the margin before it expires (``NONCE_MARGIN``), or
                    # another trial may have cooled that instance down meanwhile. The nonce first
                    # taken is never sent.
                    if self.hold.until <= self._clock():
                        break
                    await self._await_turn(state, deadline, wire, refusal)
                left = deadline - self._clock()
                if left <= 0:
                    cause = _standing(refusal, wire, "the deadline passed before the send")
                    self._latch(state, "model_provider_error", cause)
                    raise GateRefused(502, "model_provider_error", DEADLINE_MESSAGE)
                # 4. The blob, under a fresh response key (never recorded or stored).
                try:
                    sealed = crypto.build_request(choice.e2e_pubkey, request)
                except E2EEError as exc:
                    self._latch_e2ee(
                        state, f"the request was not encrypted ({exc.code})", UNAVAILABLE_NOTE
                    )
                    raise GateRefused(
                        502, "model_provider_error", "the request could not be encrypted"
                    ) from None
                # 5. Store the plaintext request, append the accept (none once the trial latched
                # meanwhile; the reservation is step 2b's).
                if not await self._store("model_request", request):
                    await self._latch_record(state, "store_failed", logical, "harness_error")
                    raise GateRefused(502, "model_provider_error", "the request was not stored")
                self._refuse_latched(state)
                call_id = self.recorder.next_call_id()
                # From here the attempt keeps its reservation (an accept that cannot be appended
                # keeps it).
                accepted = True
                try:
                    await self.recorder.append(
                        rec.model_call_accept(
                            call_id=call_id,
                            purpose=self.purpose,
                            logical_call_id=logical,
                            wire_attempt=wire,
                            trial_id=state.trial_id,
                            attempt=state.attempt,
                            provider=self.provider,
                            url=ss.E2EE_INVOKE_URL,
                            request=request,
                            reserved_requests=1,
                            reserved_tokens=reserve,
                            e2ee={
                                "chute_id": choice.chute_id,
                                "instance_id": choice.instance_id,
                                "e2e_pubkey_sha256": choice.key_sha256,
                                "evidence_call_id": choice.evidence_call_id,
                                "nonce": choice.token,
                                "ciphertext_sha256": sealed.ciphertext_sha256,
                                "ciphertext_bytes": sealed.ciphertext_bytes,
                                "e2e_path": ss.E2EE_PATH,
                            },
                            via=via,
                            digests=self._digests(request),
                        )
                    )
                except rec.RecordError as exc:
                    self._latch(state, "model_provider_error", f"accept not appended ({exc.code})")
                    raise GateRefused(502, "model_provider_error", "not recorded") from None
            except BaseException:
                if not accepted:
                    self._unreserve(state, reserve)
                raise
            # 5b. As on the plaintext path: a seal that landed while the request
            # was stored or the accept appended sends nothing; the attempt is settled
            # outcome_unknown in the chat call's E2EE form, no blob opened (J6).
            if state.sealed:
                await self._settle_unknown(state, call_id, SEALED_BEFORE_SEND, e2ee=E2EE_UNOPENED)
                raise GateRefused(502, "model_provider_error", SEALED_BEFORE_SEND)
            used = self._keys.generation  # The key this attempt carries
            headers = {
                **INVOKE_HEADERS,
                "Authorization": f"Bearer {self._key}",
                "X-Chute-Id": choice.chute_id,
                "X-Instance-Id": choice.instance_id,
                "X-E2E-Nonce": choice.token,
            }
            # 6. Exactly that blob, on a new connection, bounded by the deadline.
            state.open_calls += 1
            try:
                reply = await self._in_trial(
                    state,
                    asyncio.wait_for(
                        self._exchange("POST", ss.E2EE_INVOKE_URL, sealed.blob, headers, left),
                        left,
                    ),
                    "the trial ended before the reply",
                )
            except (GateRefused, _NoResponse, TimeoutError, asyncio.CancelledError) as exc:
                if isinstance(exc, _NoResponse) and exc.unsent and self._clock() < deadline:
                    # The request could not be sent: a connect or write failed at Chutes' gateway
                    # (``E2EE_INVOKE_URL``; the instance is only a header), which says nothing of
                    # the chosen instance: no cool-down and no exclusion. As on the plaintext
                    # path, the attempt's outcome_unknown (E2EE form) latches nothing, and the call
                    # is sent again after the backoff, to any attested instance with a new nonce,
                    # within the deadline and MAX_PROMPT_RETRIES.
                    state.open_calls -= 1
                    await self._record_unsent(state, call_id, exc.cause, e2ee=E2EE_UNOPENED)
                    refusal = NOT_SENT
                    prompt_retries += 1
                    delay = jittered(_backoff(wire), self._jitter())
                    if prompt_retries > MAX_PROMPT_RETRIES or self._clock() + delay >= deadline:
                        self._latch(state, "model_provider_error", f"{refusal} after {wire}")
                        raise GateRefused(502, "model_provider_error", f"upstream: {NOT_SENT}")
                    with _retry_wait(state, refusal):
                        await self._in_trial(
                            state, self._sleep(delay), "the trial ended during the retry wait"
                        )
                    continue
                # No complete reply: outcome_unknown, the reservation kept, the trial latched
                # with the chat call's E2EE form, no blob opened (J6).
                if isinstance(exc, (GateRefused, asyncio.CancelledError)):
                    cause = "the trial ended before the reply"
                elif isinstance(exc, TimeoutError) or self._clock() >= deadline:
                    # No reply when the call's deadline passed (the attempt's own bound): an
                    # instance failure; the instance cools down.
                    session.cool(choice.instance_id)
                    cause = f"{INSTANCE_FAILURE}: {NO_REPLY}"
                elif isinstance(exc, _NoResponse) and exc.before_reply:
                    # The connection ended before any response arrived (``_exchange``: closed
                    # unanswered, or reset, the reset while the request was being written
                    # included): the instance did not answer, an instance failure. It cools
                    # down; the call is not sent again, for its outcome is unknown (a
                    # stalled call is never resent).
                    session.cool(choice.instance_id)
                    LOG.warning(
                        "model gate: trial %s: the connection ended before a reply (%s)",
                        state.trial_id,
                        exc.cause,
                    )
                    cause = f"{INSTANCE_FAILURE}: {CONNECTION_ENDED}"
                else:
                    # a timeout of the connection's own, a response cut after its head (a cut 429
                    # included) or a malformed one: named
                    cause = exc.fault
                state.open_calls -= 1
                await self._settle_unknown(state, call_id, cause, e2ee=E2EE_UNOPENED)
                if isinstance(exc, asyncio.CancelledError):
                    raise
                raise GateRefused(502, "model_provider_error", f"upstream: {cause}") from None
            try:
                action = await self._e2ee_answer(
                    state,
                    call_id,
                    reply,
                    sealed,
                    choice,
                    reserve,
                    logical,
                    reply_check,
                    wire,
                    result,
                )
            finally:
                state.open_calls -= 1
            if isinstance(action, dict):
                # The trial's next call prefers the instance that answered this one.
                state.last_instance = choice.instance_id
                return action
            kind, refusal = action
            if kind == "billing":
                # Sent again at once with a renewed key (a fresh nonce), or latched by name.
                billing_resends += 1
                await self._billing_answer(state, reply.status, wire, used, billing_resends)
                continue
            if kind == "capacity":
                # The instance is at capacity: no instance failure, no cool-down, no run-wide
                # hold. The run prefers other instances to it for a short back-off, and the
                # call goes at once to another attested instance that has not answered it so;
                # with none, it waits as for any 429 (below), then may try them all again.
                session.capacity(choice.instance_id)
                # Never at once back to an instance that already answered this call at capacity
                # since its last wait (``choose`` may still give one when no other is free).
                again = choice.instance_id in full
                full.add(choice.instance_id)
                if not again and session.has_other(avoid | full, failed | gone_here):
                    LOG.warning(
                        "model gate: trial %s: instance %s at capacity; the call goes at once "
                        "to another attested instance",
                        state.trial_id,
                        choice.instance_id,
                    )
                    continue
                full.clear()
                capacity_waits += 1
                delay = jittered(
                    retry_delay_from(reply.status, reply.retry_after, capacity_waits),
                    self._jitter(),
                )
                if self._clock() + delay >= deadline:
                    self._latch(state, "model_provider_error", f"{refusal} after {wire}")
                    raise GateRefused(
                        502, "model_provider_error", f"upstream answered {reply.status}"
                    )
                with _retry_wait(state, refusal):
                    await self._in_trial(
                        state, self._sleep(delay), "the trial ended during the retry wait"
                    )
                continue
            self._hold_after(state, reply)
            if kind == "instance":
                failed.add(choice.instance_id)
                last_failure = refusal
            if kind == "now" and reply.status in INSTANCE_GONE_STATUSES:
                gone_here.add(choice.instance_id)
            if kind in ("now", "instance"):
                # Sent again at once: a fresh nonce, another instance, or (an instance failure)
                # another attested instance that is not cooling down.
                prompt_retries += 1
                if prompt_retries > MAX_PROMPT_RETRIES:
                    self._latch_e2ee(
                        state,
                        f"{refusal} after {wire}",
                        UNAVAILABLE_NOTE if kind == "now" else None,
                    )
                    raise GateRefused(
                        502, "model_provider_error", f"upstream answered {reply.status}"
                    )
                continue
            if kind == "avoid":
                avoid.add(choice.instance_id)
            delay = jittered(
                retry_delay_from(reply.status, reply.retry_after, wire), self._jitter()
            )
            if self._clock() + delay >= deadline:
                self._latch(state, "model_provider_error", f"{refusal} after {wire}")
                raise GateRefused(502, "model_provider_error", f"upstream answered {reply.status}")
            with _retry_wait(state, refusal):
                await self._in_trial(
                    state, self._sleep(delay), "the trial ended during the retry wait"
                )

    async def _e2ee_answer(
        self,
        state: GateState,
        call_id: str,
        reply: _Reply,
        sealed: Any,
        choice: Any,
        reserve: int,
        logical: str,
        reply_check: Callable[[Any], str | None] | None,
        wire: int,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any] | tuple[str, str]:
        """An encrypted call's answer (``_complete_e2ee``): the reply (a dict), a resend
        ``(kind, refusal)`` with ``kind`` ``now``, ``wait``, ``avoid`` (wait, and prefer
        another instance), ``instance`` (an instance failure: at once, to another attested
        instance), ``capacity`` (a 429 naming the instance at capacity: at once to another
        attested instance, else a wait) or ``billing`` (a billed run's 401 or 402,
        ``_billing_answer``), or
        ``GateRefused`` after the trial's latch. A 200 answer's blob is
        opened (AEAD, then the bounded decompression); the decrypted reply is scanned, stored as
        the ``model_response`` and checked, I8 included. Other answers are stored as received
        (Chutes' plaintext error documents)."""
        from chutes_sandboxes.e2ee import E2EEError
        from chutes_sandboxes.e2ee import checks as e2ee_checks

        base = {
            "http_status": reply.status,
            "tls_peer_spki_sha256": reply.peer_spki_sha256,
        }
        withheld = self._withheld(reply)
        if withheld is not None:
            await self._outcome(
                call_id,
                status="failed",
                response=reply.body,
                withheld=withheld,
                error_code=withheld,
                e2ee=E2EE_UNOPENED,
                **base,
            )
            await self._latch_record(state, withheld, logical, "model_provider_error")
            raise GateRefused(502, "model_provider_error", f"response withheld: {withheld}")
        if reply.status != 200:
            if not await self._store("model_response", reply.body):
                await self._outcome(
                    call_id,
                    status="failed",
                    response=reply.body,
                    error_code="store_failed",
                    e2ee=E2EE_UNOPENED,
                    **base,
                )
                await self._latch_record(state, "store_failed", logical, "harness_error")
                raise GateRefused(502, "model_provider_error", "the response was not stored")
            # A 429's kind (``refusal_kind``) in its outcome's error code and the journal.
            kind = refusal_kind(reply.body, reply.headers) if reply.status == 429 else None
            await self._outcome(
                call_id,
                status="failed",
                response=reply.body,
                error_code=f"upstream_{reply.status}" + (f"_{kind}" if kind else ""),
                e2ee=E2EE_UNOPENED,
                **base,
            )
            refusal = f"upstream {reply.status}"
            if kind is not None:
                LOG.warning(
                    "model gate: trial %s: upstream 429 (%s) from instance %s, wire attempt %d",
                    state.trial_id,
                    kind,
                    choice.instance_id,
                    wire,
                )
            if self.renewal is not None and reply.status in BILLING_STATUSES:
                return "billing", refusal  # A billed run's 401 or 402
            if reply.status in ss.KNOWN_REFUSAL_STATUSES:
                self._settle_tokens(state, reserve, 0)  # a refusal before processing
                if kind == API_INSTANCE_JSON:
                    # The instance is at capacity: another attested instance may take the call.
                    # No instance served it, so it takes none of the trial's or the run's
                    # requests (module docstring): its request is given back too.
                    state.trial_requests -= 1
                    state.run.requests -= 1
                    return "capacity", refusal
                return "wait", refusal
            if reply.status == 504:
                return "wait", refusal
            if reply.status == 502:
                return "avoid", refusal
            if reply.status == 403:
                # Invalid, expired or already used: the listing's nonces are not trusted to be
                # live, so the resend takes a fresh listing.
                self.e2ee.refresh()
                return "now", f"{refusal}: the invocation nonce was refused"
            if reply.status in INSTANCE_GONE_STATUSES:
                self.e2ee.drop(choice.instance_id)
                return "now", f"{refusal}: the instance is gone"
            if reply.status in INSTANCE_FAILURE_STATUSES:
                # An instance failure: the instance cools down and the
                # call goes at once to another attested instance; it may have been processed, so
                # it keeps its reservation, as a 502 or 504 does.
                self.e2ee.cool(choice.instance_id)
                return "instance", f"{INSTANCE_FAILURE}: {refusal}"
            note = "model_attestation_failed" if reply.status == 400 else None
            self._latch(state, "model_provider_error", refusal, note)
            raise GateRefused(502, "model_provider_error", f"upstream answered {reply.status}")
        blob = reply.body
        digests = {"ciphertext_sha256": rec.sha256_hex(blob), "ciphertext_bytes": len(blob)}
        try:
            plaintext = sealed.decrypt(blob)
        except E2EEError as exc:
            stored = await self._store("model_response", blob)
            await self._outcome(
                call_id,
                status="failed",
                response=blob,
                error_code="aead_failed" if stored else "store_failed",
                e2ee={"aead": "failed", **digests, "response_model": None},
                **base,
            )
            if not stored:
                await self._latch_record(state, "store_failed", logical, "harness_error")
                raise GateRefused(502, "model_provider_error", "the response was not stored")
            self._latch(
                state,
                "model_provider_error",
                f"the reply does not decrypt ({exc.code})",
                "model_attestation_failed",
            )
            raise GateRefused(502, "model_provider_error", "the reply does not decrypt") from None
        check, named = e2ee_checks.check_response(plaintext, self.model)
        model = named if isinstance(named, str) and 0 < len(named) <= 256 else None
        form = {"aead": "ok", **digests, "response_model": model}
        if self._secret_in(plaintext):
            await self._outcome(
                call_id,
                status="failed",
                response=plaintext,
                withheld="secret_in_body",
                error_code="secret_in_body",
                e2ee=form,
                **base,
            )
            await self._latch_record(state, "secret_in_body", logical, "model_provider_error")
            raise GateRefused(502, "model_provider_error", "response withheld: secret_in_body")
        if not await self._store("model_response", plaintext):
            await self._outcome(
                call_id,
                status="failed",
                response=plaintext,
                error_code="store_failed",
                e2ee=form,
                **base,
            )
            await self._latch_record(state, "store_failed", logical, "harness_error")
            raise GateRefused(502, "model_provider_error", "the response was not stored")
        opened = _Reply(200, plaintext, False, reply.peer_spki_sha256)
        problem = None if check.result == "pass" else f"I8: {check.detail}"
        return await self._settle(
            state,
            call_id,
            opened,
            reserve,
            reply_check,
            wire,
            e2ee=form,
            i8_problem=problem,
            result=result,
        )

    async def _reply(
        self, state: GateState, call_id: str, reply: _Reply, reserve: int, logical: str, wire: int
    ) -> str | None:
        """The reply's handling up to the outcome of a known refusal: a withheld or unstored
        response latches (raising); a 429, 502, 503, 504 or 529 is a ``failed`` outcome with its
        stored body and returns the refusal for the resend (a 429, 503 or 529 settles to 0 tokens,
        a 502 or 504 keeps its reservation), and so is any other 5xx (``SERVER_ERROR_STATUSES``;
        it keeps its reservation); else ``None`` (``_settle`` decides)."""
        withheld = self._withheld(reply)
        if withheld is not None:
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                withheld=withheld,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code=withheld,
            )
            await self._latch_record(state, withheld, logical, "model_provider_error")
            raise GateRefused(502, "model_provider_error", f"response withheld: {withheld}")
        if not await self._store("model_response", reply.body):
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code="store_failed",
            )
            await self._latch_record(state, "store_failed", logical, "harness_error")
            raise GateRefused(502, "model_provider_error", "the response was not stored")
        if reply.status in RETRY_STATUSES:
            # One request. A known refusal before processing is 0 tokens; a gateway
            # 502 or 504 may have been processed, so it keeps its reservation.
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code=f"upstream_{reply.status}",
            )
            known = reply.status in ss.KNOWN_REFUSAL_STATUSES
            self._settle_tokens(state, reserve, 0 if known else reserve)
            return f"upstream {reply.status}"
        if self.renewal is not None and reply.status in BILLING_STATUSES:
            # A billed run's 401 or 402, a failed outcome with its stored body; the call
            # decides (``_billing_answer``). It keeps its reservation.
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code=f"upstream_{reply.status}",
            )
            return f"upstream {reply.status}"
        if reply.status in SERVER_ERROR_STATUSES:
            # A plaintext provider fault: a failed outcome with its stored
            # body, sent again after the backoff; it may have been processed, so it keeps its
            # reservation, as a 502 or 504 does.
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code=f"upstream_{reply.status}",
            )
            return f"upstream {reply.status}"
        return None

    async def _settle_unknown(
        self,
        state: GateState,
        call_id: str,
        cause: str,
        *,
        e2ee: Mapping[str, Any] | None = None,
    ) -> None:
        """A sent attempt without a complete response: ``outcome_unknown``, its reservation
        kept, the trial latched. ``e2ee``: an end-to-end encrypted call's chat form
        (``E2EE_UNOPENED``: no blob was opened), which J6 requires of its outcome; None on the
        plaintext path."""
        self._latch(state, "model_provider_error", cause)
        try:
            await asyncio.shield(
                self._outcome(
                    call_id,
                    status="outcome_unknown",
                    http_status=None,
                    response=None,
                    error_code="model_provider_error",
                    e2ee=e2ee,
                )
            )
        except rec.RecordError as exc:  # sandboxd settles it at close
            LOG.warning("model gate: outcome not appended (%s)", exc.code)

    async def _record_unsent(
        self,
        state: GateState,
        call_id: str,
        cause: str,
        *,
        e2ee: Mapping[str, Any] | None = None,
    ) -> None:
        """A wire attempt whose request could not be sent (``NOT_SENT``):
        its ``outcome_unknown`` (nothing was received, the record's form for that), error code
        ``REQUEST_NOT_SENT``, its reservation kept as the shared settlement charges it; no latch,
        for the call is sent again. ``e2ee``: the encrypted path's chat form (``E2EE_UNOPENED``).
        An outcome that cannot be appended latches the trial, as an accept that cannot does."""
        LOG.warning(
            "model gate: trial %s: the request could not be sent (%s)", state.trial_id, cause
        )
        try:
            await asyncio.shield(
                self._outcome(
                    call_id,
                    status="outcome_unknown",
                    http_status=None,
                    response=None,
                    error_code=REQUEST_NOT_SENT,
                    e2ee=e2ee,
                )
            )
        except rec.RecordError as exc:
            self._latch(state, "model_provider_error", f"outcome not appended ({exc.code})")
            raise GateRefused(502, "model_provider_error", "not recorded") from None

    async def _in_trial[T](self, state: GateState, step: Awaitable[T], ended: str) -> T:
        """Await an upstream send, or a retry wait, as part of its trial: the trial's
        finalization stops it, and an outcome arriving after finalization counts for
        nothing."""
        task = asyncio.ensure_future(step)
        state.sends.add(task)
        try:
            try:
                result = await task
            except asyncio.CancelledError:
                current = asyncio.current_task()
                if task.cancelled() and current is not None and not current.cancelling():
                    raise GateRefused(502, "model_provider_error", ended) from None
                raise
            if state.sealed:
                raise GateRefused(502, "model_provider_error", ended)
            return result
        finally:
            state.sends.discard(task)

    # ------------------------------------------------------------- the run-wide hold

    def _hold_after(self, state: GateState, reply: _Reply) -> None:
        """A chat attempt answered 429 or 529 with a ``Retry-After`` that names a wait: the run
        holds new model calls until it ends (``RunHold``), and the runner journal says so. Nothing
        for another answer or a header that names no wait."""
        if reply.status not in HOLD_STATUSES:
            return
        seconds = run_hold_seconds(reply.retry_after)
        if seconds <= 0:
            return
        cause = f"upstream {reply.status}"
        if self.hold.extend(self._clock() + seconds, cause):
            if self.rate is not None and (
                self.rate.next_at is None or self.rate.next_at < self.hold.until
            ):
                self.rate.next_at = self.hold.until
            LOG.warning(
                "model gate: the run holds new model calls for %.1f s (trial %s: %s, Retry-After)",
                seconds,
                state.trial_id,
                cause,
            )

    async def _await_hold(self, state: GateState, deadline: float, wire: int, refusal: str) -> None:
        """Before wire attempt ``wire`` of a call is written: wait out the run's hold
        (``RunHold``), never past the call's deadline. A hold that ends at or after the deadline
        ends the call as the deadline does, at once: a first attempt is refused with nothing sent
        (``_past_deadline``: an agent trial latches naming it, shared module revision 6); a resend
        latches on the refusal the call stands on (``refusal``, "<refusal> after <wire - 1>"). A
        resend's wait is part of its retry wait (a seal during it latches as during that wait); a
        first attempt's wait ends with the trial's seal, which latches nothing for it. The hold may
        move later while a call waits; it is read again after each wait. Each wait is a runner
        journal line."""
        while True:
            now = self._clock()
            end = self.hold.until
            if end <= now:
                return
            if end >= deadline:
                if wire == 1:
                    self._past_deadline(state)
                self._latch(state, "model_provider_error", f"{refusal} after {wire - 1}")
                raise GateRefused(502, "model_provider_error", DEADLINE_MESSAGE)
            LOG.warning(
                "model gate: trial %s waits %.1f s for the run's hold (%s)",
                state.trial_id,
                end - now,
                self.hold.cause,
            )
            if refusal:
                with _retry_wait(state, refusal):
                    await self._in_trial(
                        state, self._sleep(end - now), "the trial ended during the retry wait"
                    )
            else:
                await self._held(state, end - now)

    def _past_deadline(self, state: GateState) -> NoReturn:
        """A first wire attempt whose run hold or QA rate turn falls at or after the call's
        deadline: nothing of it is written and the call is refused (504). Shared module revision 6:
        an agent trial's gate (not ``concurrent``: a Harbor trial; the class table
        reads the named latch the same for every harness) latches the trial naming it
        (``DEADLINE_MESSAGE``, ``GateState.platform_cause``), so its result reads as the
        platform's failure (not scored, re-run); a QA trial's call (a ``concurrent`` gate) fails
        with that text as its message, its other calls going on."""
        if not self.concurrent:
            self._latch(state, "model_provider_error", DEADLINE_MESSAGE)
        raise GateRefused(504, "model_provider_error", DEADLINE_MESSAGE)

    async def _held(self, state: GateState, seconds: float) -> None:
        """A first attempt's wait for the run's hold: the trial's seal ends it with the refusal a
        call arriving after the seal gets, and nothing latches (nothing of the call was
        written)."""
        wait = asyncio.ensure_future(self._sleep(seconds))
        state.holds.add(wait)
        try:
            try:
                await wait
            except asyncio.CancelledError:
                current = asyncio.current_task()
                if wait.cancelled() and current is not None and not current.cancelling():
                    raise GateRefused(401, "model_provider_error", FINISHED_MESSAGE) from None
                raise
        finally:
            state.holds.discard(wait)
        if state.sealed:
            raise GateRefused(401, "model_provider_error", FINISHED_MESSAGE)

    async def _settle(
        self,
        state: GateState,
        call_id: str,
        reply: _Reply,
        reserve: int,
        reply_check: Callable[[Any], str | None] | None,
        attempts: int,
        *,
        e2ee: Mapping[str, Any] | None = None,
        i8_problem: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A stored reply that is not a known refusal: the outcome, then the reply (or the
        trial's latch). For an end-to-end encrypted call ``reply`` holds the decrypted reply,
        ``e2ee`` the outcome's chat form and ``i8_problem`` check I8's failure, if any (it
        latches the trial with the note ``model_attestation_failed``). ``result`` receives the
        completed attempt's ``call_id`` and ``response_sha256`` (the outcome's)."""
        problem: str | None = None
        note: str | None = None
        data: Any = None
        if reply.status != 200:
            problem = f"upstream {reply.status}" + (
                f" after {attempts} attempts" if attempts > 1 else ""
            )
        else:
            try:
                data = json.loads(reply.body)
            except ValueError:
                problem = "upstream 200: sent no JSON"
            else:
                problem = completion_problem(data) or usage_problem(
                    data.get("usage") if isinstance(data, dict) else None
                )
                if i8_problem is not None:
                    problem, note = i8_problem, "model_attestation_failed"
                if problem is None and reply_check is not None:
                    problem = reply_check(data)
                if problem is not None:
                    problem = f"upstream 200: {problem}"
        delivered = None
        if problem is None and reply_check is not None:
            delivered = getattr(reply_check, "rendered", None)
            delivered = delivered[-1] if delivered else None
            if delivered == reply.body:
                delivered = None
            if delivered is not None and not await self._store("model_delivered", delivered):
                await self._outcome(
                    call_id,
                    status="failed",
                    http_status=reply.status,
                    response=reply.body,
                    tls_peer_spki_sha256=reply.peer_spki_sha256,
                    error_code="store_failed",
                    e2ee=e2ee,
                )
                await self._latch_record(state, "store_failed", None, "harness_error")
                raise GateRefused(502, "model_provider_error", "the delivered body was not stored")
        if problem is not None:
            await self._outcome(
                call_id,
                status="failed",
                http_status=reply.status,
                response=reply.body,
                tls_peer_spki_sha256=reply.peer_spki_sha256,
                error_code=f"upstream_{reply.status}"
                if reply.status != 200
                else "upstream_unusable",
                e2ee=e2ee,
            )
            self._latch(state, "model_provider_error", problem, note)
            raise GateRefused(502, "model_provider_error", problem)
        usage = usage_of(data)
        await self._outcome(
            call_id,
            status="completed",
            http_status=reply.status,
            response=reply.body,
            delivered=delivered,
            usage=usage,
            tls_peer_spki_sha256=reply.peer_spki_sha256,
            e2ee=e2ee,
        )
        if usage is not None:
            self._settle_tokens(state, reserve, usage["total_tokens"])
        if result is not None:
            result["call_id"] = call_id
            result["response_sha256"] = rec.sha256_hex(reply.body)
        self.health.success()  # The model answers
        return data

    def _latch_e2ee(self, state: GateState, cause: str, note: str | None) -> None:
        """``_latch`` (``model_provider_error``) on the encrypted path. When it gives the trial
        its attestation note ``model_attestation_unavailable``, the trial also keeps the refused
        instances the current listing names (``GateState.latch_refusals``:
        the result names each refusal). The latch's
        own cause and message are unchanged."""
        first = state.latch_note is None
        self._latch(state, "model_provider_error", cause, note)
        refusals = getattr(self.e2ee, "listed_refusals", None)
        if first and note == UNAVAILABLE_NOTE and callable(refusals):
            state.latch_refusals = refusals()

    @staticmethod
    def _latch(state: GateState, code: str, cause: str, note: str | None = None) -> None:
        """Latch the trial with ``code`` (its result's detail) and write one runner journal
        line with the trial id and the cause: an upstream status or an exception class, never
        a body, the key or a prompt. ``note``: the model attestation's cause
        (``GateState.latch_note``), kept from the first latch that names one with its ``cause``
        (``GateState.latch_note_cause``); the first latch's ``cause`` is kept too
        (``GateState.latch_cause``). Once the trial is ``provider_latched`` the run's breaker is
        told, once (``GateState.on_provider_latch``)."""
        if not state.latched or state.latch_detail != code:
            LOG.warning("model gate latched: trial %s: %s (%s)", state.trial_id, code, cause)
        if not state.latched:
            state.latch_cause = cause
        state.latched = True
        state.latch_detail = code
        if note is not None and state.latch_note is None:
            state.latch_note = note
            state.latch_note_cause = cause
        hook = state.on_provider_latch
        if hook is not None and not state.breaker_counted and state.provider_latched:
            state.breaker_counted = hook()

    def model_calls(self, trial_id: str) -> dict[str, Any]:
        """SL-05's ``model_calls`` for a trial, derived from the chain's records (J7)."""
        return ss.model_calls_aggregate(self.recorder.records, trial_id)

    async def chat(
        self, messages: list[dict[str, Any]], tools: list[dict] | None = None, **params: Any
    ) -> dict[str, Any]:
        """A Python caller's interface: it consumes the parsed response bytes, so no
        delivered body differs from the stored response."""
        body: dict[str, Any] = {"model": self.model, "messages": messages, **params}
        if tools:
            body["tools"] = tools
        return await self.complete(body)

    # --------------------------------------------------------------------- loopback server

    async def serve(self) -> str:
        """``POST /v1/chat/completions`` on ``127.0.0.1:<ephemeral>`` for Terminus-2 (LiteLLM
        with ``api_base`` = this URL and ``api_key="gate"``, a non-secret placeholder). Each
        gate from ``for_trial`` is served on the same server at ``/t/<path>/v1``. The
        bytes the route sends are rendered before the outcome is appended and stored as the
        call's ``model_delivered`` body when they differ from the provider's response."""
        import socket

        import uvicorn
        from starlette.applications import Starlette
        from starlette.requests import Request
        from starlette.responses import JSONResponse, Response
        from starlette.routing import Route

        async def completions(request: Request) -> Response:
            try:
                body = await request.json()
            except ValueError:
                return JSONResponse({"error": {"message": "invalid JSON"}}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": {"message": "not an object"}}, status_code=400)
            check = RenderCheck()
            gate = self
            if "trial" in request.path_params:
                gate = self._trial_gates.get(request.path_params["trial"])
                if gate is None:
                    return JSONResponse({"error": {"message": "no such trial"}}, status_code=404)
            try:
                await gate.complete(body, reply_check=check)
            except GateRefused as exc:
                return JSONResponse(
                    {"error": {"message": str(exc), "code": exc.code, "type": exc.code}},
                    status_code=exc.status,
                )
            return Response(check.rendered[-1], media_type=JSONResponse.media_type)

        app = Starlette(
            routes=[
                Route("/v1/chat/completions", completions, methods=["POST"]),
                Route("/t/{trial}/v1/chat/completions", completions, methods=["POST"]),
            ]
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        config = uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off")
        server = uvicorn.Server(config)
        self._server_task = asyncio.ensure_future(server.serve(sockets=[sock]))
        while not server.started:
            await asyncio.sleep(0.01)
        self._origin = f"http://127.0.0.1:{port}"
        self.url = f"{self._origin}/v1"
        return self.url


class RenderCheck:
    """The loopback route's reply check: the reply's bytes are rendered before the call settles,
    and exactly those bytes are sent; a reply the route cannot render (NaN, Infinity, a lone
    surrogate) or the pinned client rejects is a failed sent call that latches."""

    def __init__(self) -> None:
        self.rendered: list[bytes] = []

    def __call__(self, data: Any) -> str | None:
        try:
            self.rendered.append(render_reply(data))
        except Exception as exc:  # noqa: BLE001 - whatever the rendering raises
            return f"sent a completion the gate cannot render ({type(exc).__name__})"
        return pinned_client_problem(data)


def render_reply(data: Any) -> bytes:
    """The loopback route's response body: Starlette's ``JSONResponse`` rendering (strict JSON,
    so NaN and Infinity raise; UTF-8, so a lone surrogate raises)."""
    return json.dumps(
        data, ensure_ascii=False, allow_nan=False, indent=None, separators=(",", ":")
    ).encode("utf-8")


def reasoning_of(message: Any) -> str | None:
    """A reply message's reasoning text, from either field the providers use
    (``REASONING_FIELDS``): the first that holds a non-empty string, else ``None``. Pinned
    LiteLLM reads the same two for Terminus-2 (``reasoning_content``, else ``reasoning``); a
    message carrying ``"reasoning_content": null`` beside a ``reasoning`` text still has its
    text here."""
    if not isinstance(message, Mapping):
        return None
    for name in REASONING_FIELDS:
        value = message.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def completion_problem(data: Any) -> str | None:
    """Why a 200 body is not a usable OpenAI chat completion, else ``None``: an error object,
    no non-empty ``choices``, a choice without a ``message`` mapping, non-text content, reasoning
    that is not text (either field of ``REASONING_FIELDS``), or a malformed tool call."""
    if not isinstance(data, dict):
        return "sent a non-object body"
    if data.get("error"):
        return "sent an error object"
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return "sent no choices"
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            return "sent a choice without a message"
        role = message.get("role")
        if role is not None and not isinstance(role, str):
            return "sent a malformed message role"
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            return "sent non-text content"
        for name in REASONING_FIELDS:
            value = message.get(name)
            if value is not None and not isinstance(value, str):
                return "sent malformed reasoning"
        calls = message.get("tool_calls")
        if calls is None:
            continue
        if not isinstance(calls, list):
            return "sent malformed tool calls"
        for call in calls:
            function = call.get("function") if isinstance(call, dict) else None
            if not isinstance(function, dict) or not isinstance(function.get("name"), str):
                return "sent a malformed tool call"
            if not isinstance(function.get("arguments", ""), str):
                return "sent malformed tool-call arguments"
    return None


def pinned_client_problem(data: Any) -> str | None:
    """Why the loopback route's consumer, Terminus-2's pinned LiteLLM, would reject this reply,
    else ``None``. The check runs the pinned client's own path on a copy, the
    OpenAI SDK's lenient parse and dump and then LiteLLM's converter. Where LiteLLM is not
    installed nothing on this route can consume the reply, and ``None`` is returned."""
    try:
        from litellm.litellm_core_utils.llm_response_utils.convert_dict_to_response import (
            convert_to_model_response_object,
        )
        from litellm.types.utils import ModelResponse
        from openai.types.chat import ChatCompletion
    except ImportError:
        return None
    try:
        parsed = ChatCompletion.construct(**copy.deepcopy(data)).model_dump(warnings=False)
        convert_to_model_response_object(
            response_object=parsed, model_response_object=ModelResponse()
        )
    except Exception as exc:  # noqa: BLE001 - whatever the pinned client would raise
        return f"sent a completion the pinned client rejects ({type(exc).__name__})"
    return None


def usage_problem(usage: Any) -> str | None:
    """Why a completion's optional ``usage`` cannot be settled, else ``None``: present but not
    an object, or a present count that is not a non-negative integer."""
    if usage is None:
        return None
    if not isinstance(usage, dict):
        return "sent malformed usage"
    for name in ("total_tokens", "prompt_tokens", "completion_tokens"):
        value = usage.get(name)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return f"sent a malformed usage.{name}"
    return None


@contextlib.contextmanager
def _retry_wait(state: GateState, refusal: str) -> Iterator[None]:
    """A call of the trial waits to retry on ``refusal``: ``state.retrying`` names it (a seal then
    says so) until the wait ends, and still names another call's wait that has not."""
    state.retry_waits.append(refusal)
    state.retrying = refusal
    try:
        yield
    finally:
        state.retry_waits.remove(refusal)
        state.retrying = state.retry_waits[-1] if state.retry_waits else None


def _standing(refusal: str, wire: int, cause: str) -> str:
    """The cause of a latch before attempt ``wire`` was sent, naming the refusal the call still
    stood on when earlier attempts were refused (``"upstream 529 after 3; <cause>"``)."""
    return f"{refusal} after {wire - 1}; {cause}" if refusal else cause


def _instance_failure(refusal: str) -> bool:
    """The refusal a call stands on is an instance failure (``INSTANCE_FAILURE``)."""
    return _INSTANCE_FAILURE_CAUSE.match(refusal) is not None


def retry_delay_from(
    status: int, retry_after: str | None, attempt: int, now: datetime | None = None
) -> float:
    """``retry_delay`` for a reply read as raw bytes (the gate streams; headers kept apart)."""
    response = httpx.Response(status, headers={"Retry-After": retry_after} if retry_after else {})
    return retry_delay(response, attempt, now)


def refusal_kind(body: bytes, headers: Mapping[str, str] | None = None) -> str:
    """The kind of a 429 answer from its stored body (and ``Content-Type``), so a pilot can tell
    which limit binds (``NGINX_HTML``'s comment): a JSON object whose ``detail`` opens with
    ``INSTANCE_CAPACITY_DETAIL`` is ``API_INSTANCE_JSON``, one with any other text ``detail`` is
    ``API_USER_JSON``, an HTML page (by its type or its opening) is ``NGINX_HTML``, and anything
    else (no body, other JSON, a body over ``MAX_CLASSIFIED_BYTES``) is ``OTHER_429``. Reads only
    the bytes; nothing is logged of them."""
    if not body or len(body) > MAX_CLASSIFIED_BYTES:
        return OTHER_429
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        document = None
    if isinstance(document, dict):
        detail = document.get("detail")
        if isinstance(detail, str):
            if detail.startswith(INSTANCE_CAPACITY_DETAIL):
                return API_INSTANCE_JSON
            return API_USER_JSON
        return OTHER_429
    if document is not None:
        return OTHER_429
    content_type = ""
    for name, value in (headers or {}).items():
        if name.lower() == "content-type":
            content_type = value.lower()
    opening = body.lstrip()[:64].lower()
    if "text/html" in content_type or opening.startswith((b"<html", b"<!doctype html")):
        return NGINX_HTML
    return OTHER_429


def jittered(delay: float, draw: float) -> float:
    """A chat call's retry wait with its jitter (module docstring): ``delay`` plus ``draw`` (from
    [0, 1), clamped to [0, 1]) times ``RETRY_JITTER`` of it, at most ``RETRY_WAIT_CAP``. Never below
    ``delay`` (a ``Retry-After`` the wait honours, or a wait a test set), so the jitter only ever
    adds; a wait already at the cap stays at it."""
    if not delay > 0:
        return delay
    share = min(max(draw, 0.0), 1.0) * RETRY_JITTER
    return max(delay, min(delay * (1.0 + share), RETRY_WAIT_CAP))


def _backoff(attempt: int) -> float:
    """The wait before resending a call whose request could not be sent: the backoff
    of ``retry_delay``, 2, 4, 8 and 16 s after attempts 1 to 4 and 30 s after each later one."""
    return min(2.0 ** min(attempt, 5), RETRY_WAIT_CAP)


def retry_delay(response: httpx.Response, attempt: int, now: datetime | None = None) -> float:
    """The wait before sending a call refused with 429, 502, 503, 504 or 529 again: the reply's
    ``Retry-After`` as delta-seconds, or as an HTTP date (the time until it from ``now``, none
    once passed), floored at the backoff: 2, 4, 8 and 16 s after
    attempts 1 to 4 and 30 s after each later one. Every wait is at most ``RETRY_WAIT_CAP``
    (30 s), so it is min(max(Retry-After, backoff), 30)."""
    seconds = _retry_after_seconds(response.headers.get("Retry-After", "").strip(), now)
    backoff = 2.0 ** min(attempt, 5)
    if not seconds >= backoff:  # below the backoff, absent, unparsable, negative or NaN
        seconds = backoff
    return min(seconds, RETRY_WAIT_CAP)


def _retry_after_seconds(header: str, now: datetime | None = None) -> float:
    """``Retry-After`` as delta-seconds, or the time until its HTTP date from ``now`` (0 once
    passed); -1 when it is neither."""
    try:
        return float(header)
    except ValueError:
        try:
            when = parsedate_to_datetime(header)
        except (TypeError, ValueError, IndexError):
            when = None
        if when is None:
            return -1.0
        if when.tzinfo is None:  # "-0000": UTC (RFC 5322)
            when = when.replace(tzinfo=UTC)
        return max((when - (now or datetime.now(UTC))).total_seconds(), 0.0)


def run_hold_seconds(retry_after: str | None, now: datetime | None = None) -> float:
    """The run-wide hold a 429 or 529 answer's ``Retry-After`` asks for (``RunHold``): its
    delta-seconds, or the time until its HTTP date, at most ``RETRY_WAIT_CAP`` (30 s) as every wait
    is; 0 when it names no wait (absent, unparsable, 0, passed, negative or NaN). No backoff floor:
    the other trials' calls have no refusal of their own (the refused call waits ``retry_delay``,
    which is at least this)."""
    seconds = _retry_after_seconds((retry_after or "").strip(), now)
    if not seconds > 0:
        return 0.0
    return min(seconds, RETRY_WAIT_CAP)


def grant_of(spec: Mapping[str, Any]) -> tuple[Budget, Budget]:
    """The spec's ``budget``: the per-trial caps and the run's grant."""
    budget = spec["budget"]
    trial, run = budget["trial"], budget["run"]
    return Budget(int(trial["requests"]), int(trial["tokens"])), Budget(
        int(run["requests"]), int(run["tokens"])
    )
