"""The OpenShell variant's model relay in the runner TD: hosted Claude Code and Codex, running under OpenShell in
the trial's agent TD, call the run's model through it, and only through it.

Naming: this is the **model relay**, unrelated to the runner TD's API relay socket.

In installed-CLI root mode (``root_mode``) the same relay serves Claude Code running as root in
each trial's own standard agent TD, which sends the trial's token itself (no OpenShell between).
Three of the relay's options are then on:

- ``source_networks``: a connection whose peer is not an address in them (RFC 1918 space,
  ``root_mode.PRIVATE_NETWORKS``) is closed before its TLS handshake. This check admits any private
  address; the limit to the member subnet is the runner TD's measured firewall and the project's
  VPC rule, not this check.
- ``bind_token_source``: a trial's token is bound to the first peer address that presents it.
  Another address presenting it ends the trial unscored: its gate latches with no cause the relay
  names (``FOREIGN_LATCH_CAUSE``; the trial's result reads "the model gate latched", which the
  batch rules count as not scored), every later request of the trial is refused (403), and the
  request is recorded refused for the trial with the event in its ``relay_call`` accept's
  ``ignored``: ``relay_token_foreign:<addresses>`` (the other addresses that presented it so far)
  and ``relay_token_redacted_total:<count>`` (the trial's redactions so far).
- ``redact_own_token``: every occurrence of a trial's own token in a request body it admits is
  replaced by ``TOKEN_REDACTED`` before anything else reads the body (the stored ``relay_request``,
  the translation, the gate's secret scan, upstream), and the count is recorded in the
  ``relay_call`` accept's ``ignored`` as ``relay_token_redacted:<count>``. The agent's processes
  can read the token (it is in the CLI's environment), so a tool result may carry it: the trial
  goes on. Every other secret (another trial's token included) still latches at the gate.

- **Endpoints**: ``POST /v1/messages`` (Anthropic Messages, any query string), ``POST
  /v1/responses`` (OpenAI Responses), ``POST /v1/chat/completions`` (passed through), each
  ``stream`` true or false; ``GET /v1/models`` (the run's model, both list shapes) and ``HEAD
  /api/hello`` (Claude Code's probe) served locally and not model calls; anything else 404 in the
  protocol's error shape.
- **Admission**, in order: TLS (the listener's; the runner TD's issuer signs its leaf); the
  trial's relay token, in exactly one of ``Authorization: Bearer`` and ``x-api-key`` (401); the
  trial running and its gate neither latched nor sealed (403); a body of at most 16 MiB (413);
  JSON (400). The relay counts each request it receives for a trial on a model path, admitted or
  refused, up to ``TRIAL_REQUEST_BOUND`` (the spec's ``budget.trial`` requests); past it the relay
  answers 403 and latches the trial as on a spent budget. A request that fails the token check is
  401 with no trial.
- **Translation**: Messages and Responses to one chat-completions body, sent
  through the run's model gate as one logical call (``ModelGate.complete``: the gate's E2EE path
  for a Chutes TEE model, its plaintext path for OpenRouter, the run's model, its limits and
  budgets), and the gate's reply translated back. A ``provider: chutes`` run reaches the gate only
  with its E2EE attestation in place (``gate.e2ee``): the variant's Chutes models are TEE models
  called end to end encrypted, never the plaintext path. OpenRouter's calls carry no ``e2ee``,
  which is the "not attested" label. A Messages ``system`` (top-level, or a system message in
  ``messages``) is rendered as vLLM 0.35's Messages endpoint renders it, for every run: its text
  blocks joined with nothing between them, Claude Code's per-request billing-header block
  (``BILLING_HEADER``) and empty blocks left out, and no system message when nothing is left.
- **The agent's stream is made from the complete reply.** The gate streams an encrypted call from the
  instance and returns the assembled reply (``gate``, "The encrypted call streamed"); OpenRouter's
  is asked for whole. A streaming request gets the stream's head at once (Messages:
  ``message_start`` and ``ping``; Responses: ``response.created`` and ``response.in_progress``),
  then a Messages ``ping`` event, or an SSE comment line on Responses and chat streams, every
  ``KEEPALIVE_SECONDS`` until the reply, then the rest synthesized from the complete reply. The
  reply can take up to the trial gate's call deadline (540 s; a card-mode trial's own, 1,800 s);
  the agent configuration (``chutes_sandboxes_runner.agents``) pins each CLI's timeouts above it.
- **Reasoning** (Messages): a reply's reasoning (``gate.reasoning_of``: ``reasoning_content``,
  else ``reasoning``) reaches the agent as one ``thinking`` block before the text and tool calls,
  ``{type: thinking, thinking, signature}`` (``thinking_signature``), streamed as
  ``content_block_start``, a ``thinking_delta``, a ``signature_delta`` and
  ``content_block_stop``. An assistant turn's ``thinking`` blocks in a request go back to the model
  as that chat message's ``reasoning_content``, joined in order as vLLM's Messages endpoint joins
  them; ``redacted_thinking`` is dropped. A reply without reasoning translates exactly as before.
- **Usage** (Messages): a reply's usage is its chat completion's (``prompt_tokens`` as
  ``input_tokens``, ``completion_tokens`` as ``output_tokens``). A stream's ``message_start`` is
  sent before the reply exists and carries 0 for both; its ``message_delta`` carries both counts,
  as vLLM's Messages stream does, so a client that sizes its context from the last reply's usage
  reads the prompt's tokens there.
- **A reply cut at ``max_tokens``** (``finish_reason`` ``length``): a reply, settled as any
  completed call (its usage as received), whose tool call the cut may have left without a
  complete JSON object of arguments. The relay delivers it as the cut reply it is, that call
  included (``read_reply``'s ``cut``): Messages ``stop_reason`` ``max_tokens``, its thinking,
  text and complete tool calls as in any reply, and the cut call a ``tool_use`` block in its
  place; streamed as vLLM 0.35's Messages stream sends it, ``content_block_start`` with input
  ``{}`` then an ``input_json_delta`` whose ``partial_json`` is the arguments string as received,
  never re-serialized or repaired; not streamed, input ``{}`` (an input is an object).
  Responses, as vLLM 0.35's ``build_response_output_items`` builds them: ``incomplete``
  (``max_output_tokens``), the last output item ``incomplete`` (the last call, or the message
  when there is no call) and the others ``completed``, a function call's arguments as received,
  and a cut custom tool call's input its arguments as received (``decode_custom_tool_input``
  passes through text that does not decode); the chat route as received. Empty or missing
  arguments are ``{}`` as in any reply. Under ``length`` every call whose arguments are not a
  JSON object is carried so, wherever it stands in the reply and whether or not its JSON is
  complete (an array, a string or a number): vLLM 0.35 passes any call's arguments on without
  such a check (its Messages stream's ``partial_json``, its Responses items' ``arguments``).
  Claude Code 2.1.126 turns a
  ``tool_use`` input it cannot parse into ``{}`` (and counts a parse failure), runs the call with
  it, and a tool whose input schema refuses ``{}`` answers with an ``is_error`` ``tool_result``
  (``InputValidationError``); its next request holds that ``tool_use`` with input ``{}`` and that
  result, which translate as any. Malformed arguments with any other ``finish_reason`` are still
  refused (below).
- **Images** (Messages): a user turn's ``image`` block whose source is base64 data reaches the
  model as vLLM 0.35's Messages endpoint maps it (``_convert_image_source_to_url``): a chat
  ``image_url`` part whose URL is ``data:<media_type>;base64,<data>``. A user turn holding an image
  becomes one user message of its text and image parts in block order (empty text blocks left
  out); a ``tool_result``'s images follow its tool message as a user message of their own
  (``_convert_user_tool_result``). Images are offered only for a run whose model is called end to
  end encrypted (its gate has ``e2ee``; ``IMAGES_NOT_OFFERED``), and the gate is told the body
  holds them (``complete``'s ``images``). Every image is checked before any gate call: its media
  type is image/png, image/jpeg, image/gif or image/webp, its data is canonical base64 (the
  gate's own check, ``gate.image_url_of``) of at most ``MAX_IMAGE_BYTES`` (5 MiB) decoded, a
  request holds at most ``MAX_IMAGES`` (100), and the run's admitted requests carry at most
  ``MAX_RUN_IMAGE_BYTES`` (1 GiB) decoded in all (``Relay.image_bytes``; each request's images
  count, a repeated image again). A check that fails, an image whose source is a URL or a file,
  an image in a system or assistant turn and a ``document`` block are each a 400
  ``invalid_request_error`` before any gate call (a ``refused`` call; nothing latches). The chat
  completions route refuses a content part that is not text the same way (``chat_body``); the
  Responses ``input_image`` part is refused, and a user turn without an image translates
  to its text. A translated body over the gate's 16 MiB bound (as the gate serializes it)
  is a 413 before any gate call (``_translated_size_ok``), where the gate would latch.
- **Card mode** (a trial whose gate has ``card_mode``): the trial's calls answer as vLLM 0.35
  serving the run's context window (``gate.context_window``) would (``card_decision``), from the
  reply's ``usage``:
  - prompt plus completion within the window: the reply is delivered (a sample that stopped
    inside the clamp that server sets, window - prompt, is one of that server's);
  - past it: the reply is not delivered, and the same request goes through the gate once more,
    a logical call of its own, with ``max_tokens`` window - prompt (the gate's caps still apply);
    that reply is delivered, whatever its length (nothing is sent again once the agent left a
    stream; the CLIs' timeouts cover both calls, ``agents.timeout_ms``). The trial's records then
    hold two completed ``model_call``s: the first with ``delivered`` null (the relay received it
    and gave the agent nothing of it), the second delivering, and the ``relay_call`` outcome names
    the second;
  - a prompt over the window, or filling it: that server's 400 ``invalid_request_error`` (a
    stream: its ``error`` event, the head already sent), recorded as a ``delivered`` call with
    that status (the gate's call completed: nothing latches, no call failed). Claude Code
    answers a stream's error event by sending the same request again without streaming; the
    trial's next request whose chat body is the refused one's but for its sampling fields
    (``repeat_key``) gets the same 400 at once, with no gate call (a ``refused`` call), so a
    refusal costs one model call.
- **Card mode: vLLM's translation** (``messages_to_chat``'s and the Messages renders' ``vllm``,
  a card-mode trial's): its Messages requests reach the model as vLLM 0.35's Messages endpoint
  (``vllm/entrypoints/anthropic/serving.py``) builds its chat request, so the chute's chat layer,
  the same vLLM 0.35 chat path, renders them as that server does:
  - a turn's text blocks: empty ones dropped; one left, its text as a string; more, a list of
    text parts (the chat layer renders the list; the relay's own translation joins them with a
    blank line); a user turn of blocks with no content left gives no user message (a turn whose
    content is a string goes as that string, even ``""``);
  - a ``tool_result``: no marker for ``is_error`` (vLLM reads none); a list's text items joined
    with one newline, empty ones kept, items of other types dropped; null content ``""``; a
    missing ``tool_use_id`` ``""``;
  - ``output_config.effort`` as ``reasoning_effort`` (an effort vLLM does not take is refused),
    then ``thinking``: ``disabled`` or ``between_tools`` sets ``reasoning_effort`` ``"none"``,
    ``enabled`` sets ``thinking_token_budget`` from its ``budget_tokens``, ``adaptive`` nothing;
    a thinking configuration vLLM's validation refuses (another type, an ``enabled`` budget below
    1,024 or not below ``max_tokens``) is refused;
  - a tool: ``type: object`` added to a schema without a type, ``strict`` passed on;
  - the reply: vLLM's ``stop_reason`` and ``stop_sequence``, in its order (``vllm_stop``:
    ``max_tokens`` when cut, none on a finish but ``stop`` and ``tool_calls``, ``tool_use`` with
    tool calls, ``stop_sequence`` and the string when one matched, ``tool_use`` on
    ``tool_calls``, else ``end_turn``); a whole reply with no content carries one empty text
    block.
  Everything else of the translation equals vLLM's (tool calls'
  arguments, system blocks and their billing header, inline system messages, images, stop
  sequences, sampling fields, ids, usage); ``count_tokens`` stays unoffered.
- **The model's own 400**: an encrypted call the model's server refused with 400
  (``gate.ModelRefused``; the gate's module docstring, "An upstream 400 on the encrypted path") is
  answered as that server answers it, a 400 ``invalid_request_error`` (a stream: its ``error``
  event, the head already sent), with the server's own message when the gate opened the answer,
  else ``MODEL_REFUSED``; it is recorded as a ``delivered`` call with that status, as a card-mode
  context refusal is, and the trial is not latched. A card-mode trial keeps it under the
  request's ``repeat_key`` too, so Claude Code's repeat without streaming gets it at once.
- **Errors**: a trial the gate latched or sealed, a spent budget, a 529 that
  lasted to the deadline, no attested instance and an outcome the gate settled unknown are all 403
  (the gate latches the trial on each: Messages ``permission_error``, Responses and chat
  ``insufficient_quota``), so a CLI stops instead of retrying into a latched trial; malformed tool
  arguments are 502 ``api_error`` (but for a reply cut at ``max_tokens``, above); any other gate
  refusal is 500.
- **Recording parity** (the shared module's record v5 runner chains): every
  ``POST`` to a model path gives one ``relay_call`` accept and outcome in the runner's chain
  (``RecordRelayLog``: the run's ``Recorder``, write before send), admitted or refused, with the
  bodies ``relay_request`` (the agent's bytes, stored before the accept) and ``model_delivered``
  (the bytes the agent received, stored before a ``delivered`` outcome); the gate's ``model_call``
  wire attempts carry ``via: "relay"`` and the relay's ``logical_call_id``. A request whose accept
  cannot be stored and appended is never sent to the gate (the trial latches ``store_failed``,
  403); a reply whose outcome cannot be recorded is never delivered (500). A request no trial's
  token admits is recorded with ``trial_id`` null, up to ``TRIAL_REQUEST_BOUND`` such requests
  per run (past it: 401, not recorded). ``MemoryRelayLog`` keeps the same records in memory for
  the tests and the local qualification.
- **The listener's bounds**. A connection is counted from the moment it is accepted, before its TLS
  handshake. Until a request carrying a trial's token ties it to that trial it is unadmitted: it
  must reach that request within ``UNADMITTED_READ_SECONDS`` (30 s) of being accepted, its TLS
  handshake, every head and every body included, or it is closed; a body it sends is at most
  ``UNADMITTED_BODY_BYTES`` (1 MiB; a longer one is 413 and the connection closes, the body unread
  and so unrecorded). Any request carrying a trial's token ties its connection to that trial
  (``Relay.attach_head``, when its head is read, before its body): a ``HEAD /api/hello``, ``GET
  /v1/models``, a model call or a request to a path not offered alike. A trial holds at most
  ``TRIAL_CONNECTIONS`` connections at once: a request that would tie one more is 429 and closes
  its connection, its body read only under the 1 MiB bound (a model call is then recorded as a
  refused ``relay_call``, counted in the trial's request bound); a request on a connection of
  another trial is 403, its body under the same bound. A tied connection keeps HTTP/1.1
  keep-alive, waiting for its next request up to ``ADMITTED_IDLE_SECONDS`` (600 s, above the
  gate's 540 s ``CALL_DEADLINE``; for a trial whose gate has a call deadline of its own, that
  deadline plus ``IDLE_MARGIN_SECONDS`` when longer: ``Relay.idle_seconds``), and its trial's
  request bodies are read within that, at most 16 MiB each. A connection that ends gives its
  place back. Run-wide: while more than
  ``UNADMITTED_CONNECTIONS`` (64) connections are unadmitted, a request carrying no trial's token
  on an unadmitted connection is answered 503 and its connection closed, its body unread and
  unrecorded, so only a token-free connection meets that answer; past ``UNADMITTED_CEILING``
  (128) unadmitted connections, or past ``UNADMITTED_PER_SOURCE`` (16) from the new connection's
  own source address (an agent TD's), a newly accepted connection is closed at once, before its
  TLS handshake (one trial's tools cannot fill the ceiling for every trial).
  Whether OpenShell's supervisor opens its upstream relay connection only after it has
  read a request (which then carries the injected token) decides whether a trial's own tools can
  hold untied connections at all. Request bodies held at once: at most 1 MiB per unadmitted connection (128 MiB over
  the ceiling's 128) and 16 MiB per tied connection (512 MiB per running trial over its 32).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import dataclasses
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import socket
import ssl
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss

LOG = logging.getLogger("chutes_sandboxes_runner.relay")
MESSAGES = "anthropic-messages"
RESPONSES = "openai-responses"
CHAT = "openai-chat"
MODEL_PATHS = {"/v1/messages": MESSAGES, "/v1/responses": RESPONSES, "/v1/chat/completions": CHAT}
MAX_BODY_BYTES = gate_module.MAX_BODY_BYTES
MAX_HEADER_BYTES = 64 * 1024
TRIAL_REQUEST_BOUND = gate_module.TRIAL_BUDGET.requests
KEEPALIVE_SECONDS = 15.0
# The listener's bounds (module docstring, "The listener's bounds").
UNADMITTED_READ_SECONDS = 30.0
UNADMITTED_BODY_BYTES = 1024 * 1024
ADMITTED_IDLE_SECONDS = 600.0
# A tied connection's wait above its trial's own call deadline (``Relay.idle_seconds``).
IDLE_MARGIN_SECONDS = 60.0
TRIAL_CONNECTIONS = 32
UNADMITTED_CONNECTIONS = 64
UNADMITTED_CEILING = 128
UNADMITTED_PER_SOURCE = 16
TOKEN_BYTES = 32
# What replaces a trial's own token in a request body it admits (``Relay.redact_own_token``), and
# the ``relay_call`` accept's ``ignored`` name that counts the replacements.
TOKEN_REDACTED = "[relay-token]"  # noqa: S105 - a marker, not a credential
TOKEN_REDACTED_NAME = "relay_token_redacted"  # noqa: S105 - a record name, not a credential
# The ``ignored`` names of a trial's token presented from another address than the one it is bound
# to (``Relay.bind_token_source``), and the gate's latch cause then (a cause the gate does not name
# in the trial's result, so its message is the bare "the model gate latched").
TOKEN_FOREIGN_NAME = "relay_token_foreign"  # noqa: S105 - a record name, not a credential
TOKEN_REDACTED_TOTAL_NAME = "relay_token_redacted_total"  # noqa: S105 - a record name
FOREIGN_LATCH_CAUSE = "relay token from another address"
MAX_STOP_SEQUENCES = 4
# Claude Code's first system block ("x-anthropic-billing-header: cc_version=...; cch=...;"), whose
# value changes with every request: left out of the translation as vLLM 0.35's Messages endpoint
# leaves it out (``vllm/entrypoints/anthropic/serving.py``: ``_convert_system_message`` and
# ``_extract_system_text``, a text block whose text starts with it), which also keeps the
# provider's prefix cache usable across a trial's calls.
BILLING_HEADER = "x-anthropic-billing-header"
SERVER_TOOL_PREFIXES = (
    "web_search",
    "web_fetch",
    "bash_",
    "text_editor",
    "computer_",
    "code_execution",
)
RESPONSES_BUILTIN_TOOLS = frozenset(
    {
        "web_search",
        "web_search_preview",
        "file_search",
        "local_shell",
        "image_generation",
        "code_interpreter",
        "computer_use_preview",
        "mcp",
    }
)
MESSAGES_IGNORED = ("top_k", "metadata", "thinking", "service_tier")
# A card-mode trial's Messages requests are translated as vLLM 0.35's Messages endpoint translates
# them (module docstring, "Card mode: vLLM's translation"): these fields are then read, not ignored.
MESSAGES_VLLM_READ = ("thinking", "output_config")
# vLLM 0.35's Anthropic efforts (``vllm/entrypoints/anthropic/protocol.py``, ``AnthropicEffort``).
VLLM_EFFORTS = ("low", "medium", "high", "xhigh", "max")
# The thinking types vLLM 0.35 turns thinking off for (``serving.py`` ``_handle_thinking``), and the
# reasoning effort it then sets (its ``DisabledThinkingEffortResolver``'s default, ``"none"``).
VLLM_THINKING_OFF = ("disabled", "between_tools")
VLLM_THINKING_OFF_EFFORT = "none"
# vLLM 0.35's thinking configurations (``protocol.py`` ``AnthropicThinkingConfig``) and the least
# budget it takes for ``enabled`` (``budget_tokens: int = Field(ge=1024)``).
VLLM_THINKING_TYPES = ("enabled", "disabled", "adaptive", "between_tools")
VLLM_THINKING_MIN_BUDGET = 1024
RESPONSES_IGNORED = (
    "store",
    "include",
    "reasoning",
    "prompt_cache_key",
    "metadata",
    "service_tier",
    "truncation",
)
STOP_REASONS = {
    "stop": "end_turn",
    "length": "max_tokens",
    "tool_calls": "tool_use",
    "content_filter": "refusal",
}
MALFORMED_ARGUMENTS = "the model returned malformed tool arguments"
# A reply cut at max_tokens (module docstring, "A reply cut at ``max_tokens``").
CUT_FINISH = "length"
# Images (module docstring, "Images"): the media types offered, the bound on one image's decoded
# bytes and on a request's images.
IMAGE_MEDIA_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGES = 100
# The decoded image bytes a run's requests may carry in all (``Relay.image_bytes``).
MAX_RUN_IMAGE_BYTES = 1024 * 1024 * 1024
DOCUMENTS_REFUSED = "documents are not offered by the relay"
IMAGES_NOT_OFFERED = "images are offered for a run whose model is called end to end encrypted only"
RUN_IMAGES_SPENT = "the run's image allowance (1 GiB decoded) is spent"
CHAT_PARTS_REFUSED = (
    "the chat completions route offers text content parts only; images are offered on /v1/messages"
)
# The bytes the gate adds to a translated body before its own 16 MiB check (``stream``, the
# clamped ``max_tokens``): a body within ``MAX_BODY_BYTES`` less this never meets that check.
TRANSLATED_MARGIN_BYTES = 256
# The message of the model's own 400 (module docstring, "The model's own 400").
MODEL_REFUSED = (
    "the model's server refused the request (HTTP 400); its error detail is encrypted end to end "
    "and cannot be shown"
)
TOKEN_PLACEHOLDER = "openshell:resolve:env:"  # noqa: S105 - OpenShell's placeholder prefix
RELAY_BODY = "relay_request"
DELIVERED_BODY = "model_delivered"
MAX_RECORDED_NAMES = 256  # the shared module's MAX_RELAY_NAMES (a record's ignored, dropped_tools)
MAX_REQUESTED_MODEL = 256


def mint_token() -> str:
    """A per-trial relay token: 32 random bytes, base64url without
    padding. It is not a model key; it lets the trial's agent call this relay for that trial."""
    return base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).rstrip(b"=").decode("ascii")


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def redact_token(body: bytes, token: str) -> tuple[bytes, int]:
    """``body`` with every occurrence of ``token`` (its bytes as sent, base64url) replaced by
    ``TOKEN_REDACTED``, and the count."""
    needle = token.encode("utf-8")
    count = body.count(needle) if needle else 0
    if not count:
        return body, 0
    return body.replace(needle, TOKEN_REDACTED.encode("ascii")), count


def in_networks(source: str | None, networks: Sequence[ipaddress.IPv4Network]) -> bool:
    """Whether ``source`` (a peer address as the listener reads it) is an IPv4 address in one of
    ``networks``; a missing or unparseable address is in none."""
    try:
        address = ipaddress.IPv4Address(source) if isinstance(source, str) else None
    except ValueError:
        address = None
    return address is not None and any(address in network for network in networks)


class RelayError(Exception):
    """A refusal the relay answers in the protocol's error shape."""

    def __init__(self, status: int, kind: str, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.kind = kind
        self.code = code
        self.message = message


def _bad(message: str) -> RelayError:
    return RelayError(400, "invalid_request_error", message)


# ------------------------------------------------------------------ Messages <-> chat


def _not_offered(kind: Any, where: str) -> None:
    """Refuses an ``image`` block where images are not offered (any turn but a user turn) and a
    ``document`` block (offered nowhere)."""
    if kind == "image":
        raise _bad(f"{where} holds an image; images are offered in user turns only")
    if kind == "document":
        raise _bad(DOCUMENTS_REFUSED)


def _text_of(blocks: Any, where: str) -> str:
    """The text of a string or a list of text blocks (``image`` and ``document`` refused)."""
    if isinstance(blocks, str):
        return blocks
    if not isinstance(blocks, list):
        raise _bad(f"{where} is a string or a list of blocks")
    parts = []
    for block in blocks:
        if not isinstance(block, Mapping):
            raise _bad(f"{where} holds a block that is not an object")
        kind = block.get("type")
        _not_offered(kind, where)
        if kind != "text" or not isinstance(block.get("text"), str):
            raise _bad(f"{where} holds a {kind!r} block")
        parts.append(block["text"])
    return "\n\n".join(parts)


def _image_part(block: Mapping[str, Any], where: str, images: list[int] | None) -> dict[str, Any]:
    """A user turn's ``image`` block as vLLM 0.35's Messages endpoint maps a base64 source
    (``_convert_image_source_to_url``): the chat part ``{type: image_url, image_url: {url:
    "data:<media_type>;base64,<data>"}}``, the data as sent. Checked first (module docstring,
    "Images"): images offered for the trial (``images`` None: not offered, the run's model is not
    end-to-end encrypted), a base64 source of an offered media type whose data is valid base64 of
    at most ``MAX_IMAGE_BYTES`` decoded, a part the gate's own check takes
    (``gate.image_url_of``), and at most ``MAX_IMAGES`` in the request (``images`` holds the
    decoded sizes of the request's images so far)."""
    if images is None:
        raise _bad(IMAGES_NOT_OFFERED)
    source = block.get("source")
    if not isinstance(source, Mapping) or source.get("type") != "base64":
        raise _bad(
            f"{where} holds an image whose source is not base64 data; url and file sources are "
            "not offered by the relay"
        )
    media = source.get("media_type")
    if media not in IMAGE_MEDIA_TYPES:
        offered = ", ".join(IMAGE_MEDIA_TYPES[:-1]) + " or " + IMAGE_MEDIA_TYPES[-1]
        raise _bad(f"{where} holds an image whose media_type is not {offered}")
    data = source.get("data")
    try:
        if not isinstance(data, str) or not data:
            raise ValueError("no data")
        size = len(base64.b64decode(data, validate=True))
    except (binascii.Error, ValueError):
        raise _bad(f"{where} holds an image whose data is not valid base64") from None
    part = {"type": "image_url", "image_url": {"url": f"data:{media};base64,{data}"}}
    if gate_module.image_url_of(part) is None:
        # The gate's own form (canonical base64: whole groups of four, at most two padding
        # characters), which a lenient decode does not hold every input to.
        raise _bad(f"{where} holds an image whose data is not valid base64")
    if size > MAX_IMAGE_BYTES:
        raise _bad(
            f"{where} holds an image of {size} bytes decoded, over the {MAX_IMAGE_BYTES}-byte bound"
        )
    images.append(size)
    if len(images) > MAX_IMAGES:
        raise _bad(f"a request holds at most {MAX_IMAGES} images")
    return part


def _tool_result(
    content: Any, where: str, images: list[int] | None
) -> tuple[str, list[dict[str, Any]]]:
    """A user turn's ``tool_result`` content: its text (``_text_of``'s join) and its images'
    chat parts (``_image_part``), in their order. vLLM 0.35 joins a tool result's text blocks with
    one newline; the relay keeps its own join of two."""
    if not isinstance(content, list):
        return _text_of(content, where), []
    texts: list[Any] = []
    shown: list[dict[str, Any]] = []
    for block in content:
        if isinstance(block, Mapping) and block.get("type") == "image":
            shown.append(_image_part(block, where, images))
        else:
            texts.append(block)
    return _text_of(texts, where), shown


def _vllm_tool_result(
    content: Any, where: str, images: list[int] | None
) -> tuple[str, list[dict[str, Any]]]:
    """A user turn's ``tool_result`` content as vLLM 0.35's Messages endpoint renders it
    (``serving.py`` ``_convert_user_tool_result``): a string as it is; a list's ``text`` items
    joined with one newline (empty ones kept), its ``image`` items as chat parts (``_image_part``,
    the relay's checks), any other item dropped; null, absent or an empty list ``""``."""
    if isinstance(content, str):
        return content, []
    if not isinstance(content, list):
        return "", []
    texts: list[str] = []
    shown: list[dict[str, Any]] = []
    for item in content:
        if not isinstance(item, Mapping):
            continue
        kind = item.get("type")
        if kind == "text":
            text = item.get("text", "")
            texts.append(text if isinstance(text, str) else str(text))
        elif kind == "image":
            shown.append(_image_part(item, where, images))
    return "\n".join(texts), shown


def _vllm_content(parts: list[dict[str, Any]]) -> str | list[dict[str, Any]] | None:
    """A turn's content parts as vLLM 0.35's Messages endpoint sends them (``serving.py``, the
    content of a converted message): none, ``None``; one text part, its text as a string;
    otherwise the list of parts (the chute's chat layer renders it, as it renders vLLM's)."""
    if not parts:
        return None
    if len(parts) == 1 and parts[0]["type"] == "text":
        return str(parts[0]["text"])
    return parts


def _vllm_thinking(body: Mapping[str, Any], out: dict[str, Any]) -> None:
    """``output_config.effort`` then ``thinking``, in vLLM 0.35's order (``serving.py``
    ``_handle_output_config`` then ``_handle_thinking``): the effort as ``reasoning_effort``;
    thinking ``disabled`` or ``between_tools`` sets ``reasoning_effort`` ``"none"`` over it;
    ``enabled`` with a budget sets ``thinking_token_budget``; ``adaptive`` sets nothing. An effort
    vLLM does not take is refused, as its request validation refuses it."""
    config = body.get("output_config")
    if config is not None:
        if not isinstance(config, Mapping):
            raise _bad("output_config is an object")
        effort = config.get("effort")
        if effort is not None:
            if effort not in VLLM_EFFORTS:
                raise _bad("output_config.effort is low, medium, high, xhigh or max")
            out["reasoning_effort"] = effort
    thinking = body.get("thinking")
    if thinking is None:
        return
    # vLLM's request validation: a configuration of its types, an ``enabled`` budget of at least
    # ``VLLM_THINKING_MIN_BUDGET`` and below ``max_tokens`` (``validate_thinking_budget``).
    if not isinstance(thinking, Mapping) or thinking.get("type") not in VLLM_THINKING_TYPES:
        raise _bad("thinking is enabled, disabled, adaptive or between_tools")
    kind = thinking["type"]
    if kind in VLLM_THINKING_OFF:
        out["reasoning_effort"] = VLLM_THINKING_OFF_EFFORT
    elif kind == "enabled":
        budget = thinking.get("budget_tokens")
        if type(budget) is not int or budget < VLLM_THINKING_MIN_BUDGET:
            raise _bad(
                f"thinking.budget_tokens is an integer of at least {VLLM_THINKING_MIN_BUDGET}"
            )
        limit = body.get("max_tokens")
        if type(limit) is int and budget >= limit:
            raise _bad("thinking.budget_tokens must be less than max_tokens")
        out["thinking_token_budget"] = budget


def messages_to_chat(
    body: Any,
    model: str,
    *,
    images_offered: bool = True,
    image_sizes: list[int] | None = None,
    vllm: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """An Anthropic Messages request as one chat-completions body
    and the request fields it ignores. ``images_offered`` False refuses every image (module
    docstring, "Images"); ``image_sizes``, when given, receives each image's decoded size.
    ``vllm`` (a card-mode trial's): as vLLM 0.35's Messages endpoint translates it (module
    docstring, "Card mode: vLLM's translation")."""
    if not isinstance(body, Mapping):
        raise _bad("the body is a JSON object")
    messages: list[dict[str, Any]] = []
    # The decoded sizes of the request's images (``_image_part``), or None: not offered.
    images: list[int] | None = None
    if images_offered:
        images = image_sizes if image_sizes is not None else []
    read = MESSAGES_VLLM_READ if vllm else ()
    ignored = sorted(
        {name for name in body if name in MESSAGES_IGNORED and name not in read}
        | {
            name
            for name in body
            if name
            not in (
                "model",
                "messages",
                "system",
                "tools",
                "tool_choice",
                "max_tokens",
                "stop_sequences",
                "temperature",
                "top_p",
                "stream",
                *MESSAGES_IGNORED,
                *read,
            )
        }
    )
    system = body.get("system")
    if system:
        text = _system_text(system)
        if text:
            messages.append({"role": "system", "content": text})
    turns = body.get("messages")
    if not isinstance(turns, list):
        raise _bad("messages is a list")
    for index, turn in enumerate(turns):
        where = f"messages[{index}]"
        if not isinstance(turn, Mapping) or turn.get("role") not in ("user", "assistant", "system"):
            raise _bad(f"{where} is a user, assistant or system message")
        content = turn.get("content")
        if vllm and isinstance(content, str) and turn["role"] != "system":
            # vLLM's Messages endpoint: a string content goes as it is, even ``""``.
            messages.append({"role": turn["role"], "content": content})
            continue
        blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
        if not isinstance(blocks, list):
            raise _bad(f"{where}.content is a string or a list of blocks")
        if turn["role"] == "system":
            # Claude Code 2.1.327 sends system text inside messages too (qualified locally):
            # a chat system message at its place.
            text = _inline_system_text(blocks, where)
            if text:
                messages.append({"role": "system", "content": text})
        elif turn["role"] == "user":
            messages += _user_turn(blocks, where, images, vllm=vllm)
        else:
            messages.append(_assistant_turn(blocks, where, vllm=vllm))
    out: dict[str, Any] = {"model": model, "messages": messages}
    tools = body.get("tools")
    if tools:
        out["tools"] = [_messages_tool(tool, vllm=vllm) for tool in tools]
    choice = body.get("tool_choice")
    if isinstance(choice, Mapping):
        kind = choice.get("type")
        if kind == "auto":
            out["tool_choice"] = "auto"
        elif kind == "any":
            out["tool_choice"] = "required"
        elif kind == "tool" and isinstance(choice.get("name"), str):
            out["tool_choice"] = {"type": "function", "function": {"name": choice["name"]}}
        elif kind == "none":
            out["tool_choice"] = "none"
        else:
            raise _bad("tool_choice is auto, any, tool or none")
        if choice.get("disable_parallel_tool_use") is True:
            out["parallel_tool_calls"] = False
    if "max_tokens" in body:
        if type(body["max_tokens"]) is not int or body["max_tokens"] < 1:
            raise _bad("max_tokens is a positive integer")
        out["max_tokens"] = body["max_tokens"]
    stops = body.get("stop_sequences")
    if stops:
        if not isinstance(stops, list) or len(stops) > MAX_STOP_SEQUENCES:
            raise _bad(f"stop_sequences lists at most {MAX_STOP_SEQUENCES} strings")
        out["stop"] = list(stops)
    for name in ("temperature", "top_p"):
        if name in body:
            out[name] = body[name]
    if vllm:
        _vllm_thinking(body, out)
    return out, ignored


def _system_text(system: Any) -> str:
    """The top-level ``system`` as vLLM 0.35's Messages endpoint renders it
    (``vllm/entrypoints/anthropic/serving.py``, ``_convert_system_message``): a string as it is;
    a list's text blocks joined with nothing between them, each empty one and each opening with
    ``BILLING_HEADER`` left out. ``""`` gives no system message."""
    if isinstance(system, str):
        return system
    if not isinstance(system, list):
        raise _bad("system is a string or a list of text blocks")
    parts = []
    for block in system:
        if not isinstance(block, Mapping) or block.get("type") != "text":
            raise _bad("system holds only text blocks")
        text = str(block.get("text", ""))
        if text and not text.startswith(BILLING_HEADER):
            parts.append(text)
    return "".join(parts)


def _inline_system_text(blocks: list[Any], where: str) -> str:
    """A system message inside ``messages`` as vLLM 0.35's Messages endpoint renders it
    (``_extract_system_text``): its text blocks joined with nothing between them, each empty one
    and each opening with ``BILLING_HEADER`` left out (other block types refused, as
    ``_text_of`` refuses them). ``""`` gives no message."""
    _text_of(blocks, where)  # the blocks' check
    return "".join(
        block["text"]
        for block in blocks
        if block["text"] and not block["text"].startswith(BILLING_HEADER)
    )


def _user_turn(
    blocks: list[Any], where: str, images: list[int] | None, *, vllm: bool = False
) -> list[dict[str, Any]]:
    """A user turn as chat messages: each ``tool_result`` a tool message (followed by a user
    message of its images, when it holds any), then the turn's own text as one user message, its
    text blocks joined; a turn holding an image gives that message as its text and image parts in
    block order, empty text blocks left out (module docstring, "Images"). ``vllm``: as vLLM 0.35's
    Messages endpoint gives it (module docstring, "Card mode: vLLM's translation"): a tool result
    as ``_vllm_tool_result`` renders it, with no error marker; the turn's own content its
    non-empty parts (``_vllm_content``), and no user message when none is left."""
    tools: list[dict[str, Any]] = []
    text: list[str] = []
    parts: list[dict[str, Any]] = []
    shown = False
    for block in blocks:
        if not isinstance(block, Mapping):
            raise _bad(f"{where} holds a block that is not an object")
        kind = block.get("type")
        if kind == "tool_result":
            content = block.get("content", "")
            if vllm:
                # vLLM 0.35 reads no ``is_error``: the result goes as it is, unmarked.
                result, result_images = _vllm_tool_result(content, f"{where} tool_result", images)
                use_id = block.get("tool_use_id")
                call_id = "" if use_id is None else str(use_id)
            else:
                result, result_images = _tool_result(content, f"{where} tool_result", images)
                if block.get("is_error") is True:
                    result = "[tool error] " + result
                call_id = str(block.get("tool_use_id"))
            tools.append({"role": "tool", "tool_call_id": call_id, "content": result})
            if result_images:
                tools.append({"role": "user", "content": result_images})
        elif kind == "text":
            text.append(str(block.get("text", "")))
            if text[-1]:
                parts.append({"type": "text", "text": text[-1]})
        elif kind == "image":
            parts.append(_image_part(block, where, images))
            shown = True
        elif kind == "document":
            raise _bad(DOCUMENTS_REFUSED)
        else:
            raise _bad(f"{where} holds a {kind!r} block")
    out = list(tools)
    if vllm:
        content = _vllm_content(parts)
        if content is not None:
            out.append({"role": "user", "content": content})
    elif shown:
        out.append({"role": "user", "content": parts})
    elif text:
        out.append({"role": "user", "content": "\n\n".join(text)})
    return out


def _assistant_turn(blocks: list[Any], where: str, *, vllm: bool = False) -> dict[str, Any]:
    """An assistant turn as one chat message: its text, its tool calls and, when it holds
    ``thinking`` blocks, their text as ``reasoning_content`` (module docstring, "Reasoning").
    ``vllm``: its text as vLLM 0.35's Messages endpoint gives it, the non-empty text blocks as
    ``_vllm_content`` sends them."""
    text: list[str] = []
    calls: list[dict[str, Any]] = []
    reasoning: list[str] = []
    for block in blocks:
        if not isinstance(block, Mapping):
            raise _bad(f"{where} holds a block that is not an object")
        kind = block.get("type")
        if kind == "text":
            text.append(str(block.get("text", "")))
        elif kind == "tool_use":
            calls.append(
                {
                    "id": str(block.get("id")),
                    "type": "function",
                    "function": {
                        "name": str(block.get("name")),
                        "arguments": json.dumps(
                            block.get("input") or {}, separators=(",", ":"), ensure_ascii=False
                        ),
                    },
                }
            )
        elif kind == "thinking":
            # vLLM's Messages endpoint: a block whose thinking is null adds nothing; its
            # signature is not read (the relay's own, or any other, is never checked).
            thinking = block.get("thinking")
            if thinking is None:
                continue
            if not isinstance(thinking, str):
                raise _bad(f"{where} holds a thinking block whose thinking is not text")
            reasoning.append(thinking)
        elif kind == "redacted_thinking":
            continue
        elif kind in ("image", "document"):
            _not_offered(kind, where)
        else:
            raise _bad(f"{where} holds a {kind!r} block")
    if vllm:
        content: Any = _vllm_content([{"type": "text", "text": item} for item in text if item])
    else:
        content = "\n\n".join(text) if text else None
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if reasoning:
        message["reasoning_content"] = "".join(reasoning)
    if calls:
        message["tool_calls"] = calls
    return message


def _messages_tool(tool: Any, *, vllm: bool = False) -> dict[str, Any]:
    """A Messages tool as a chat function. ``vllm``: as vLLM 0.35's Messages endpoint gives it
    (``protocol.py`` and ``serving.py``): ``type: object`` added to an object schema without a
    ``type``, and ``strict`` passed on when given."""
    if not isinstance(tool, Mapping):
        raise _bad("a tool is an object")
    kind = tool.get("type")
    if kind not in (None, "custom") or "input_schema" not in tool:
        raise _bad("server tools are not offered by the relay")
    schema = tool["input_schema"]
    if vllm and isinstance(schema, Mapping) and "type" not in schema:
        schema = {**schema, "type": "object"}
    function: dict[str, Any] = {"name": str(tool.get("name")), "parameters": schema}
    if isinstance(tool.get("description"), str):
        function["description"] = tool["description"]
    if vllm and isinstance(tool.get("strict"), bool):
        function["strict"] = tool["strict"]
    return {"type": "function", "function": function}


@dataclass
class Reply:
    """The gate's chat completion read as the relay delivers it (``reasoning``: the message's
    reasoning text, ``gate.reasoning_of``, or None)."""

    text: str
    calls: list[dict[str, Any]]
    finish: str
    prompt_tokens: int
    completion_tokens: int
    reasoning: str | None = None
    # The stop string the reply ended on (the chat choice's ``stop_reason`` when a string).
    stop: str | None = None


def read_reply(data: Any) -> Reply:
    """The first choice of a chat completion; ``RelayError(502)`` for tool arguments that are not
    a JSON object (the stored reply keeps them), but for a reply cut at ``max_tokens``
    (``finish_reason`` ``length``), which carries such a call as cut: ``cut`` true, ``raw`` its
    arguments string as received, ``arguments`` ``{}`` (module docstring, "A reply cut at
    ``max_tokens``"). Empty or missing arguments are ``{}`` under every ``finish_reason``."""
    choice = ((data or {}).get("choices") or [{}])[0] if isinstance(data, Mapping) else {}
    message = choice.get("message") or {}
    finish = str(choice.get("finish_reason") or "stop")
    calls = []
    for call in message.get("tool_calls") or []:
        function = call.get("function") or {}
        raw = function.get("arguments")
        try:
            arguments = json.loads(raw or "{}")
        except (TypeError, ValueError):
            arguments = None
        cut = not isinstance(arguments, dict)
        if cut:
            if finish != CUT_FINISH:
                raise RelayError(502, "api_error", MALFORMED_ARGUMENTS)
            LOG.warning(
                "model relay: a reply cut at max_tokens carries a tool call whose arguments "
                "are incomplete"
            )
        calls.append(
            {
                "id": str(call.get("id") or "call_" + uuid.uuid4().hex[:12]),
                "name": str(function.get("name")),
                "arguments": {} if cut else arguments,
                "raw": (raw if isinstance(raw, str) else "{}") if cut else raw or "{}",
                "cut": cut,
            }
        )
    usage = (data or {}).get("usage") or {}
    content = message.get("content")
    stop = choice.get("stop_reason")
    return Reply(
        text=content if isinstance(content, str) else "",
        calls=calls,
        finish=finish,
        prompt_tokens=int(usage.get("prompt_tokens") or 0),
        completion_tokens=int(usage.get("completion_tokens") or 0),
        reasoning=gate_module.reasoning_of(message),
        stop=stop if isinstance(stop, str) else None,
    )


def vllm_stop(reply: Reply) -> tuple[str | None, str | None]:
    """The ``stop_reason`` and ``stop_sequence`` vLLM 0.35's Messages endpoint gives a reply
    (``serving.py`` ``_to_anthropic_stop_reason``, in its order): ``length``, ``max_tokens``; any
    finish but ``stop`` and ``tool_calls``, none; tool calls (complete: the reply's are parsed),
    ``tool_use``; a matched stop string, ``stop_sequence`` and that string; ``tool_calls``,
    ``tool_use``; else ``end_turn``."""
    if reply.finish == CUT_FINISH:
        return "max_tokens", None
    if reply.finish not in ("stop", "tool_calls"):
        return None, None
    if reply.calls:
        return "tool_use", None
    if reply.stop is not None:
        return "stop_sequence", reply.stop
    if reply.finish == "tool_calls":
        return "tool_use", None
    return "end_turn", None


def thinking_signature(thinking: str) -> str:
    """A ``thinking`` block's ``signature``: the hex sha256 of the thinking text's UTF-8 bytes
    (a lone surrogate passed through). Deterministic, and made of nothing but the text it comes
    with: no key, token, trial or call input, so it reveals nothing the agent does not hold. The
    relay never reads it back (an incoming block's text goes to the model whatever its
    signature), so it carries no authority."""
    return hashlib.sha256(thinking.encode("utf-8", "surrogatepass")).hexdigest()


def messages_reply(
    reply: Reply, model: str, logical: str, *, vllm: bool = False, whole: bool = True
) -> dict[str, Any]:
    """The Messages reply. ``vllm`` (a card-mode trial's): vLLM 0.35's ``stop_reason`` and
    ``stop_sequence`` (``vllm_stop``) and, for a whole (not streamed) reply with no content, one
    empty text block, as its ``messages_full_converter`` gives one."""
    content: list[dict[str, Any]] = []
    if reply.reasoning:
        content.append(
            {
                "type": "thinking",
                "thinking": reply.reasoning,
                "signature": thinking_signature(reply.reasoning),
            }
        )
    if reply.text:
        content.append({"type": "text", "text": reply.text})
    for call in reply.calls:
        content.append(
            {"type": "tool_use", "id": call["id"], "name": call["name"], "input": call["arguments"]}
        )
    if vllm:
        stop_reason, stop_sequence = vllm_stop(reply)
        if whole and not content:
            content.append({"type": "text", "text": ""})
    else:
        stop_reason, stop_sequence = STOP_REASONS.get(reply.finish, "end_turn"), None
    return {
        "id": f"msg_{logical}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": stop_sequence,
        "usage": {
            "input_tokens": reply.prompt_tokens,
            "output_tokens": reply.completion_tokens,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
    }


def sse(event: str | None, data: Mapping[str, Any]) -> bytes:
    head = f"event: {event}\n".encode() if event else b""
    return head + b"data: " + json.dumps(data, separators=(",", ":")).encode() + b"\n\n"


def messages_head(model: str, logical: str) -> bytes:
    start = {
        "type": "message_start",
        "message": {
            "id": f"msg_{logical}",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        },
    }
    return sse("message_start", start) + messages_ping()


def messages_ping() -> bytes:
    return sse("ping", {"type": "ping"})


def messages_rest(reply: Reply, model: str, logical: str, *, vllm: bool = False) -> bytes:
    message = messages_reply(reply, model, logical, vllm=vllm, whole=False)
    calls = iter(reply.calls)  # the tool_use blocks, in order
    out = b""
    for index, block in enumerate(message["content"]):
        if block["type"] == "thinking":
            # As vLLM's and Anthropic's streams: an empty thinking block, its text, then its
            # signature.
            start: dict[str, Any] = {"type": "thinking", "thinking": ""}
            deltas: list[dict[str, Any]] = [
                {"type": "thinking_delta", "thinking": block["thinking"]},
                {"type": "signature_delta", "signature": block["signature"]},
            ]
        elif block["type"] == "text":
            start = {"type": "text", "text": ""}
            deltas = [{"type": "text_delta", "text": block["text"]}]
        else:
            call = next(calls)
            start = {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}
            # A cut call's arguments as received, as vLLM's Messages stream sends them (module
            # docstring, "A reply cut at ``max_tokens``").
            partial = (
                call["raw"] if call["cut"] else json.dumps(block["input"], separators=(",", ":"))
            )
            deltas = [{"type": "input_json_delta", "partial_json": partial}]
        out += sse(
            "content_block_start",
            {"type": "content_block_start", "index": index, "content_block": start},
        )
        for delta in deltas:
            out += sse(
                "content_block_delta",
                {"type": "content_block_delta", "index": index, "delta": delta},
            )
        out += sse("content_block_stop", {"type": "content_block_stop", "index": index})
    out += sse(
        "message_delta",
        {
            "type": "message_delta",
            "delta": {
                "stop_reason": message["stop_reason"],
                "stop_sequence": message["stop_sequence"],
            },
            # Both counts, as vLLM's stream carries them (module docstring, "Usage").
            "usage": {
                "input_tokens": reply.prompt_tokens,
                "output_tokens": reply.completion_tokens,
            },
        },
    )
    return out + sse("message_stop", {"type": "message_stop"})


# ------------------------------------------------------------------ Responses <-> chat


@dataclass
class ResponsesRequest:
    body: dict[str, Any]
    ignored: list[str]
    dropped_tools: list[str]
    custom_tools: frozenset[str]


def _part_text(content: Any, where: str) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        raise _bad(f"{where} is a string or a list of parts")
    parts = []
    for part in content:
        kind = part.get("type") if isinstance(part, Mapping) else None
        if kind in ("input_text", "output_text", "text") and isinstance(part.get("text"), str):
            parts.append(part["text"])
        else:
            raise _bad(f"{where} holds a {kind!r} part")
    return "\n\n".join(parts)


def responses_to_chat(body: Any, model: str) -> ResponsesRequest:
    """An OpenAI Responses request as one chat-completions body,
    the fields it ignores, the built-in tools it drops and the custom tools."""
    if not isinstance(body, Mapping):
        raise _bad("the body is a JSON object")
    if body.get("previous_response_id"):
        raise _bad("previous_response_id is not offered: the relay keeps no state")
    known = {
        "model",
        "input",
        "instructions",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "max_output_tokens",
        "temperature",
        "top_p",
        "text",
        "stream",
        "previous_response_id",
    }
    ignored = sorted({name for name in body if name not in known})
    messages: list[dict[str, Any]] = []
    if body.get("instructions"):
        messages.append({"role": "system", "content": str(body["instructions"])})
    items = body.get("input")
    if isinstance(items, str):
        items = [{"type": "message", "role": "user", "content": items}]
    if not isinstance(items, list):
        raise _bad("input is a string or a list of items")
    custom: set[str] = set()
    tools_out: list[dict[str, Any]] = []
    dropped: list[str] = []
    for tool in body.get("tools") or []:
        kind = tool.get("type") if isinstance(tool, Mapping) else None
        if kind == "function":
            function = {"name": str(tool.get("name")), "parameters": tool.get("parameters") or {}}
            if isinstance(tool.get("description"), str):
                function["description"] = tool["description"]
            tools_out.append({"type": "function", "function": function})
        elif kind == "custom":
            name = str(tool.get("name"))
            custom.add(name)
            description = str(tool.get("description") or "")
            form = tool.get("format")
            if isinstance(form, Mapping) and form.get("type") == "grammar":
                description += (
                    f"\n\nInput grammar ({form.get('syntax')}):\n{form.get('definition')}"
                )
            tools_out.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": description.strip(),
                        "parameters": {
                            "type": "object",
                            "properties": {"input": {"type": "string"}},
                            "required": ["input"],
                            "additionalProperties": False,
                        },
                    },
                }
            )
        else:
            dropped.append(str(kind))
    pending: list[dict[str, Any]] = []

    def flush() -> None:
        if pending:
            messages.append({"role": "assistant", "content": None, "tool_calls": list(pending)})
            pending.clear()

    for index, item in enumerate(items):
        where = f"input[{index}]"
        if not isinstance(item, Mapping):
            raise _bad(f"{where} is an object")
        kind = item.get("type", "message" if "role" in item else None)
        if kind == "reasoning":
            continue
        if kind in ("function_call", "custom_tool_call"):
            if kind == "function_call":
                arguments = str(item.get("arguments") or "{}")
            else:
                arguments = json.dumps({"input": item.get("input", "")}, ensure_ascii=False)
            pending.append(
                {
                    "id": str(item.get("call_id")),
                    "type": "function",
                    "function": {"name": str(item.get("name")), "arguments": arguments},
                }
            )
            continue
        flush()
        if kind == "message":
            role = item.get("role")
            mapped = {
                "system": "system",
                "developer": "system",
                "user": "user",
                "assistant": "assistant",
            }.get(str(role))
            if mapped is None:
                raise _bad(f"{where}.role is system, developer, user or assistant")
            messages.append({"role": mapped, "content": _part_text(item.get("content"), where)})
        elif kind in ("function_call_output", "custom_tool_call_output"):
            output = item.get("output", "")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": str(item.get("call_id")),
                    "content": output if isinstance(output, str) else _part_text(output, where),
                }
            )
        else:
            raise _bad(f"{where} is a {kind!r} item, which the relay does not offer")
    flush()
    out: dict[str, Any] = {"model": model, "messages": messages}
    if tools_out:
        out["tools"] = tools_out
    choice = body.get("tool_choice")
    if choice in ("auto", "none", "required"):
        out["tool_choice"] = choice
    elif isinstance(choice, Mapping) and isinstance(choice.get("name"), str):
        out["tool_choice"] = {"type": "function", "function": {"name": choice["name"]}}
    if isinstance(body.get("parallel_tool_calls"), bool):
        out["parallel_tool_calls"] = body["parallel_tool_calls"]
    if "max_output_tokens" in body and body["max_output_tokens"] is not None:
        if type(body["max_output_tokens"]) is not int or body["max_output_tokens"] < 1:
            raise _bad("max_output_tokens is a positive integer")
        out["max_tokens"] = body["max_output_tokens"]
    for name in ("temperature", "top_p"):
        if body.get(name) is not None:
            out[name] = body[name]
    text = body.get("text")
    form = text.get("format") if isinstance(text, Mapping) else None
    if isinstance(form, Mapping) and form.get("type") == "json_schema":
        out["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                name: form[name] for name in ("name", "schema", "strict") if name in form
            },
        }
    elif text is not None:
        ignored = sorted({*ignored, "text"})
    return ResponsesRequest(out, ignored, sorted(dropped), frozenset(custom))


def responses_output(reply: Reply, logical: str, custom: frozenset[str]) -> list[dict[str, Any]]:
    # A reply cut at max_tokens: its last item ``incomplete``, the others ``completed``, and a cut
    # custom tool call's input its arguments as received, as vLLM 0.35 builds them (module
    # docstring, "A reply cut at ``max_tokens``").
    last = "incomplete" if reply.finish == CUT_FINISH else "completed"
    output: list[dict[str, Any]] = []
    if reply.text:
        output.append(
            {
                "id": f"msg_{logical}",
                "type": "message",
                "status": "completed" if reply.calls else last,
                "role": "assistant",
                "content": [{"type": "output_text", "text": reply.text, "annotations": []}],
            }
        )
    for index, call in enumerate(reply.calls):
        if call["name"] in custom:
            output.append(
                {
                    "id": f"ctc_{logical}_{index}",
                    "type": "custom_tool_call",
                    "status": "completed",
                    "call_id": call["id"],
                    "name": call["name"],
                    "input": (
                        call["raw"] if call["cut"] else str(call["arguments"].get("input", ""))
                    ),
                }
            )
        else:
            output.append(
                {
                    "id": f"fc_{logical}_{index}",
                    "type": "function_call",
                    "status": last if index == len(reply.calls) - 1 else "completed",
                    "call_id": call["id"],
                    "name": call["name"],
                    "arguments": call["raw"],
                }
            )
    return output


def responses_reply(
    reply: Reply, model: str, logical: str, custom: frozenset[str], created: int
) -> dict[str, Any]:
    incomplete = reply.finish == "length"
    out: dict[str, Any] = {
        "id": f"resp_{logical}",
        "object": "response",
        "created_at": created,
        "status": "incomplete" if incomplete else "completed",
        "model": model,
        "output": responses_output(reply, logical, custom),
        "usage": {
            "input_tokens": reply.prompt_tokens,
            "output_tokens": reply.completion_tokens,
            "total_tokens": reply.prompt_tokens + reply.completion_tokens,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 0},
        },
    }
    if incomplete:
        out["incomplete_details"] = {"reason": "max_output_tokens"}
    return out


class _Sequence:
    def __init__(self) -> None:
        self.number = 0

    def event(self, kind: str, **fields: Any) -> bytes:
        data = {"type": kind, "sequence_number": self.number, **fields}
        self.number += 1
        return sse(kind, data)


def responses_head(model: str, logical: str, created: int, sequence: _Sequence) -> bytes:
    start = {
        "id": f"resp_{logical}",
        "object": "response",
        "created_at": created,
        "status": "in_progress",
        "model": model,
        "output": [],
        "usage": None,
    }
    return sequence.event("response.created", response=start) + sequence.event(
        "response.in_progress", response=start
    )


def responses_rest(
    reply: Reply,
    model: str,
    logical: str,
    custom: frozenset[str],
    created: int,
    sequence: _Sequence,
) -> bytes:
    final = responses_reply(reply, model, logical, custom, created)
    out = b""
    for index, item in enumerate(final["output"]):
        if item["type"] == "message":
            text = item["content"][0]["text"]
            out += sequence.event(
                "response.output_item.added",
                output_index=index,
                item={**item, "status": "in_progress", "content": []},
            )
            part = {"type": "output_text", "text": "", "annotations": []}
            ids = {"item_id": item["id"], "output_index": index, "content_index": 0}
            out += sequence.event("response.content_part.added", **ids, part=part)
            out += sequence.event("response.output_text.delta", **ids, delta=text)
            out += sequence.event("response.output_text.done", **ids, text=text)
            out += sequence.event("response.content_part.done", **ids, part={**part, "text": text})
        else:
            custom_call = item["type"] == "custom_tool_call"
            value = item["input"] if custom_call else item["arguments"]
            empty = {**item, "status": "in_progress", ("input" if custom_call else "arguments"): ""}
            out += sequence.event("response.output_item.added", output_index=index, item=empty)
            kind = (
                "response.custom_tool_call_input"
                if custom_call
                else "response.function_call_arguments"
            )
            ids = {"item_id": item["id"], "output_index": index}
            out += sequence.event(f"{kind}.delta", **ids, delta=value)
            done_field = "input" if custom_call else "arguments"
            out += sequence.event(f"{kind}.done", **ids, **{done_field: value})
        out += sequence.event("response.output_item.done", output_index=index, item=item)
    last = "response.incomplete" if final["status"] == "incomplete" else "response.completed"
    return out + sequence.event(last, response=final)


# ------------------------------------------------------------------ chat (passed through)


def chat_body(body: Any, model: str) -> tuple[dict[str, Any], list[str]]:
    """A chat-completions request passed through, its ``stream`` fields and model replaced. A
    content part that is not text is refused here (400, nothing latches): images reach the model
    only through the Messages translation's checks (module docstring, "Images")."""
    if not isinstance(body, Mapping) or not isinstance(body.get("messages"), list):
        raise _bad("the body is a chat-completions request")
    for message in body["messages"]:
        content = message.get("content") if isinstance(message, Mapping) else None
        if isinstance(content, list) and any(
            not isinstance(part, Mapping) or part.get("type") != "text" for part in content
        ):
            raise _bad(CHAT_PARTS_REFUSED)
    out = {k: v for k, v in body.items() if k not in ("stream", "stream_options", "model")}
    out["model"] = model
    return out, []


def chat_reply(data: Mapping[str, Any], model: str, logical: str) -> dict[str, Any]:
    out = dict(data)
    out["model"] = model
    out["id"] = f"chatcmpl-{logical}"
    return out


def chat_rest(data: Mapping[str, Any], model: str, logical: str) -> bytes:
    reply = chat_reply(data, model, logical)
    choice = (reply.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    delta: dict[str, Any] = {"role": "assistant", "content": message.get("content")}
    if message.get("tool_calls"):
        delta["tool_calls"] = [
            {**call, "index": index} for index, call in enumerate(message["tool_calls"])
        ]
    base = {
        "id": reply["id"],
        "object": "chat.completion.chunk",
        "created": reply.get("created", 0),
        "model": model,
    }
    out = sse(None, {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]})
    out += sse(
        None,
        {
            **base,
            "choices": [{"index": 0, "delta": {}, "finish_reason": choice.get("finish_reason")}],
            "usage": reply.get("usage"),
        },
    )
    return out + b"data: [DONE]\n\n"


# ------------------------------------------------------------------ errors


def error_body(protocol: str, error: RelayError) -> bytes:
    """Messages ``{type: error, error: {type, message}}``; Responses and chat
    ``{error: {type, code, message}}``."""
    if protocol == MESSAGES:
        document: dict[str, Any] = {
            "type": "error",
            "error": {"type": error.kind, "message": error.message},
        }
    else:
        kinds = {
            "authentication_error": ("invalid_request_error", "invalid_api_key"),
            "permission_error": ("insufficient_quota", "insufficient_quota"),
            "request_too_large": ("invalid_request_error", "request_too_large"),
            "api_error": ("server_error", "server_error"),
            "not_found_error": ("invalid_request_error", "not_found"),
            "invalid_request_error": ("invalid_request_error", None),
        }
        kind, code = kinds.get(error.kind, (error.kind, error.code))
        document = {"error": {"type": kind, "code": error.code or code, "message": error.message}}
    return json.dumps(document, separators=(",", ":")).encode()


def stream_error(protocol: str, error: RelayError) -> bytes:
    if protocol == MESSAGES:
        return sse(
            "error", {"type": "error", "error": {"type": error.kind, "message": error.message}}
        )
    return sse("error", json.loads(error_body(protocol, error)))


def card_decision(
    prompt_tokens: int, completion_tokens: int, window: int
) -> RelayError | int | None:
    """A card-mode reply against a vLLM 0.35 server with ``--max-model-len window`` (module
    docstring, "Card mode"): None when the reply stands; the ``max_tokens`` that server would have
    served (window - prompt) when the reply ran past the window; or the 400 it answers before any
    output. In vLLM 0.35 a prompt over the window is refused (``renderers/params.py``
    ``_token_len_check``: the tokenizer stops at window + 1 tokens, so the message says "at least"
    that), a prompt that fills it leaves ``max_tokens`` 0 (``entrypoints/serve/utils/api_utils.py``
    ``get_max_tokens`` clamps to window - prompt; ``sampling_params.py`` refuses below 1), and
    every other request is served with ``max_tokens`` clamped to window - prompt. A validation
    error's text carries its parameter and value (``exceptions.py`` ``VLLMValidationError``).
    Numbers only: no request or reply text."""
    if prompt_tokens > window:
        counted = window + 1
        return RelayError(
            400,
            "invalid_request_error",
            f"This model's maximum context length is {window} tokens. However, your prompt "
            f"contains at least {counted} input tokens, which exceeds this limit even without "
            "any output tokens. Please reduce the length of the input prompt. "
            f"(parameter=input_tokens, value={counted})",
        )
    if prompt_tokens == window:
        return RelayError(
            400,
            "invalid_request_error",
            "max_tokens must be at least 1, got 0. (parameter=max_tokens, value=0)",
        )
    if prompt_tokens + completion_tokens <= window:
        return None
    return window - prompt_tokens


# ------------------------------------------------------------------ the record


class RelayLogError(Exception):
    """A ``relay_call`` record (or a body it names) that could not be stored and appended."""


class RelayLog(Protocol):
    def call_id(self) -> str: ...

    async def accept(self, data: dict[str, Any], request: bytes) -> None: ...

    async def outcome(
        self, call_id: str, data: dict[str, Any], delivered: bytes | None
    ) -> None: ...


@dataclass
class MemoryRelayLog:
    """``relay_call`` records and their bodies kept in memory (the tests, the local
    qualification), in the runner chain's data form."""

    records: list[dict[str, Any]] = field(default_factory=list)
    bodies: dict[str, bytes] = field(default_factory=dict)
    calls: int = 0

    def call_id(self) -> str:
        self.calls += 1
        return f"r{self.calls:04d}"

    async def accept(self, data: dict[str, Any], request: bytes) -> None:
        self.bodies[hashlib.sha256(request).hexdigest()] = request
        self.records.append({"kind": "relay_call", "stage": "accept", "data": dict(data)})

    async def outcome(self, call_id: str, data: dict[str, Any], delivered: bytes | None) -> None:
        if delivered is not None:
            self.bodies[hashlib.sha256(delivered).hexdigest()] = delivered
        self.records.append(
            {"kind": "relay_call", "stage": "outcome", "data": {"call_id": call_id, **data}}
        )

    def accepts(self, trial_id: str | None = None) -> list[dict[str, Any]]:
        return [
            r["data"]
            for r in self.records
            if r["stage"] == "accept" and (trial_id is None or r["data"]["trial_id"] == trial_id)
        ]


class RecordRelayLog:
    """``relay_call`` records in the run's chain (the run's ``records.Recorder``; record v5,
    whose runner tables carry the kind) and their bodies through the gate's body store (the sandbox
    API's bodies route): the ``relay_request`` body before the accept, the ``model_delivered`` body
    before a ``delivered`` outcome. Call ids are the recorder's (unique over every runner call
    kind). A failed store or append raises ``RelayLogError``; nothing is retried."""

    def __init__(self, recorder: Any, store: Any) -> None:
        self.recorder = recorder
        self.store = store

    def call_id(self) -> str:
        return str(self.recorder.next_call_id())

    async def _put(self, kind: str, data: bytes) -> None:
        try:
            await self.store.put(kind, data)
        except Exception as exc:  # noqa: BLE001 - any failed PUT: nothing is named unstored
            raise RelayLogError(f"{kind} body not stored ({type(exc).__name__})") from None

    async def _append(self, record: tuple[str, str, dict[str, Any]]) -> None:
        from chutes_sandboxes_runner import records as rec

        try:
            await self.recorder.append(record)
        except rec.RecordError as exc:
            raise RelayLogError(f"relay_call not appended ({exc.code})") from None

    async def accept(self, data: dict[str, Any], request: bytes) -> None:
        await self._put(RELAY_BODY, request)
        await self._append(("relay_call", "accept", dict(data)))

    async def outcome(self, call_id: str, data: dict[str, Any], delivered: bytes | None) -> None:
        if delivered is not None:
            await self._put(DELIVERED_BODY, delivered)
        await self._append(("relay_call", "outcome", {"call_id": call_id, **data}))


def _names_ok(names: Sequence[str]) -> bool:
    """A record's ``ignored`` / ``dropped_tools``: at most 256 distinct names of 1 to 256
    characters (the shared module's bound)."""
    return (
        len(names) <= MAX_RECORDED_NAMES
        and len(set(names)) == len(names)
        and all(isinstance(name, str) and 1 <= len(name) <= 256 for name in names)
    )


def _outcome(
    status: str,
    http_status: int,
    error_type: str | None,
    logical: str | None,
    delivered: bytes | None,
) -> dict[str, Any]:
    return {
        "status": status,
        "http_status": http_status,
        "error_type": error_type,
        "logical_call_id": logical,
        "model_delivered_sha256": hashlib.sha256(delivered).hexdigest() if delivered else None,
        "model_delivered_bytes": len(delivered) if delivered else None,
    }


# ------------------------------------------------------------------ the relay


class TrialGate(Protocol):
    """What the relay uses of a trial's ``ModelGate``; also, read where the gate has them, its
    ``call_deadline`` (``Relay.idle_seconds``), ``card_mode`` and ``context_window`` (the card's
    rule, ``card_decision``)."""

    provider: str
    e2ee: Any
    state: Any

    async def complete(
        self,
        body: dict[str, Any],
        *,
        reply_check: Callable[[Any], str | None] | None = None,
        logical_call_id: str | None = None,
        via: str | None = None,
        images: bool = False,
    ) -> dict[str, Any]: ...


@dataclass
class RelayTrial:
    trial_id: str
    token_digest: bytes
    gate: TrialGate
    requests: int = 0
    latched: bool = False
    closed: bool = False
    # The trial's calls whose ``relay_call`` outcome is not yet recorded (``drain``).
    pending: set[asyncio.Future] = field(default_factory=set)
    # The listener's connections serving the trial now (``TRIAL_CONNECTIONS`` at most).
    connections: int = 0
    # A card-mode trial's last context refusal: the refused request's ``repeat_key`` and the
    # refusal (module docstring, "Card mode").
    card_refused: tuple[str, RelayError] | None = None
    # The trial's token, held only when the relay replaces it in request bodies
    # (``Relay.redact_own_token``), and the replacements so far.
    token: str | None = field(default=None, repr=False)
    redactions: int = 0
    # The peer address the token is bound to (``Relay.bind_token_source``: the first that
    # presented it), and the other addresses that presented it.
    source: str | None = None
    foreign: set[str] = field(default_factory=set)


# The chat fields that never enter the prompt, so never a card-mode refusal (``repeat_key``).
SAMPLING_FIELDS = ("max_tokens", "temperature", "top_p", "stop")


def repeat_key(chat: Mapping[str, Any]) -> str:
    """What a card-mode refusal's repeat is matched on: the sha256 of the translated chat body's
    canonical JSON (sorted keys) without its ``SAMPLING_FIELDS``. A refusal stands on the prompt
    alone (vLLM 0.35 refuses a prompt over or filling the window whatever ``max_tokens`` asks),
    so a repeat with another ``max_tokens`` is the same refusal. The protocol's ``stream`` never
    enters the chat body, nor does Claude Code's per-request billing-header block
    (``BILLING_HEADER``, left out of the translation)."""
    shown = {name: value for name, value in chat.items() if name not in SAMPLING_FIELDS}
    canonical = json.dumps(shown, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass
class Connection:
    """One listener connection: the trial a request carrying its token tied it to (None until
    then), and whether it counts in the run's unadmitted connections (``Relay.accept``)."""

    trial: RelayTrial | None = None
    unadmitted: bool = False
    source: str | None = None  # the peer's address, as the per-source bound counts it


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes = b""
    stream: AsyncIterator[bytes] | None = None


class _Render:
    """The gate's ``reply_check``: renders the bytes the agent receives (the gate stores them as
    ``model_delivered``) and refuses malformed tool arguments. With ``decide`` (a card-mode
    call's rule, ``card_decision``): a reply it refuses renders as that refusal (``refused``: the
    protocol's error bytes; kept in ``refusal``), so the gate's delivered bytes and the relay's
    are the same; a reply that ran past the window renders nothing and keeps the ``max_tokens``
    to send the request again with (``clamp``): the gate records that call completed with nothing
    delivered, and the relay sends it again (``Relay._complete``)."""

    def __init__(
        self,
        render: Callable[[Any], bytes],
        prefix: Callable[[], bytes],
        decide: Callable[[Any], RelayError | int | None] | None = None,
        refused: Callable[[RelayError], bytes] | None = None,
    ) -> None:
        self._render = render
        self._prefix = prefix
        self._decide = decide
        self._refused = refused
        self.rendered: list[bytes] = []
        self.rest: bytes | None = None
        self.malformed = False
        self.refusal: RelayError | None = None
        self.clamp: int | None = None

    def again(self) -> _Render:
        """A render of the same reply form for the clamped re-send (no card decision)."""
        return _Render(self._render, self._prefix)

    def __call__(self, data: Any) -> str | None:
        decision = self._decide(data) if self._decide is not None else None
        self.refusal, self.clamp = None, None
        if isinstance(decision, int):
            self.clamp = decision
            self.rest = None
            return None
        if isinstance(decision, RelayError) and self._refused is not None:
            rest = self._refused(decision)
            self.refusal = decision
        else:
            try:
                rest = self._render(data)
            except RelayError as exc:
                self.malformed = exc.message == MALFORMED_ARGUMENTS
                return exc.message
        self.rest = rest
        self.rendered.append(self._prefix() + rest)
        return None


@dataclass
class _Delivery:
    """The gate call whose reply the agent gets: its render and its logical call id (a card-mode
    clamp's re-send takes the place of the first call); ``images``: the body holds the Messages
    translation's checked images, which the gate is told of (``complete``'s ``images``)."""

    render: _Render
    logical: str
    images: bool = False

    def options(self) -> dict[str, Any]:
        """``complete``'s ``images`` when the body holds images, else nothing (a gate that
        takes no images keeps its call form)."""
        return {"images": True} if self.images else {}


NOT_RECORDED = "the relay could not record the call"
# A streamed call's outcome when the agent closed the stream before the reply (its error type).
CLIENT_CLOSED = "client_closed"


class Relay:
    """The model relay of one runner TD: the run's model and the trials it serves (one token
    each), the keep-alive interval and the ``relay_call`` log."""

    def __init__(
        self,
        *,
        model: str,
        log: RelayLog | None = None,
        keepalive_seconds: float = KEEPALIVE_SECONDS,
        request_bound: int = TRIAL_REQUEST_BOUND,
        clock: Callable[[], float] = time.time,
        unadmitted_read_seconds: float = UNADMITTED_READ_SECONDS,
        admitted_idle_seconds: float = ADMITTED_IDLE_SECONDS,
        trial_connections: int = TRIAL_CONNECTIONS,
        unadmitted_connections: int = UNADMITTED_CONNECTIONS,
        unadmitted_ceiling: int = UNADMITTED_CEILING,
        unadmitted_per_source: int = UNADMITTED_PER_SOURCE,
        source_networks: Sequence[ipaddress.IPv4Network] | None = None,
        bind_token_source: bool = False,
        redact_own_token: bool = False,
        image_bytes_bound: int = MAX_RUN_IMAGE_BYTES,
    ) -> None:
        self.model = model
        # The decoded image bytes the run's admitted Messages requests carried so far, and their
        # bound (module docstring, "Images").
        self.image_bytes = 0
        self.image_bytes_bound = image_bytes_bound
        # The networks a connection's peer must be in (``accept``), or None for any peer: an
        # installed-CLI root-mode run's relay takes private addresses only
        # (``root_mode.PRIVATE_NETWORKS``).
        self.source_networks = tuple(source_networks) if source_networks is not None else None
        # A trial's token bound to the first peer that presents it, and a trial's own token
        # replaced in the bodies it admits (module docstring): root mode's options, off for the
        # variant.
        self.bind_token_source = bind_token_source
        self.redact_own_token = redact_own_token
        self.log: RelayLog = log or MemoryRelayLog()
        self.keepalive_seconds = keepalive_seconds
        self.request_bound = request_bound
        self.unadmitted_read_seconds = unadmitted_read_seconds
        self.admitted_idle_seconds = admitted_idle_seconds
        self.trial_connections = trial_connections
        self.unadmitted_connection_cap = unadmitted_connections
        self.unadmitted_ceiling = unadmitted_ceiling
        self.unadmitted_per_source = unadmitted_per_source
        self._clock = clock
        self._trials: dict[bytes, RelayTrial] = {}
        self.unadmitted = 0  # recorded requests no trial's token admitted (run-wide)
        # Listener connections accepted and not yet tied to a trial (run-wide), handshakes included,
        # and the same count per source address.
        self.unadmitted_connections = 0
        self.unadmitted_by_source: dict[str, int] = {}

    # trials ---------------------------------------------------------------------------------

    def open_trial(self, trial_id: str, token: str, gate: TrialGate) -> None:
        """Serve ``trial_id`` for the holder of ``token`` (minted by ``mint_token`` and sealed to
        the trial's agent TD) through its gate."""
        digest = _token_digest(token)
        if digest in self._trials:
            raise ValueError("a relay token serves one trial")
        if any(trial.trial_id == trial_id for trial in self._trials.values()):
            raise ValueError("a trial has one relay token")
        self._trials[digest] = RelayTrial(
            trial_id, digest, gate, token=token if self.redact_own_token else None
        )

    def close_trial(self, trial_id: str) -> None:
        """The trial's result is stored: its token is refused from now on (403)."""
        for trial in self._trials.values():
            if trial.trial_id == trial_id:
                trial.closed = True

    def serves(self, trial_id: str) -> bool:
        return any(trial.trial_id == trial_id for trial in self._trials.values())

    def idle_seconds(self, trial: RelayTrial | None) -> float:
        """How long a connection tied to ``trial`` waits for its next request and reads its
        trial's bodies: ``admitted_idle_seconds``, or, when the trial's gate has a call deadline
        of its own (a card-mode trial's), that deadline plus ``IDLE_MARGIN_SECONDS`` when
        longer. Read at each wait, so it follows the gate's own setting."""
        idle = self.admitted_idle_seconds
        deadline = getattr(trial.gate, "call_deadline", None) if trial is not None else None
        if isinstance(deadline, int | float) and not isinstance(deadline, bool) and deadline > 0:
            return max(idle, float(deadline) + IDLE_MARGIN_SECONDS)
        return idle

    @staticmethod
    def card_window(trial: RelayTrial) -> int | None:
        """The window of a card-mode trial's context rule (its gate's ``card_mode`` and
        ``context_window``, the run's ``run_limits.max_input_tokens``), else None."""
        gate = trial.gate
        if getattr(gate, "card_mode", False) is not True:
            return None
        window = getattr(gate, "context_window", None)
        return window if type(window) is int and window > 0 else None

    async def drain(self, trial_id: str, timeout: float) -> bool:
        """Close the trial and wait, at most ``timeout`` seconds, until each of its calls has its
        ``relay_call`` outcome recorded (the trial's gate is sealed first by the caller, so each
        ends at once). Whether none is left."""
        self.close_trial(trial_id)
        pending = set()
        for trial in self._trials.values():
            if trial.trial_id == trial_id:
                pending |= trial.pending
        if not pending:
            return True
        _, left = await asyncio.wait(pending, timeout=timeout)
        return not left

    def _trial(
        self, headers: Mapping[str, str], connection: Connection | None = None
    ) -> RelayTrial | None:
        """The trial whose token the request carries, or None. With ``bind_token_source`` and a
        listener ``connection``: the token is bound to the first peer address that presents it,
        and another address presenting it ends the trial (``_foreign``)."""
        trial = self._trial_of(headers)
        if (
            trial is None
            or not self.bind_token_source
            or connection is None
            or connection.source is None
        ):
            return trial
        if trial.source is None:
            trial.source = connection.source
        elif trial.source != connection.source:
            self._foreign(trial, connection.source)
        return trial

    @staticmethod
    def _foreign(trial: RelayTrial, source: str) -> None:
        """A trial's token from another address than the one it is bound to: the address is
        counted and the trial latches (its gate too, with ``FOREIGN_LATCH_CAUSE``), so every
        request of the trial is refused from now on and its result is not scored."""
        if source not in trial.foreign:
            trial.foreign.add(source)
            LOG.warning("model relay: trial %s's token from another address", trial.trial_id)
        if not trial.latched and not trial.closed:
            trial.latched = True
            gate_module.ModelGate._latch(
                trial.gate.state, "model_provider_error", FOREIGN_LATCH_CAUSE
            )

    def _trial_of(self, headers: Mapping[str, str]) -> RelayTrial | None:
        bearer = headers.get("authorization")
        api_key = headers.get("x-api-key")
        if (bearer is None) == (api_key is None):
            return None
        if bearer is not None:
            scheme, _, token = bearer.partition(" ")
            if scheme.lower() != "bearer" or not token:
                return None
        else:
            token = api_key or ""
        if token.startswith(TOKEN_PLACEHOLDER):
            return None  # OpenShell did not resolve the placeholder: never a token
        digest = _token_digest(token.strip())
        for known, trial in self._trials.items():
            if hmac.compare_digest(known, digest):
                return trial
        return None

    # requests -------------------------------------------------------------------------------

    def admits(self, headers: Mapping[str, str]) -> bool:
        """Whether a trial's token admits a request with these (lowercased) headers."""
        return self._trial(headers) is not None

    def accept(self, source: str | None = None) -> Connection | None:
        """A newly accepted listener connection from ``source`` (its peer address; before its TLS
        handshake), counted in the run's unadmitted connections and in its source's until a
        request carrying a trial's token ties it to that trial (``_attach``) or it ends
        (``release``); None when the run already holds ``unadmitted_ceiling`` of them, or its
        source ``unadmitted_per_source`` (the listener closes it at once, before its handshake),
        or, when the relay has ``source_networks``, its source is not an address in them."""
        if self.source_networks is not None and not in_networks(source, self.source_networks):
            return None
        if self.unadmitted_connections >= self.unadmitted_ceiling:
            return None
        if source is not None and (
            self.unadmitted_by_source.get(source, 0) >= self.unadmitted_per_source
        ):
            return None
        self.unadmitted_connections += 1
        if source is not None:
            self.unadmitted_by_source[source] = self.unadmitted_by_source.get(source, 0) + 1
        return Connection(unadmitted=True, source=source)

    def over_unadmitted_cap(self, connection: Connection) -> bool:
        """Whether a request carrying no trial's token on ``connection`` meets the run-wide 503:
        the connection is unadmitted and more than ``unadmitted_connection_cap`` connections are."""
        return (
            connection.trial is None
            and self.unadmitted_connections > self.unadmitted_connection_cap
        )

    def attach_head(
        self, connection: Connection, headers: Mapping[str, str]
    ) -> tuple[RelayTrial | None, RelayError | None]:
        """When a request's head is read, before its body: the trial its token names (None for
        none), and the refusal of tying its connection to that trial (the trial's connection cap,
        or a connection of another trial), else None, the connection then tied to it."""
        trial = self._trial(headers, connection)
        if trial is None:
            return None, None
        return trial, self._attach(connection, trial)

    def _admitted(self, connection: Connection) -> None:
        if connection.unadmitted:
            connection.unadmitted = False
            self.unadmitted_connections -= 1
            source = connection.source
            if source is not None:
                left = self.unadmitted_by_source.get(source, 1) - 1
                if left > 0:
                    self.unadmitted_by_source[source] = left
                else:
                    self.unadmitted_by_source.pop(source, None)

    def _attach(self, connection: Connection | None, trial: RelayTrial) -> RelayError | None:
        """The connection serves ``trial`` (module docstring): the first request carrying its
        token ties it to the trial, within the trial's connection cap; a later request of another
        trial is refused. None when it may go on (also without a listener connection: the tests'
        calls)."""
        if connection is None or connection.trial is trial:
            return None
        if connection.trial is not None:
            return RelayError(403, "permission_error", "this connection serves another trial")
        if trial.connections >= self.trial_connections:
            return RelayError(
                429,
                "rate_limit_error",
                "the trial holds as many relay connections as it may",
                code="rate_limit_exceeded",
            )
        connection.trial = trial
        trial.connections += 1
        self._admitted(connection)
        return None

    def release(self, connection: Connection) -> None:
        """A listener connection ended: its trial's place, or its unadmitted place, is given
        back."""
        self._admitted(connection)
        if connection.trial is not None:
            connection.trial.connections -= 1
            connection.trial = None

    async def handle(
        self,
        method: str,
        target: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        connection: Connection | None = None,
    ) -> Response:
        """One request (``headers`` lowercased); ``connection`` the listener's (None: a direct
        call, which no connection cap counts)."""
        path = urlsplit(target).path
        protocol = MODEL_PATHS.get(path)
        if method == "HEAD" and path == "/api/hello":
            return Response(200, {"content-length": "0"})
        if protocol is None:
            if method == "GET" and path == "/v1/models":
                trial = self._trial(headers, connection)
                if trial is None:
                    return self._error(
                        CHAT,
                        RelayError(
                            401, "authentication_error", "the relay token is missing or wrong"
                        ),
                    )
                if (refusal := self._attach(connection, trial)) is not None:
                    return self._closing(self._error(CHAT, refusal))
                return self._json(200, self._models())
            kind = MESSAGES if path.startswith("/v1/messages") else CHAT
            return self._error(kind, RelayError(404, "not_found_error", f"{path} is not offered"))
        if method != "POST":
            return self._error(protocol, RelayError(404, "not_found_error", "POST only"))
        return await self._model_call(protocol, path, headers, body, connection)

    @staticmethod
    def _closing(response: Response) -> Response:
        """``response`` with the connection closed after it (a refused connection)."""
        return dataclasses.replace(response, headers={**response.headers, "connection": "close"})

    def _models(self) -> dict[str, Any]:
        entry = {
            "id": self.model,
            "object": "model",
            "created": 0,
            "owned_by": "chutes",
            "type": "model",
            "display_name": self.model,
            "created_at": "1970-01-01T00:00:00Z",
        }
        return {
            "object": "list",
            "data": [entry],
            "has_more": False,
            "first_id": self.model,
            "last_id": self.model,
        }

    def _json(self, status: int, document: Mapping[str, Any]) -> Response:
        data = json.dumps(document, separators=(",", ":")).encode()
        return Response(
            status, {"content-type": "application/json", "content-length": str(len(data))}, data
        )

    def _error(self, protocol: str, error: RelayError) -> Response:
        data = error_body(protocol, error)
        return Response(
            error.status,
            {"content-type": "application/json", "content-length": str(len(data))},
            data,
        )

    async def _latch_unrecorded(self, trial: RelayTrial, logical: str | None) -> None:
        """A record of the trial's call could not be stored or appended: the trial latches
        ``store_failed`` as the gate's own failed store does (its ``trial_latch`` where it can be
        appended), so nothing more is forwarded for it."""
        trial.latched = True
        latch = getattr(trial.gate, "_latch_record", None)
        if callable(latch):
            with contextlib.suppress(Exception):
                await latch(trial.gate.state, "store_failed", logical, "harness_error")
                return
        gate_module.ModelGate._latch(trial.gate.state, "harness_error", NOT_RECORDED)

    async def _model_call(
        self,
        protocol: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        connection: Connection | None = None,
    ) -> Response:
        trial = self._trial(headers, connection)
        redacted = 0
        if trial is not None and trial.token:
            # A trial's own token in a body it admits (``redact_own_token``) is replaced before
            # anything reads the body: the stored relay_request, the translation, the gate.
            body, redacted = redact_token(body, trial.token)
            trial.redactions += redacted
        if trial is None and self.unadmitted >= self.request_bound:
            LOG.warning("model relay: an unadmitted request past the run's bound, not recorded")
            return self._error(
                protocol,
                RelayError(401, "authentication_error", "the relay token is missing or wrong"),
            )
        parsed: Any = None
        try:
            parsed = json.loads(body) if body and len(body) <= MAX_BODY_BYTES else None
        except (ValueError, RecursionError):
            parsed = None
        stream = bool(parsed.get("stream")) if isinstance(parsed, Mapping) else False
        requested = parsed.get("model") if isinstance(parsed, Mapping) else None
        if not isinstance(requested, str) or not 0 < len(requested) <= MAX_REQUESTED_MODEL:
            requested = None
        call_id = self.log.call_id()
        accept: dict[str, Any] = {
            "call_id": call_id,
            "trial_id": None if trial is None else trial.trial_id,
            "method": "POST",
            "path": path,
            "protocol": protocol,
            "stream": stream,
            "requested_model": requested,
            "relay_request_sha256": hashlib.sha256(body).hexdigest(),
            "relay_request_bytes": len(body),
            "ignored": [],
            "dropped_tools": [],
        }
        if trial is None:
            self.unadmitted += 1
            if not await self._log_accept(None, accept, body):
                return self._error(
                    protocol,
                    RelayError(401, "authentication_error", "the relay token is missing or wrong"),
                )
            return await self._refused(
                call_id,
                protocol,
                RelayError(401, "authentication_error", "the relay token is missing or wrong"),
            )
        trial.requests += 1
        refusal: RelayError | None = None
        image_sizes: list[int] = []  # the decoded sizes of a Messages request's images
        try:
            attached = self._attach(connection, trial)
            if attached is not None:
                raise attached
            if trial.requests > self.request_bound:
                trial.latched = True
                gate_module.ModelGate._latch(
                    trial.gate.state, "model_budget_exceeded", "relay request bound"
                )
                raise RelayError(403, "permission_error", "the trial's request bound is spent")
            state = trial.gate.state
            if trial.closed or trial.latched or state.latched or state.sealed:
                raise RelayError(403, "permission_error", "the trial has ended or is latched")
            if trial.gate.provider == "chutes" and trial.gate.e2ee is None:
                raise RelayError(
                    403,
                    "permission_error",
                    "the variant's Chutes models are TEE models, called end to end encrypted "
                    "only, and this run has no attested instance",
                )
            if len(body) > MAX_BODY_BYTES:
                raise RelayError(413, "request_too_large", "the body is over 16 MiB")
            if not isinstance(parsed, Mapping):
                raise _bad("the body is not a JSON object")
            if protocol == MESSAGES:
                # Images only for a run whose model is called end to end encrypted (module
                # docstring, "Images"); their decoded sizes, for the run's allowance below.
                chat, ignored = messages_to_chat(
                    parsed,
                    self.model,
                    images_offered=trial.gate.e2ee is not None,
                    image_sizes=image_sizes,
                    vllm=self.card_window(trial) is not None,
                )
                if "anthropic-beta" in headers:
                    ignored = sorted({*ignored, "anthropic-beta"})
                custom: frozenset[str] = frozenset()
                dropped: list[str] = []
            elif protocol == RESPONSES:
                translated = responses_to_chat(parsed, self.model)
                chat, ignored = translated.body, translated.ignored
                custom, dropped = translated.custom_tools, translated.dropped_tools
            else:
                chat, ignored = chat_body(parsed, self.model)
                custom, dropped = frozenset(), []
            if not (_names_ok(ignored) and _names_ok(dropped)):
                raise _bad("the request names too many fields or tools, or too long a name")
            self._translated_size_ok(chat)
            self._take_image_bytes(sum(image_sizes))
        except RelayError as exc:
            refusal = exc
        if refusal is None:
            accept.update(ignored=ignored, dropped_tools=dropped)
        if redacted:
            accept["ignored"] = [*accept["ignored"], f"{TOKEN_REDACTED_NAME}:{redacted}"]
        if trial is not None and trial.foreign:
            # The token from another address (``bind_token_source``): the event, on each of the
            # trial's requests recorded from then on.
            accept["ignored"] = [
                *accept["ignored"],
                f"{TOKEN_FOREIGN_NAME}:{len(trial.foreign)}",
                f"{TOKEN_REDACTED_TOTAL_NAME}:{trial.redactions}",
            ]
        if not await self._log_accept(trial, accept, body):
            return self._error(
                protocol, RelayError(403, "permission_error", f"the trial latched: {NOT_RECORDED}")
            )
        if refusal is not None:
            response = await self._refused(call_id, protocol, refusal)
            if connection is not None and connection.trial is not trial:
                # A connection refused for this trial (its cap, or another trial's connection)
                # closes after the answer.
                return self._closing(response)
            return response
        key = self._card_key(trial, chat)
        repeat = self._card_repeat(trial, key)
        if repeat is not None:
            return await self._refused(call_id, protocol, repeat)
        logical = "l-" + uuid.uuid4().hex[:12]
        images = bool(image_sizes)
        if stream:
            return self._streamed(call_id, protocol, trial, chat, logical, custom, key, images)
        return await self._tracked(
            trial, self._whole(call_id, protocol, trial, chat, logical, custom, key, images)
        )

    async def _log_accept(
        self, trial: RelayTrial | None, accept: dict[str, Any], body: bytes
    ) -> bool:
        """The accept, written before anything is sent to the gate; on failure the trial (if
        any) latches and the request is answered without a record."""
        try:
            await self.log.accept(accept, body)
        except RelayLogError as exc:
            LOG.warning("model relay: %s", exc)
            if trial is not None:
                await self._latch_unrecorded(trial, None)
            return False
        return True

    async def _tracked(self, trial: RelayTrial, step: Awaitable[Response]) -> Response:
        task = asyncio.ensure_future(step)
        trial.pending.add(task)
        try:
            return await asyncio.shield(task)
        finally:
            if task.done():
                trial.pending.discard(task)
            else:
                task.add_done_callback(trial.pending.discard)

    async def _log_outcome(
        self, call_id: str, data: dict[str, Any], delivered: bytes | None
    ) -> bool:
        try:
            await self.log.outcome(call_id, data, delivered)
        except RelayLogError as exc:
            LOG.warning("model relay: %s", exc)
            return False
        return True

    async def _refused(self, call_id: str, protocol: str, error: RelayError) -> Response:
        response = self._error(protocol, error)
        await self._log_outcome(
            call_id, _outcome("refused", error.status, error.kind, None, None), None
        )
        return response

    def _renderer(
        self,
        protocol: str,
        logical: str,
        custom: frozenset[str],
        created: int,
        stream: bool,
        sequence: _Sequence | None = None,
        *,
        vllm: bool = False,
    ) -> Callable[[Any], bytes]:
        def render(data: Any) -> bytes:
            if protocol == CHAT:
                if not stream:
                    return json.dumps(
                        chat_reply(data, self.model, logical), separators=(",", ":")
                    ).encode()
                return chat_rest(data, self.model, logical)
            reply = read_reply(data)
            if protocol == MESSAGES:
                if not stream:
                    return json.dumps(
                        messages_reply(reply, self.model, logical, vllm=vllm),
                        separators=(",", ":"),
                    ).encode()
                return messages_rest(reply, self.model, logical, vllm=vllm)
            if not stream:
                return json.dumps(
                    responses_reply(reply, self.model, logical, custom, created),
                    separators=(",", ":"),
                ).encode()
            assert sequence is not None
            return responses_rest(reply, self.model, logical, custom, created, sequence)

        return render

    def _card_rule(
        self, trial: RelayTrial, protocol: str, stream: bool
    ) -> tuple[
        Callable[[Any], RelayError | int | None] | None,
        Callable[[RelayError], bytes] | None,
    ]:
        """A card-mode trial's rule for one call (module docstring, "Card mode"): the decision
        on a reply from its usage (``card_decision``) and a refusal's bytes (a stream's ``error``
        event, else the protocol's error body); both None for any other trial."""
        window = self.card_window(trial)
        if window is None:
            return None, None

        def decide(data: Any) -> RelayError | int | None:
            usage = data.get("usage") if isinstance(data, Mapping) else None
            prompt = usage.get("prompt_tokens") if isinstance(usage, Mapping) else None
            completion = usage.get("completion_tokens") if isinstance(usage, Mapping) else None
            if type(prompt) is not int or type(completion) is not int:
                return None
            return card_decision(prompt, completion, window)

        def refused(error: RelayError) -> bytes:
            return stream_error(protocol, error) if stream else error_body(protocol, error)

        return decide, refused

    @staticmethod
    async def _complete(
        trial: RelayTrial,
        chat: dict[str, Any],
        delivery: _Delivery,
        gone: Callable[[], bool] | None = None,
    ) -> None:
        """The call through the trial's gate. A card-mode reply that ran past the window
        (``_Render.clamp``) is not delivered: the same request goes through the gate once more
        as a logical call of its own with ``max_tokens`` window - prompt, the gate's caps still
        applying, and that reply is the agent's (``delivery`` then names it), whatever its
        length. No re-send for an agent that has gone (``gone``: a stream it closed); the
        request then ends as any stream the agent left does."""
        render = delivery.render
        await trial.gate.complete(
            chat,
            reply_check=render,
            logical_call_id=delivery.logical,
            via=ss.RELAY_VIA,
            **delivery.options(),
        )
        if render.clamp is None:
            return
        if gone is not None and gone():
            LOG.warning(
                "model relay: trial %s: the reply ran past the card's window and the agent has "
                "left; nothing is sent again",
                trial.trial_id,
            )
            return
        first = delivery.logical
        delivery.render = render.again()
        delivery.logical = "l-" + uuid.uuid4().hex[:12]
        LOG.warning(
            "model relay: trial %s: the reply ran past the card's window; its call %s is not "
            "delivered and the request goes again as %s with max_tokens %d",
            trial.trial_id,
            first,
            delivery.logical,
            render.clamp,
        )
        await trial.gate.complete(
            {**chat, "max_tokens": render.clamp},
            reply_check=delivery.render,
            logical_call_id=delivery.logical,
            via=ss.RELAY_VIA,
            **delivery.options(),
        )

    @staticmethod
    def _delivered_status(trial: RelayTrial, render: _Render, key: str | None) -> int:
        """200, or a card-mode refusal's status (the call delivered that refusal, which the trial
        keeps under the request's ``repeat_key`` for its repeat: ``_card_repeat``)."""
        if render.refusal is None:
            return 200
        LOG.warning(
            "model relay: trial %s: the card's context rule refused the reply: %s",
            trial.trial_id,
            render.refusal.message,
        )
        if key is not None:
            trial.card_refused = (key, render.refusal)
        return render.refusal.status

    def _card_key(self, trial: RelayTrial, chat: Mapping[str, Any]) -> str | None:
        """A card-mode trial's request's ``repeat_key``; None for any other trial (and for a
        body too deep to serialize again: never matched, so it goes to the gate)."""
        if self.card_window(trial) is None:
            return None
        try:
            return repeat_key(chat)
        except (RecursionError, ValueError, TypeError):
            return None

    @staticmethod
    def _card_repeat(trial: RelayTrial, key: str | None) -> RelayError | None:
        """A card-mode trial's request that repeats its last refused one (Claude Code sends a
        stream's request again without streaming after the stream's error event): that refusal,
        answered at once with no gate call; else None."""
        refused = trial.card_refused
        if key is None or refused is None:
            return None
        return refused[1] if refused[0] == key else None

    @staticmethod
    def _model_refusal(exc: Exception) -> RelayError | None:
        """The model's own 400 that the gate passed on (``gate.ModelRefused``; module docstring,
        "The model's own 400") as the 400 the agent gets: the server's own message when the
        gate could read it, else ``MODEL_REFUSED``; None for any other failure."""
        if isinstance(exc, gate_module.ModelRefused):
            return RelayError(400, "invalid_request_error", exc.detail or MODEL_REFUSED)
        return None

    @staticmethod
    def _keep_refusal(trial: RelayTrial, key: str | None, refusal: RelayError) -> None:
        """A card-mode trial keeps the model's own 400 under the request's ``repeat_key``, as
        it keeps a context refusal (``_card_repeat``): Claude Code's repeat of a stream's request
        without streaming gets it at once, with no gate call."""
        if key is not None:
            trial.card_refused = (key, refusal)

    def _translated_size_ok(self, chat: Mapping[str, Any]) -> None:
        """The translated body's size against the gate's 16 MiB bound, as the gate serializes it
        (compact, ASCII), with ``TRANSLATED_MARGIN_BYTES`` for what the gate adds: over it is a
        413 here, before any gate call, where the gate would latch the trial (``body_too_large``).
        A body the gate cannot serialize is left to the gate's own answer."""
        try:
            size = len(json.dumps(chat, separators=(",", ":"), allow_nan=False).encode())
        except (ValueError, TypeError, RecursionError):
            return
        if size + TRANSLATED_MARGIN_BYTES > MAX_BODY_BYTES:
            raise RelayError(
                413, "request_too_large", "the translated request is over the 16 MiB bound"
            )

    def _take_image_bytes(self, size: int) -> None:
        """The run's image allowance (``image_bytes_bound``, 1 GiB decoded by default): a
        request whose images would take the run past it is a 400 (nothing latches); else its
        images' decoded bytes are counted."""
        if not size:
            return
        if self.image_bytes + size > self.image_bytes_bound:
            raise _bad(RUN_IMAGES_SPENT)
        self.image_bytes += size

    def _gate_error(self, trial: RelayTrial, render: _Render, exc: Exception) -> RelayError:
        state = trial.gate.state
        if render.malformed:
            return RelayError(502, "api_error", MALFORMED_ARGUMENTS)
        code = exc.code if isinstance(exc, gate_module.GateRefused) else type(exc).__name__
        if state.latched or state.sealed:
            return RelayError(403, "permission_error", f"the model gate refused: {code}")
        if isinstance(exc, gate_module.GateRefused) and exc.status == 400:
            return _bad(f"the model gate refused: {code}")
        return RelayError(500, "api_error", "the model call has no outcome")

    async def _whole(
        self,
        call_id: str,
        protocol: str,
        trial: RelayTrial,
        chat: dict[str, Any],
        logical: str,
        custom: frozenset[str],
        key: str | None = None,
        images: bool = False,
    ) -> Response:
        created = int(self._clock())
        decide, refused = self._card_rule(trial, protocol, False)
        delivery = _Delivery(
            _Render(
                self._renderer(
                    protocol,
                    logical,
                    custom,
                    created,
                    False,
                    vllm=self.card_window(trial) is not None,
                ),
                lambda: b"",
                decide,
                refused,
            ),
            logical,
            images,
        )
        try:
            await self._complete(trial, chat, delivery)
        except Exception as exc:  # noqa: BLE001 - every failure answers and is recorded
            refusal = self._model_refusal(exc)
            if refusal is None:
                error = self._gate_error(trial, delivery.render, exc)
                await self._log_outcome(
                    call_id,
                    _outcome("failed", error.status, error.kind, delivery.logical, None),
                    None,
                )
                return self._error(protocol, error)
            # The model's own 400: delivered as that server's answer (module docstring), and,
            # in card mode, kept for the request's repeat as a context refusal is.
            data, status = error_body(protocol, refusal), refusal.status
            self._keep_refusal(trial, key, refusal)
        else:
            data = delivery.render.rendered[-1]
            status = self._delivered_status(trial, delivery.render, key)
        called = delivery.logical
        if not await self._log_outcome(
            call_id, _outcome("delivered", status, None, called, data), data
        ):
            # The reply is never delivered unrecorded: the trial latches, the agent gets a 500.
            await self._latch_unrecorded(trial, called)
            error = RelayError(500, "api_error", NOT_RECORDED)
            await self._log_outcome(
                call_id, _outcome("failed", 500, error.kind, called, None), None
            )
            return self._error(protocol, error)
        return Response(
            status, {"content-type": "application/json", "content-length": str(len(data))}, data
        )

    def _streamed(
        self,
        call_id: str,
        protocol: str,
        trial: RelayTrial,
        chat: dict[str, Any],
        logical: str,
        custom: frozenset[str],
        key: str | None = None,
        images: bool = False,
    ) -> Response:
        created = int(self._clock())
        sequence = _Sequence()
        if protocol == MESSAGES:
            head = messages_head(self.model, logical)
            ping = messages_ping()
        elif protocol == RESPONSES:
            head = responses_head(self.model, logical, created, sequence)
            ping = b": keep-alive\n\n"
        else:
            head = b""
            ping = b": keep-alive\n\n"
        sent: list[bytes] = []
        decide, refused = self._card_rule(trial, protocol, True)
        delivery = _Delivery(
            _Render(
                self._renderer(
                    protocol,
                    logical,
                    custom,
                    created,
                    True,
                    sequence,
                    vllm=self.card_window(trial) is not None,
                ),
                lambda: b"".join(sent),
                decide,
                refused,
            ),
            logical,
            images,
        )

        async def failed(error: RelayError) -> bytes:
            tail = stream_error(protocol, error)
            sent.append(tail)
            await self._log_outcome(
                call_id, _outcome("failed", error.status, error.kind, delivery.logical, None), None
            )
            return tail

        async def settle() -> bytes:
            """The stream's tail (the rest, or an error event) and its ``relay_call`` outcome,
            recorded before the tail is written; a delivery that cannot be recorded is never
            written (an error event instead, the trial latched)."""
            model_refusal: RelayError | None = None
            try:
                task.result()
            except Exception as exc:  # noqa: BLE001 - every failure answers and is recorded
                model_refusal = self._model_refusal(exc)
                if model_refusal is None:
                    return await failed(self._gate_error(trial, delivery.render, exc))
            render, called = delivery.render, delivery.logical
            if closed:
                # The agent closed the stream before the reply: nothing more is delivered.
                await self._log_outcome(
                    call_id, _outcome("failed", 200, CLIENT_CLOSED, called, None), None
                )
                return b""
            if model_refusal is not None:
                # The model's own 400: its error event, delivered (module docstring), and, in
                # card mode, kept for the request's repeat without streaming.
                rest, status = stream_error(protocol, model_refusal), model_refusal.status
                self._keep_refusal(trial, key, model_refusal)
            else:
                rest = render.rest or b""
                status = self._delivered_status(trial, render, key)
            delivered = b"".join(sent) + rest
            if not await self._log_outcome(
                call_id, _outcome("delivered", status, None, called, delivered), delivered
            ):
                await self._latch_unrecorded(trial, called)
                return await failed(RelayError(500, "api_error", NOT_RECORDED))
            sent.append(rest)
            return rest

        settling: list[asyncio.Future] = []
        closed = False

        async def settle_once() -> bytes:
            """``settle`` once, whoever asks first: the stream when the reply is there, or the
            watcher when the agent went away (the call still runs to its outcome in the gate,
            charged to the trial, and its ``relay_call`` outcome is still recorded)."""
            if not settling:
                settling.append(asyncio.ensure_future(settle()))
            return await asyncio.shield(settling[0])

        task = asyncio.ensure_future(self._complete(trial, chat, delivery, lambda: closed))
        done: asyncio.Future = asyncio.get_running_loop().create_future()
        trial.pending.add(done)
        done.add_done_callback(trial.pending.discard)

        async def watch() -> None:
            try:
                with contextlib.suppress(Exception):
                    await asyncio.wait({task})
                    await settle_once()
            finally:
                if not done.done():
                    done.set_result(None)

        asyncio.ensure_future(watch())

        async def body() -> AsyncIterator[bytes]:
            nonlocal closed
            finished = False
            try:
                sent.append(head)
                if head:
                    yield head
                while True:
                    await asyncio.wait({task}, timeout=self.keepalive_seconds)
                    if task.done():
                        break
                    sent.append(ping)
                    yield ping
                tail = await settle_once()
                finished = True
                yield tail
            finally:
                if not finished:
                    closed = True

        return Response(
            200,
            {
                "content-type": "text/event-stream",
                "cache-control": "no-cache",
                "connection": "close",
            },
            stream=body(),
        )


# ------------------------------------------------------------------ the HTTP/1.1 listener


async def _read_request(
    reader: asyncio.StreamReader,
) -> tuple[str, str, dict[str, str], bytes] | None:
    """One request, its body bounded at ``MAX_BODY_BYTES`` (no timeouts: the listener reads with
    ``_read_head`` and ``_read_body``)."""
    head = await _read_head(reader)
    if head is None:
        return None
    method, target, headers = head
    return method, target, headers, await _read_body(reader, headers, MAX_BODY_BYTES)


async def _read_head(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str]] | None:
    """A request line and its headers (lowercased names), or None at the connection's end."""
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    except asyncio.LimitOverrunError:
        raise RelayError(431, "invalid_request_error", "the request head is too large") from None
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        raise _bad("not an HTTP request line") from None
    if not version.startswith("HTTP/1."):
        raise _bad("HTTP/1.1 only")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise _bad("a malformed header line")
        key = name.strip().lower()
        if key in headers and key in ("authorization", "x-api-key", "content-length"):
            raise RelayError(400, "invalid_request_error", f"{key} given twice")
        headers[key] = value.strip()
    return method.upper(), target, headers


def _too_large(bound: int) -> RelayError:
    if bound >= MAX_BODY_BYTES:
        return RelayError(413, "request_too_large", "the body is over 16 MiB")
    return RelayError(
        413, "request_too_large", "the body is over 1 MiB before a trial's relay token admits it"
    )


async def _read_body(reader: asyncio.StreamReader, headers: Mapping[str, str], bound: int) -> bytes:
    """The request's body (chunked or ``Content-Length``), at most ``bound`` bytes (413)."""
    body = b""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        chunks: list[bytes] = []
        size = 0
        while True:
            line = await reader.readuntil(b"\r\n")
            length = int(line.split(b";", 1)[0].strip() or b"0", 16)
            if length == 0:
                await reader.readuntil(b"\r\n")
                break
            size += length
            if size > bound + (1 if bound >= MAX_BODY_BYTES else 0):
                raise _too_large(bound)
            chunks.append(await reader.readexactly(length))
            await reader.readexactly(2)
        body = b"".join(chunks)
    elif "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError:
            raise _bad("a malformed Content-Length") from None
        if length < 0:
            raise _bad("a malformed Content-Length")
        if length > bound:
            raise _too_large(bound)
        body = await reader.readexactly(length)
    return body


def _status_line(status: int) -> bytes:
    reasons = {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        413: "Payload Too Large",
        429: "Too Many Requests",
        431: "Request Header Fields Too Large",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
    return f"HTTP/1.1 {status} {reasons.get(status, 'Status')}\r\n".encode()


async def _write(writer: asyncio.StreamWriter, response: Response, head_only: bool) -> bool:
    """Write a response; whether the connection stays open."""
    headers = dict(response.headers)
    keep = response.stream is None
    if keep:
        headers.setdefault("content-length", str(len(response.body)))
    writer.write(
        _status_line(response.status)
        + b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items())
        + b"\r\n"
    )
    if response.stream is not None:
        stream = response.stream
        try:
            async for chunk in stream:
                if chunk:
                    writer.write(chunk)
                    await writer.drain()
        finally:
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()  # a stream the peer left is closed now (its outcome recorded)
        return False
    if not head_only:
        writer.write(response.body)
    await writer.drain()
    return keep


async def serve_connection(
    relay: Relay,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ssl_context: ssl.SSLContext | None = None,
) -> None:
    """HTTP/1.1 over one connection, counted from its accept (module docstring): the TLS
    handshake (``ssl_context``; None in the tests), then requests in turn until a stream ends it,
    the peer closes, a read outlasts its bound or a refusal closes it. Until a request carrying a
    trial's token ties it to that trial, everything (the handshake, every head and body) runs
    within ``UNADMITTED_READ_SECONDS`` of the accept; a tied connection waits up to its trial's
    idle wait (``Relay.idle_seconds``) for each request. A request's trial is tied when its head
    is read, before its body (``Relay.attach_head``): a body is read up to 16 MiB only for a
    request its own trial's connection admits, else up to 1 MiB. Past the run's ceiling, or its
    source's bound,
    the connection is closed at once; past the unadmitted cap a request carrying no trial's token
    is answered 503."""
    loop = asyncio.get_running_loop()
    peer = writer.get_extra_info("peername")
    source = peer[0] if isinstance(peer, tuple) and peer and isinstance(peer[0], str) else None
    accepted = relay.accept(source)
    if accepted is None:
        with contextlib.suppress(Exception):
            writer.close()
        return
    connection = accepted
    deadline = loop.time() + relay.unadmitted_read_seconds

    def unadmitted_wait() -> float:
        return deadline - loop.time()

    try:
        if ssl_context is not None:
            try:
                await asyncio.wait_for(
                    writer.start_tls(
                        ssl_context, ssl_handshake_timeout=relay.unadmitted_read_seconds
                    ),
                    max(unadmitted_wait(), 0.0),
                )
            except (TimeoutError, ssl.SSLError, ConnectionError, OSError):
                return
        while True:
            wait = (
                relay.idle_seconds(connection.trial)
                if connection.trial is not None
                else unadmitted_wait()
            )
            if wait <= 0:
                return
            try:
                head = await asyncio.wait_for(_read_head(reader), wait)
                if head is None:
                    return
                method, target, headers = head
                trial, refusal = relay.attach_head(connection, headers)
                if trial is None and relay.over_unadmitted_cap(connection):
                    refused = RelayError(
                        503,
                        "overloaded_error",
                        "the relay holds as many unadmitted connections as it may",
                    )
                    await _write(writer, relay._closing(relay._error(CHAT, refused)), False)
                    return
                if refusal is not None and urlsplit(target).path not in MODEL_PATHS:
                    # Not a model call: nothing is recorded, so nothing of the body is read.
                    await _write(writer, relay._closing(relay._error(CHAT, refusal)), False)
                    return
                own = trial is not None and refusal is None
                bound = MAX_BODY_BYTES if own else UNADMITTED_BODY_BYTES
                if own:
                    wait = relay.idle_seconds(trial)
                elif connection.trial is None:
                    wait = unadmitted_wait()
                else:
                    wait = min(relay.unadmitted_read_seconds, relay.admitted_idle_seconds)
                body = await asyncio.wait_for(_read_body(reader, headers, bound), max(wait, 0.0))
            except RelayError as exc:
                await _write(writer, relay._error(CHAT, exc), False)
                return
            except (
                TimeoutError,
                asyncio.IncompleteReadError,
                ValueError,
                asyncio.LimitOverrunError,
            ):
                return
            response = await relay.handle(method, target, headers, body, connection=connection)
            if not await _write(writer, response, method == "HEAD"):
                return
            if headers.get("connection", "").lower() == "close":
                return
            if response.headers.get("connection") == "close":
                return
    except (ConnectionError, ssl.SSLError):
        return
    finally:
        relay.release(connection)
        with contextlib.suppress(Exception):
            writer.close()


async def start(
    relay: Relay,
    host: str | None = None,
    port: int | None = None,
    *,
    sock: socket.socket | None = None,
    ssl_context: ssl.SSLContext | None,
) -> asyncio.base_events.Server:
    """The relay's listener on the runner's VPC address and the runner role's relay port, TLS with
    the leaf the runner TD's issuer signed (``ssl_context``; None only in tests and the local
    qualification against a stub): ``sock``, the listening socket the runner TD's sandboxd made
    in the TD's network namespace and handed over, so each connection
    carries its agent TD's own address; ``host`` and ``port`` (tests only) a listener of its own.
    The listener accepts plain TCP and each connection runs its own TLS handshake in
    ``serve_connection``, so a connection is counted from its accept, its handshake included."""

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await serve_connection(relay, reader, writer, ssl_context)

    if sock is not None:
        return await asyncio.start_server(handler, sock=sock, limit=MAX_HEADER_BYTES)
    return await asyncio.start_server(handler, host, port, limit=MAX_HEADER_BYTES)


def relay_parity(
    accepts: Sequence[Mapping[str, Any]], decisions: Sequence[Mapping[str, Any]]
) -> bool:
    """OS8(b) from the runner's side: the trial's ``relay_call`` accepts and the agent TD's relay
    decisions for ``POST`` to a model path are equal as multisets of ``(method, path)``."""
    from collections import Counter

    left = Counter((a["method"], a["path"]) for a in accepts if a["trial_id"] is not None)
    right = Counter(
        (d["method"], d["path"])
        for d in decisions
        if d.get("relay")
        and d.get("decision") == "allow"
        and d.get("method") == "POST"
        and d.get("path") in MODEL_PATHS
    )
    return left == right
