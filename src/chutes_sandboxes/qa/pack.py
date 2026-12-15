"""QA packs (``chutes.qa-pack.v1``): one set configuration's prompts and keys, kept apart.

A pack is five files, each canonical JSON (``prompts.jsonl`` and ``keys.jsonl`` one canonical
object per line):

- ``pack.json``: the header (set, configuration, the source pins, licence, terms, canary, item
  count, the sha256 of each of the other four files, the converter's name and version, and
  ``replies_visible``: who may see the evaluated model's replies, ``none``, ``owner`` or
  ``public`` (``REPLY_VISIBILITY``), set per set in ``qa/sources.json`` from the dataset's terms;
  item text, keys and judge bodies are never shown);
- ``prompts.jsonl``: per item ``{item_id, canary, messages}`` where ``messages`` is one chat
  messages list, or one per sample (``samples``) when the prompt varies by sample (GPQA's
  shuffles). This is everything the evaluated model may receive;
- ``keys.jsonl``: per item ``{item_id, key}``, the grader's input. It never reaches the evaluated
  model: the request builder (``request_body``) takes a prompt record only;
- ``index.json``: per item its id, the digests of its prompt(s), a keyed digest of its key
  (``key_hmac``) and its tags. No text: it is what the catalog signs and an export carries. The
  key's digest is an HMAC under a salt derived from the whole ``keys.jsonl``, so a short key (a
  letter, a small number) cannot be found by hashing guesses, while anyone holding the dataset
  recomputes it;
- ``scan.json``: the normalized key strings the runtime scan looks for (``build_scan_list``).

The data never goes into a git repository or the ops mirror: packs are built from the pinned
upstream files into private storage.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256
from chutes_sandboxes.qa.graders import normalize_text, request_strings

PACK_SCHEMA = "chutes.qa-pack.v1"
INDEX_SCHEMA = "chutes.qa-index.v1"
SCAN_SCHEMA = "chutes.qa-scan.v1"
PACK_FILES = ("prompts.jsonl", "keys.jsonl", "index.json", "scan.json")
SCAN_MIN_CHARS = 4
# Who may see the evaluated model's replies:
# ``none`` (digest-only for everyone, the owner included), ``owner`` (the
# signed-in owner only: never the public share projection, never an export for anyone else),
# ``public`` (the owner and the public share view).
REPLY_VISIBILITY = ("none", "owner", "public")
AUDIENCES = ("owner", "public")
MAX_ITEMS = 5000


class PackError(ValueError):
    """A pack that does not match its header, its digests or its own rules."""


@dataclass(frozen=True)
class PackItem:
    """One item as a converter produces it. ``messages`` is one chat list, or one per sample when
    ``per_sample`` is set; ``key`` the grader's input; ``scan_strings`` the key's strings for the
    runtime scan (before filtering); ``tags`` short non-text labels."""

    item_id: str
    messages: list[Any]
    key: Mapping[str, Any]
    per_sample: bool = False
    scan_strings: Sequence[str] = ()
    tags: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PromptRecord:
    item_id: str
    canary: str | None
    messages: list[Any]
    per_sample: bool

    def messages_for(self, sample: int) -> list[Any]:
        if not self.per_sample:
            return self.messages
        if not 0 <= sample < len(self.messages):
            raise PackError(f"item {self.item_id}: no prompt for sample {sample}")
        return self.messages[sample]

    @property
    def samples_available(self) -> int | None:
        return len(self.messages) if self.per_sample else None


@dataclass(frozen=True)
class Pack:
    header: dict[str, Any]
    prompts: dict[str, PromptRecord]
    keys: dict[str, Mapping[str, Any]]
    index: dict[str, Any]
    scan: list[str]
    key_salt: bytes

    @property
    def item_ids(self) -> list[str]:
        return [entry["item_id"] for entry in self.index["items"]]

    @property
    def replies_visible(self) -> str:
        """The set's rule for the evaluated model's replies: ``none``, ``owner`` or ``public``."""
        value: str = self.header["replies_visible"]
        return value


def replies_shown(visibility: str, audience: str) -> bool:
    """Whether ``audience`` (``owner``: the signed-in owner; ``public``: the share projection or
    anyone else) may see replies under ``visibility``. Unknown values show nothing."""
    if visibility not in REPLY_VISIBILITY or audience not in AUDIENCES:
        return False
    if visibility == "public":
        return True
    return visibility == "owner" and audience == "owner"


def messages_sha256(messages: Any) -> str:
    """The digest a chat accept records and the index signs: canonical JSON of the messages."""
    return canonical_sha256(messages)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


KEY_SALT_LABEL = b"chutes.qa-key-salt\x00"


def key_salt(keys_jsonl: bytes) -> bytes:
    """The salt of the keys' digests: sha256 over a label and the whole ``keys.jsonl``. It is not
    the header's sha256 of that file, and cannot be derived from it."""
    return hashlib.sha256(KEY_SALT_LABEL + keys_jsonl).digest()


def key_hmac(salt: bytes, key: Mapping[str, Any]) -> str:
    return hmac.new(salt, canonical_bytes(dict(key)), hashlib.sha256).hexdigest()


def _jsonl(records: Iterable[Any]) -> bytes:
    return b"".join(canonical_bytes(r) + b"\n" for r in records)


def build_scan_list(prompt_texts: Iterable[str], key_strings: Iterable[str]) -> list[str]:
    """Normalized key strings of at least ``SCAN_MIN_CHARS`` characters that occur in no prompt
    of the configuration, sorted and unique. Honest prompts can then never hit the scan, while a
    key of any item in a request does."""
    haystack = "\x00".join(normalize_text(t) for t in prompt_texts)
    keep = set()
    for raw in key_strings:
        needle = normalize_text(raw)
        if len(needle) >= SCAN_MIN_CHARS and needle not in haystack:
            keep.add(needle)
    return sorted(keep)


def build_pack(
    *,
    set_id: str,
    config_id: str,
    items: Sequence[PackItem],
    source: Mapping[str, Any],
    converter: Mapping[str, Any],
    canary: str | None,
    replies_visible: str,
) -> dict[str, bytes]:
    """The pack's files, by name. Refuses duplicate ids, an empty pack and a mixed shape."""
    if replies_visible not in REPLY_VISIBILITY:
        raise PackError("replies_visible is none, owner or public")
    if not items:
        raise PackError("a pack has at least one item")
    if len(items) > MAX_ITEMS:
        raise PackError(f"a pack has at most {MAX_ITEMS} items")
    ids = [item.item_id for item in items]
    if len(set(ids)) != len(ids):
        raise PackError("item ids are unique")
    if len({item.per_sample for item in items}) != 1:
        raise PackError("every item has one prompt, or every item has one per sample")
    prompts: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    index_items: list[dict[str, Any]] = []
    prompt_texts: list[str] = []
    key_strings: list[str] = []
    for item in items:
        record: dict[str, Any] = {"item_id": item.item_id, "canary": canary}
        if item.per_sample:
            if not item.messages:
                raise PackError(f"item {item.item_id}: no sample prompts")
            record["samples"] = item.messages
            prompt_digest: Any = [messages_sha256(m) for m in item.messages]
        else:
            record["messages"] = item.messages
            prompt_digest = messages_sha256(item.messages)
        prompts.append(record)
        keys.append({"item_id": item.item_id, "key": dict(item.key)})
        index_items.append(
            {
                "item_id": item.item_id,
                "prompt_sha256": prompt_digest,
                "tags": dict(item.tags),
            }
        )
        prompt_texts.extend(request_strings(item.messages))
        key_strings.extend(item.scan_strings)
    scan = build_scan_list(prompt_texts, key_strings)
    keys_bytes = _jsonl(keys)
    salt = key_salt(keys_bytes)
    for entry, key in zip(index_items, keys, strict=True):
        entry["key_hmac"] = key_hmac(salt, key["key"])
    files = {
        "prompts.jsonl": _jsonl(prompts),
        "keys.jsonl": keys_bytes,
        "index.json": canonical_bytes(
            {
                "schema": INDEX_SCHEMA,
                "set_id": set_id,
                "config_id": config_id,
                "per_sample": items[0].per_sample,
                "items": index_items,
            }
        ),
        "scan.json": canonical_bytes({"schema": SCAN_SCHEMA, "strings": scan}),
    }
    header = {
        "schema": PACK_SCHEMA,
        "set_id": set_id,
        "config_id": config_id,
        "items": len(items),
        "per_sample": items[0].per_sample,
        "canary": canary,
        "replies_visible": replies_visible,
        "source": dict(source),
        "converter": dict(converter),
        "files": {name: _sha256(files[name]) for name in PACK_FILES},
        "scan_strings": len(scan),
    }
    files["pack.json"] = canonical_bytes(header)
    return files


def write_pack(files: Mapping[str, bytes], out_dir: Path) -> str:
    """Writes the files (mode 0600, the directory 0700); returns the header's sha256."""
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    out_dir.chmod(0o700)
    for name, data in files.items():
        path = out_dir / name
        path.write_bytes(data)
        path.chmod(0o600)
    return _sha256(files["pack.json"])


def _parse_jsonl(data: bytes, what: str) -> list[dict[str, Any]]:
    out = []
    for n, line in enumerate(data.split(b"\n")):
        if not line:
            continue
        value = json.loads(line)
        if not isinstance(value, dict) or canonical_bytes(value) != line:
            raise PackError(f"{what} line {n + 1} is not one canonical object")
        out.append(value)
    return out


def load_pack(
    directory: Path,
    *,
    expected_pack_sha256: str | None = None,
    expected_index_sha256: str | None = None,
) -> Pack:
    """Reads and checks a pack: the header's digests of every file, the index's prompt and key
    digests of every item, the shapes. ``expected_*`` (the signed catalog's values) pin it."""
    raw = {name: (directory / name).read_bytes() for name in ("pack.json", *PACK_FILES)}
    if expected_pack_sha256 is not None and _sha256(raw["pack.json"]) != expected_pack_sha256:
        raise PackError("pack.json is not the pinned header")
    header = json.loads(raw["pack.json"])
    if canonical_bytes(header) != raw["pack.json"] or header.get("schema") != PACK_SCHEMA:
        raise PackError("pack.json is not a canonical chutes.qa-pack.v1 header")
    if header.get("replies_visible") not in REPLY_VISIBILITY:
        raise PackError("pack.json does not state replies_visible as none, owner or public")
    for name in PACK_FILES:
        if _sha256(raw[name]) != header["files"].get(name):
            raise PackError(f"{name} does not match the header's digest")
    if expected_index_sha256 is not None and _sha256(raw["index.json"]) != expected_index_sha256:
        raise PackError("index.json is not the pinned index")
    index = json.loads(raw["index.json"])
    scan_doc = json.loads(raw["scan.json"])
    if index.get("schema") != INDEX_SCHEMA or scan_doc.get("schema") != SCAN_SCHEMA:
        raise PackError("index.json or scan.json has the wrong schema")
    per_sample = bool(header["per_sample"])
    prompts: dict[str, PromptRecord] = {}
    for rec in _parse_jsonl(raw["prompts.jsonl"], "prompts.jsonl"):
        msgs = rec["samples"] if per_sample else rec["messages"]
        prompts[rec["item_id"]] = PromptRecord(rec["item_id"], rec.get("canary"), msgs, per_sample)
    keys = {rec["item_id"]: rec["key"] for rec in _parse_jsonl(raw["keys.jsonl"], "keys.jsonl")}
    entries = index["items"]
    ids = [e["item_id"] for e in entries]
    if len(ids) != header["items"] or set(ids) != set(prompts) or set(ids) != set(keys):
        raise PackError("the index, prompts and keys name different items")
    for entry in entries:
        prompt = prompts[entry["item_id"]]
        digest: Any = (
            [messages_sha256(m) for m in prompt.messages]
            if per_sample
            else messages_sha256(prompt.messages)
        )
        if digest != entry["prompt_sha256"]:
            raise PackError(f"item {entry['item_id']}: prompt digest differs from the index")
    salt = key_salt(raw["keys.jsonl"])
    for entry in entries:
        if key_hmac(salt, keys[entry["item_id"]]) != entry["key_hmac"]:
            raise PackError(f"item {entry['item_id']}: key digest differs from the index")
    return Pack(header, prompts, keys, index, list(scan_doc["strings"]), salt)


# The run spec's sampling parameters a QA request may carry: numbers, and a short effort name.
SAMPLING_NUMBERS = frozenset(
    {
        "temperature",
        "top_p",
        "top_k",
        "min_p",
        "max_tokens",
        "seed",
        "presence_penalty",
        "frequency_penalty",
        "repetition_penalty",
    }
)
REASONING_EFFORTS = frozenset({"low", "medium", "high", "max", "xhigh"})


def check_sampling(sampling: Mapping[str, Any]) -> dict[str, Any]:
    """Only the listed parameters, each a number (``reasoning_effort`` one of the names): a
    sampling block can never carry text into the request."""
    out: dict[str, Any] = {}
    for name, value in sampling.items():
        if name == "reasoning_effort":
            if value not in REASONING_EFFORTS:
                raise PackError(
                    "reasoning_effort is one of " + ", ".join(sorted(REASONING_EFFORTS))
                )
        elif name in SAMPLING_NUMBERS:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise PackError(f"sampling {name} is a number")
        else:
            raise PackError(f"sampling cannot set {name!r}")
        out[name] = value
    return out


# A signed run spec carries integers only, so a sampling parameter that takes fractions is carried
# as ``<name>_micros``, the value times 10^6 exactly; the request sends ``<name>`` as that number
# over 10^6. Integer parameters (max_tokens, top_k, seed) and reasoning_effort keep their form.
SAMPLING_FRACTIONS = frozenset(
    {
        "temperature",
        "top_p",
        "min_p",
        "presence_penalty",
        "frequency_penalty",
        "repetition_penalty",
    }
)
MICROS_SUFFIX = "_micros"


def sampling_from_spec(spec_sampling: Mapping[str, Any]) -> dict[str, Any]:
    """A run spec's ``qa.sampling`` as the request carries it: each ``<name>_micros`` (an integer,
    ``<name>`` one of ``SAMPLING_FRACTIONS``) becomes ``<name>`` = micros / 10^6, every other entry
    is kept; then ``check_sampling``. Refuses a micros value that is not an integer, a name given
    both ways, and anything ``check_sampling`` refuses (``PackError``)."""
    out: dict[str, Any] = {}
    for key, value in spec_sampling.items():
        name = key[: -len(MICROS_SUFFIX)] if key.endswith(MICROS_SUFFIX) else None
        if name is not None:
            if name not in SAMPLING_FRACTIONS:
                raise PackError(f"sampling cannot set {key!r}")
            if isinstance(value, bool) or not isinstance(value, int):
                raise PackError(f"sampling {key} is an integer")
            out_name, out_value = name, value / 10**6
        else:
            out_name, out_value = key, value
        if out_name in out:
            raise PackError(f"sampling names {out_name} twice")
        out[out_name] = out_value
    return check_sampling(out)


def request_body(
    model: str, prompt: PromptRecord, sample: int, sampling: Mapping[str, Any]
) -> dict[str, Any]:
    """The run model's request for one sample, built from the prompt record only: no key, no
    other item, nothing a caller could add (``check_sampling``)."""
    return {
        "model": model,
        "messages": prompt.messages_for(sample),
        **check_sampling(sampling),
        "stream": False,
    }
