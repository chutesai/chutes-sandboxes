"""Build planning: catalog-only inputs, digest-pinned FROM lines, build-once keys.

The builder runs on a builder VM with rootless buildah and no registry credential; it
produces OCI archives that the API VM copies off and pushes. Everything here is
local logic; the VM steps are the builder VM's batch script.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import (
    CatalogError,
    find_set,
    find_task,
    harbor_task_path,
    is_candidate,
    source_problem,
)
from chutes_sandboxes_builder.shortnames import hub_name

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_FROM = re.compile(r"^(\s*FROM\s+)((?:--[A-Za-z-]+=\S+\s+)*)(\S+)(.*)$", re.IGNORECASE)
# The builders' Dockerfile parser: Ubuntu noble's buildah 1.33.7 (the builder VM's setup installs
# it with apt), whose parser is github.com/openshift/imagebuilder/dockerfile/parser. The only parser
# directive it reads is ``# escape=`` on the leading lines (the first character after ``=``, the
# line lower-cased; any other line, ``# syntax=`` included, ends the directives); a comment line is
# one whose first non-blank character is ``#``; an instruction continues while its line ends with
# the escape character and optional blanks. It has no heredocs
# (the noble buildah reads a heredoc's body lines as instructions).
_ESCAPE_DIRECTIVE = re.compile(r"^#[ \t]*escape[ \t]*=[ \t]*(.).*$")
# A word that opens a heredoc where a heredoc-capable builder (BuildKit) reads one: RUN, COPY or ADD
# (also after ONBUILD) with a word ``[n]<<[-]WORD``.
_HEREDOC = re.compile(r"^(\d*)<<(-?)([^<]*)$")
_HEREDOC_INSTRUCTIONS = ("RUN", "COPY", "ADD")
_NO_HEREDOCS = "heredoc: the builders' buildah 1.33.7 has no heredoc support"
_BOM = "\ufeff"


class BuildInputError(ValueError):
    """A build input that is not a catalog task at a pinned revision."""


@dataclass(frozen=True)
class BuildKey:
    set_id: str
    task_id: str
    variant: str
    tree_sha256: str
    recipe_sha256: str

    def sha256(self) -> str:
        return canonical_sha256(asdict(self))


def recipe_sha256(
    *,
    recipe_id: str,
    recipe_version: int,
    dockerfile: bytes,
    overlay: bytes,
    build_args: dict[str, str],
) -> str:
    """Covers the recipe id and version, the rewritten Dockerfile and overlay bytes, and the
    build arguments."""
    import hashlib

    return canonical_sha256(
        {
            "recipe_id": recipe_id,
            "recipe_version": recipe_version,
            "dockerfile_sha256": hashlib.sha256(dockerfile).hexdigest(),
            "overlay_sha256": hashlib.sha256(overlay).hexdigest(),
            "build_args": dict(sorted(build_args.items())),
        }
    )


def strip_reference(ref: str) -> str:
    """``repo[:tag][@digest]`` -> ``repo`` (a registry port stays)."""
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    return ref


def pinned_reference(ref: str, digest: str) -> str:
    """``<repo>@<digest>`` for a source's reference: its repository as written, except a short
    name whose container alias leads to another registry, which is written fully qualified as
    the digest was resolved (``shortnames.hub_name``: ``fedora`` -> ``docker.io/library/fedora``)."""
    return f"{hub_name(strip_reference(ref))}@{digest}"


@dataclass(frozen=True)
class Instruction:
    """One Dockerfile instruction as the builders' buildah reads it: ``keyword`` (upper case),
    ``text`` (its physical lines joined with each line continuation removed, comment and blank
    lines inside it left out) and the index of its first physical line."""

    keyword: str
    text: str
    first: int


def _physical_lines(text: str) -> list[str]:
    """The file's lines, each with its ``\\n`` (the parser splits on ``\\n`` only)."""
    lines = text.split("\n")
    out = [line + "\n" for line in lines[:-1]]
    return out + [lines[-1]] if lines[-1] else out


def _content(line: str, index: int) -> str:
    """A line as the parser's scanner gives it: without its ``\\n`` and one ``\\r`` before it, and
    the first line without a byte order mark."""
    text = line[:-1] if line.endswith("\n") else line
    text = text[:-1] if text.endswith("\r") else text
    return text[len(_BOM) :] if index == 0 and text.startswith(_BOM) else text


def _escape_token(lines: list[str]) -> str:
    """The escape character the leading ``# escape=`` directive sets (``\\``, or a backtick)."""
    escape, seen = "\\", False
    for index, line in enumerate(lines):
        match = _ESCAPE_DIRECTIVE.match(_content(line, index).lstrip().lower())
        if match is None:
            break
        if seen:
            raise BuildInputError("only one escape parser directive can be used")
        if match.group(1) not in ("\\", "`"):
            raise BuildInputError(f"invalid escape parser directive {match.group(1)!r}")
        escape, seen = match.group(1), True
    return escape


def _raw_words(text: str) -> list[str]:
    """Shell words with their quotes and escapes kept (an unterminated quote runs to the end)."""
    words: list[str] = []
    word, started, quote, i = "", False, "", 0
    while i < len(text):
        char = text[i]
        if quote:
            word += char
            if char == quote:
                quote = ""
            elif char == "\\" and quote == '"' and i + 1 < len(text):
                i += 1
                word += text[i]
        elif char.isspace():
            if started:
                words.append(word)
                word, started = "", False
        else:
            started = True
            word += char
            if char in "'\"":
                quote = char
            elif char == "\\" and i + 1 < len(text):
                i += 1
                word += text[i]
        i += 1
    if started:
        words.append(word)
    return words


def opens_heredoc(instruction: Instruction) -> bool:
    """Whether the instruction is written as a heredoc: a RUN, COPY or ADD (also after ONBUILD)
    with a word ``[n]<<[-]WORD``. The builders' buildah reads no heredoc, so such a Dockerfile is
    refused rather than built differently from what it means (``dockerfile_instructions``). A
    line that does not lex (an unbalanced quote) still counts: refusing is the safe side."""
    words = _raw_words(instruction.text)
    if words[:1] and words[0].upper() == "ONBUILD":
        words = words[1:]
    if not words or words[0].upper() not in _HEREDOC_INSTRUCTIONS:
        return False
    for word in words[1:]:
        match = _HEREDOC.match(word)
        if match is not None and match.group(3):
            return True
    return False


def dockerfile_instructions(dockerfile: str) -> list[Instruction]:
    """The Dockerfile's instructions, read as the builders' buildah 1.33.7 reads them: the
    ``# escape=`` directive, comment lines, and line continuations (a comment or blank line inside
    one is skipped). An instruction written as a heredoc is refused (``opens_heredoc``)."""
    lines = _physical_lines(dockerfile)
    continuation = re.compile(re.escape(_escape_token(lines)) + r"[ \t]*$")
    out: list[Instruction] = []
    i = 0
    while i < len(lines):
        first = _content(lines[i], i).lstrip()
        start, i = i, i + 1
        if not first or first.startswith("#"):
            continue
        text, ended = continuation.sub("", first), not continuation.search(first)
        while not ended and i < len(lines):
            line = _content(lines[i], i)
            i += 1
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            text += continuation.sub("", line)
            ended = not continuation.search(line)
        keyword = re.split(r"[\t\v\f\r ]+", text.strip(), maxsplit=1)[0].upper()
        instruction = Instruction(keyword, text, start)
        if opens_heredoc(instruction):
            raise BuildInputError(f"{_NO_HEREDOCS} ({keyword} at line {start + 1})")
        out.append(instruction)
    return out


def pin_from_lines(dockerfile: str, resolve: Callable[[str], str]) -> str:
    """Rewrite every ``FROM <ref>`` instruction to ``FROM <repo>@<digest>``
    (``pinned_reference``). Only instructions count (``dockerfile_instructions``): a line inside
    a RUN's continuation that reads ``from x import y`` is no FROM. A Dockerfile written with a
    heredoc is refused (the builders' buildah has none). Stage aliases are kept; ``FROM <earlier
    stage>`` and ``FROM scratch`` are untouched; a templated reference (``${...}``) is refused
    because it cannot be pinned, and so is a FROM whose reference is not on its first line.
    Every other byte is kept."""
    lines = _physical_lines(dockerfile)
    stages: set[str] = set()
    for instruction in dockerfile_instructions(dockerfile):
        if instruction.keyword != "FROM":
            continue
        index = instruction.first
        body = lines[index].rstrip("\r\n")
        ending = lines[index][len(body) :]
        bom = _BOM if index == 0 and body.startswith(_BOM) else ""
        match = _FROM.match(body[len(bom) :])
        whole = _FROM.match(instruction.text)
        if not match or not whole or match.group(3) != whole.group(3):
            raise BuildInputError(f"a FROM reference not on its instruction's first line: {body!r}")
        prefix, flags, ref, rest = match.groups()
        alias = re.search(r"\s+AS\s+(\S+)", whole.group(4), re.IGNORECASE)
        if ref.lower() == "scratch" or ref in stages:
            pinned = ref
        elif "$" in ref:
            raise BuildInputError(f"templated FROM reference cannot be pinned: {ref!r}")
        else:
            digest = ref.split("@", 1)[1] if "@" in ref else resolve(ref)
            if not _DIGEST.match(digest):
                raise BuildInputError(f"resolver gave a non-digest for {ref!r}")
            pinned = pinned_reference(ref, digest)
        if alias:
            stages.add(alias.group(1))
        lines[index] = f"{bom}{prefix}{flags}{pinned}{rest}{ending}"
    return "".join(lines)


def catalog_input(catalog: dict[str, Any], set_id: str, task_id: str) -> dict[str, Any]:
    """Resolve a build input from the catalog only (the static list, or the candidate catalog of
    every task at each pin); anything else is refused. From a candidate catalog the
    input also carries the task's expected ``tree_sha256``, which the fetched tree and the
    record must equal. A ``generated`` source is a Harbor set's, pinned by
    its archive's sha256 (``catalog.source_problem``); its input's ``commit`` is that sha256."""
    try:
        set_doc = find_set(catalog, set_id)
        task = find_task(set_doc, task_id)
    except CatalogError as exc:
        raise BuildInputError(str(exc)) from None
    source = set_doc["source"]
    candidate = is_candidate(catalog)
    repository, commit = (
        (source["repository"], source["commit"]) if candidate else (source["name"], source["pin"])
    )
    if set_doc["harness"] != "harbor":
        raise BuildInputError("unsupported harness")
    if source["kind"] == "generated":
        problem = source_problem(set_doc["harness"], source, candidate=candidate)
        if problem is not None:
            raise BuildInputError(problem)
    elif not re.fullmatch(r"[0-9a-f]{12,40}", commit or ""):
        raise BuildInputError("source is not pinned to a commit")
    task_path = harbor_task_path(source.get("path") or "", task_id)
    if ".." in Path(task_path).parts or task_path.startswith("/"):
        raise BuildInputError("unsafe task path")
    return {
        "set_id": set_id,
        "task_id": task_id,
        "harness": set_doc["harness"],
        "kind": source["kind"],
        "repository": repository,
        "commit": commit,
        "path": task_path,
        "tree_sha256": task["tree_sha256"] if candidate else None,
    }


class BuildLedger:
    """Build once: a key already recorded is skipped (records are the SL-14 files). Beside each
    record the ledger keeps where its archive was written, so a hit can be served only while
    that archive still exists."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def path_for(self, key: BuildKey) -> Path:
        return self.directory / f"{key.sha256()}.json"

    def done(self, key: BuildKey) -> bool:
        return self.path_for(key).is_file()

    def archive_for(self, key: BuildKey) -> Path | None:
        """The archive the recorded build wrote, or ``None`` when the ledger does not say."""
        try:
            text = (self.directory / f"{key.sha256()}.archive").read_text().strip()
        except OSError:
            return None
        return Path(text) if text else None

    def record(self, key: BuildKey, record_bytes: bytes, archive: Path | None = None) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.path_for(key)
        path.write_bytes(record_bytes)
        if archive is not None:
            (self.directory / f"{key.sha256()}.archive").write_text(f"{Path(archive).resolve()}\n")
        return path
