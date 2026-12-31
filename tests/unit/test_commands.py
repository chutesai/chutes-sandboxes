"""The record of a sandbox between two commands."""

from __future__ import annotations

import json
import stat

import pytest

from chutes_sandboxes.kept import Record

pytestmark = pytest.mark.anyio

IMAGE = "python:3.12-slim"
FIRST = {"session_sha256": "a" * 64, "tee": "any", "image": IMAGE, "made_here": True}


async def test_a_record_is_one_line_an_event_that_only_its_user_reads() -> None:
    record = Record("sandbox-1")
    assert record.lines() == []
    record.add({"op": "exec", "seq": 3})  # no file yet: nothing is written
    assert not record.path.exists()
    record.begin(FIRST)
    record.add({"op": "exec", "seq": 3}, {"failure": ["transport_error", "reply lost"]})
    record.begin({**FIRST, "image": "another"})
    assert record.lines() == [
        {"schema": "chutes.sandbox-record.v1", **FIRST},
        {"op": "exec", "seq": 3},
        {"failure": ["transport_error", "reply lost"]},
    ]
    assert stat.S_IMODE(record.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(record.path.parent.stat().st_mode) == 0o700
    record.forget()
    record.forget()
    assert record.lines() == []


@pytest.mark.parametrize(
    "damage",
    [
        b'{"op":"exec","se',
        b"\xff\xfe",
        b"[]",
        b'{"op": 1, "seq": 3}',
        b'{"op": "exec", "seq": "3"}',
        b'{"failure": ["transport_error"]}',
        b"[" * 5000,
    ],
)
async def test_a_line_that_cannot_be_read_is_a_failure(damage) -> None:
    record = Record("sandbox-1")
    record.begin(FIRST)
    with record.path.open("ab") as file:
        file.write(damage + b"\n")
    (_, line) = record.lines()
    assert line["failure"][0] == "record_unreadable"
    record.path.write_bytes(damage)
    assert record.lines()[0]["failure"][0] == "record_unreadable"


async def test_a_record_that_cannot_be_opened_is_a_failure() -> None:
    record = Record("sandbox-1")
    record.path.mkdir(parents=True)
    assert record.lines()[0]["failure"][0] == "record_unreadable"


async def test_two_first_lines_of_one_session_are_one() -> None:
    record = Record("sandbox-1")
    record.begin(FIRST)
    again = json.dumps({"schema": "chutes.sandbox-record.v1", **FIRST, "made_here": False})
    record.path.write_text(record.path.read_text() + again + "\n")
    assert len(record.lines()) == 1
    other = again.replace("a" * 64, "b" * 64)
    record.path.write_text(record.path.read_text() + other + "\n")
    assert record.lines()[1]["failure"][0] == "record_unreadable"
