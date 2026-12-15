"""QA packs and converters: synthetic items only."""

from __future__ import annotations

import hashlib
import json
import random
import re
from pathlib import Path

import pytest

from chutes_sandboxes.qa import convert
from chutes_sandboxes.qa.convert import gpqa, graphwalks, healthbench, hle
from chutes_sandboxes.qa.pack import (
    REPLY_VISIBILITY,
    PackError,
    PackItem,
    build_pack,
    build_scan_list,
    check_sampling,
    key_hmac,
    key_salt,
    load_pack,
    replies_shown,
    request_body,
    write_pack,
)
from chutes_sandboxes.qa.templates import GPQA_QUERY_TEMPLATE, HLE_SYSTEM_PROMPT

SOURCE = {"repo": "example/qa", "revision": "0" * 40, "path": "x", "sha256": "0" * 64}
CONVERTER = {"name": "test", "version": 1}


def _items(secret: str = "the hidden answer") -> list[PackItem]:
    return [
        PackItem(
            "q1",
            [{"role": "user", "content": "What is the first synthetic question?"}],
            {"answer": secret},
            scan_strings=(secret,),
            tags={"kind": "a"},
        ),
        PackItem(
            "q2", [{"role": "user", "content": "Second?"}], {"answer": "ab"}, scan_strings=("ab",)
        ),
        PackItem(
            "q3",
            [{"role": "user", "content": "Mentions blue sky here."}],
            {"answer": "blue sky"},
            scan_strings=("Blue  Sky",),
        ),
    ]


def _pack(tmp_path: Path, items: list[PackItem] | None = None) -> Path:
    files = build_pack(
        set_id="s",
        config_id="c",
        items=items or _items(),
        source=SOURCE,
        converter=CONVERTER,
        canary="canary:test",
        replies_visible="none",
    )
    out = tmp_path / "pack"
    write_pack(files, out)
    return out


def test_pack_round_trip_and_scan_list(tmp_path: Path) -> None:
    pack = load_pack(_pack(tmp_path))
    assert pack.item_ids == ["q1", "q2", "q3"]
    # "ab" is too short; "blue sky" occurs in a prompt; only the first key is scanned
    assert pack.scan == ["the hidden answer"]
    assert pack.header["canary"] == "canary:test"
    assert all(p.canary == "canary:test" for p in pack.prompts.values())
    assert (tmp_path / "pack").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "pack" / "keys.jsonl").stat().st_mode & 0o777 == 0o600
    index = json.loads((tmp_path / "pack" / "index.json").read_bytes())
    assert "hidden" not in json.dumps(index) and "synthetic" not in json.dumps(index)


@pytest.mark.parametrize("victim", ["prompts.jsonl", "keys.jsonl", "index.json", "scan.json"])
def test_pack_refuses_any_altered_file(tmp_path: Path, victim: str) -> None:
    out = _pack(tmp_path)
    data = (out / victim).read_bytes()
    (out / victim).write_bytes(data.replace(b"q2", b"q9", 1) if b"q2" in data else data + b" ")
    with pytest.raises(PackError):
        load_pack(out)


def test_pack_refuses_a_consistent_forgery_by_digest(tmp_path: Path) -> None:
    out = _pack(tmp_path)
    header_sha = hashlib.sha256((out / "pack.json").read_bytes()).hexdigest()
    forged = _pack(tmp_path / "other", _items("another answer"))
    with pytest.raises(PackError):
        load_pack(forged, expected_pack_sha256=header_sha)
    load_pack(out, expected_pack_sha256=header_sha)


def test_pack_shape_rules() -> None:
    with pytest.raises(PackError):
        build_pack(
            set_id="s",
            config_id="c",
            items=[],
            source=SOURCE,
            converter=CONVERTER,
            canary=None,
            replies_visible="none",
        )
    dup = [_items()[0], _items()[0]]
    with pytest.raises(PackError):
        build_pack(
            set_id="s",
            config_id="c",
            items=dup,
            source=SOURCE,
            converter=CONVERTER,
            canary=None,
            replies_visible="none",
        )
    mixed = [_items()[0], PackItem("x", [[{"role": "user", "content": "y"}]], {}, per_sample=True)]
    with pytest.raises(PackError):
        build_pack(
            set_id="s",
            config_id="c",
            items=mixed,
            source=SOURCE,
            converter=CONVERTER,
            canary=None,
            replies_visible="none",
        )


def test_requests_do_not_depend_on_keys(tmp_path: Path) -> None:
    """The structural rule: every request is the same bytes whatever the keys are."""
    rng = random.Random(7)
    a = load_pack(_pack(tmp_path / "a", _items("the hidden answer")))
    b = load_pack(_pack(tmp_path / "b", _items("".join(rng.choice("xyz") for _ in range(30)))))
    for item_id in a.item_ids:
        ra = request_body("m", a.prompts[item_id], 0, {"temperature": 1.0})
        rb = request_body("m", b.prompts[item_id], 0, {"temperature": 1.0})
        assert json.dumps(ra, sort_keys=True) == json.dumps(rb, sort_keys=True)
        assert "answer" not in json.dumps(ra)
    assert (tmp_path / "a" / "pack" / "prompts.jsonl").read_bytes() == (
        tmp_path / "b" / "pack" / "prompts.jsonl"
    ).read_bytes()


def test_request_body_and_sampling_allowlist(tmp_path: Path) -> None:
    pack = load_pack(_pack(tmp_path))
    body = request_body(
        "model-x",
        pack.prompts["q1"],
        0,
        {"temperature": 0.6, "max_tokens": 100, "reasoning_effort": "high"},
    )
    assert body == {
        "model": "model-x",
        "messages": [{"role": "user", "content": "What is the first synthetic question?"}],
        "temperature": 0.6,
        "max_tokens": 100,
        "reasoning_effort": "high",
        "stream": False,
    }
    for bad in (
        {"messages": []},
        {"stop": "x"},
        {"temperature": "1"},
        {"reasoning_effort": "think hard"},
        {"tools": []},
        {"seed": True},
    ):
        with pytest.raises(PackError):
            check_sampling(bad)


def test_key_digests_are_keyed_not_plain(tmp_path: Path) -> None:
    """A one-letter key's digest cannot be found by hashing the few possible keys."""
    items = [
        PackItem(f"m{i}", [{"role": "user", "content": f"synthetic {i}"}], {"answer": "C"})
        for i in range(3)
    ]
    out = _pack(tmp_path, items)
    pack = load_pack(out)
    index = json.loads((out / "index.json").read_bytes())
    plain = {
        hashlib.sha256(json.dumps({"answer": x}, separators=(",", ":")).encode()).hexdigest()
        for x in "ABCDE"
    }
    digests = {e["key_hmac"] for e in index["items"]}
    assert not digests & plain and len(digests) == 1
    assert pack.key_salt == key_salt((out / "keys.jsonl").read_bytes())
    assert key_hmac(pack.key_salt, {"answer": "C"}) in digests
    header = json.loads((out / "pack.json").read_bytes())
    assert header["files"]["keys.jsonl"] != pack.key_salt.hex()


def test_build_scan_list_normalizes() -> None:
    assert build_scan_list(["Prompt with ＡＢＣＤ in it"], ["abcd", "Never  Seen", "xyz"]) == [
        "never seen"
    ]


def test_sources_pins_hold_no_items() -> None:
    doc = convert.sources()
    hosted = {c for s in doc["sets"].values() if s.get("hosted") for c in s["configs"]}
    assert hosted == {
        "hle-text",
        "hle-diamond-text",
        "gpqa-diamond",
        "healthbench-professional",
        "graphwalks-le128k",
        "graphwalks-gt128k",
    }
    for s in doc["sets"].values():
        for cfg in s.get("configs", {}).values():
            src = cfg["source"]
            assert re.fullmatch(r"[0-9a-f]{40}", src["revision"]) and re.fullmatch(
                r"[0-9a-f]{64}", src["sha256"]
            )
            assert set(cfg) <= {"converter", "source", "items", "selection"}
    assert {k for k, s in doc["sets"].items() if not s["hosted"]} == {
        "aime-2026",
        "mmmu-pro",
        "zerobench",
    }
    with pytest.raises(convert.SourceError):
        convert.config_entry("zerobench")


def test_check_pinned_refuses_another_file(tmp_path: Path) -> None:
    f = tmp_path / "f.csv"
    f.write_text("a,b\n1,2\n")
    with pytest.raises(convert.SourceError):
        convert.check_pinned(f, {"sha256": "0" * 64, "repo": "r", "revision": "0" * 40})


def test_read_jsonl_splits_on_newline_only(tmp_path: Path) -> None:
    f = tmp_path / "x.jsonl"
    f.write_bytes(
        json.dumps({"t": "a b\x85c"}, ensure_ascii=False).encode() + b"\n\n" + b'{"t": 2}\n'
    )
    assert convert.read_jsonl(f) == [{"t": "a b\x85c"}, {"t": 2}]


def _gpqa_rows(n: int) -> list[dict[str, str]]:
    return [
        {
            "Question": f"Synthetic question {i}?",
            "Correct Answer": f"right {i}",
            "Incorrect Answer 1": f"wrong a {i}",
            "Incorrect Answer 2": f"wrong b {i}",
            "Incorrect Answer 3": f"wrong c {i}",
            "Record ID": f"rec{i:03d}",
            "Canary String": "canary:gpqa-test",
            "High-level domain": "Physics",
        }
        for i in range(n)
    ]


def test_gpqa_reproduces_simple_evals_shuffle() -> None:
    rows = _gpqa_rows(5)
    out = gpqa.convert("gpqa-diamond", rows, samples=3)
    # simple-evals: examples * n_repeats, one rng.sample(range(4), 4) per entry, in order
    rng = random.Random(0)
    examples = [dict(r) for r in rows] * 3
    examples = [e | {"permutation": rng.sample(range(4), 4)} for e in examples]
    for j, e in enumerate(examples):
        choices = [
            e["Correct Answer"],
            e["Incorrect Answer 1"],
            e["Incorrect Answer 2"],
            e["Incorrect Answer 3"],
        ]
        choices = [choices[i] for i in e["permutation"]]
        text = GPQA_QUERY_TEMPLATE.format(
            A=choices[0], B=choices[1], C=choices[2], D=choices[3], Question=e["Question"]
        )
        item = out.items[j % 5]
        assert item.messages[j // 5] == [{"role": "user", "content": text}]
        assert item.key["letters"][j // 5] == "ABCD"[choices.index(e["Correct Answer"])]
    assert out.canary == "canary:gpqa-test" and out.items[0].per_sample


def test_gpqa_refuses_empty_cells_and_mixed_canaries() -> None:
    rows = _gpqa_rows(2)
    rows[1]["Incorrect Answer 2"] = ""
    with pytest.raises(convert.SourceError):
        gpqa.convert("gpqa-diamond", rows)
    rows = _gpqa_rows(2)
    rows[0]["Canary String"] = "other"
    with pytest.raises(convert.SourceError):
        gpqa.convert("gpqa-diamond", rows)


def test_hle_text_only_and_prompt_shape() -> None:
    rows = [
        {
            "id": "a" * 24,
            "question": "Synthetic Q1",
            "image": "",
            "answer": "Synthetic A1",
            "answer_type": "exactMatch",
            "category": "Math",
            "canary": "c",
        },
        {
            "id": "b" * 24,
            "question": "Q2 with picture",
            "image": "data:image/png;base64,AAAA",
            "answer": "x",
            "answer_type": "exactMatch",
            "category": "Math",
            "canary": "c",
        },
        {
            "id": "c" * 24,
            "question": "Synthetic Q3",
            "image": None,
            "answer": "B",
            "answer_type": "multipleChoice",
            "category": "Other",
            "canary": "c",
            "partition": "knowledge",
        },
    ]
    out = hle.convert("hle-text", rows)
    assert [i.item_id for i in out.items] == ["a" * 24, "c" * 24]
    assert out.stats == {"rows": 3, "text_only": 2, "with_image_left_out": 1}
    first = out.items[0]
    assert first.messages == [
        {"role": "system", "content": HLE_SYSTEM_PROMPT},
        {"role": "user", "content": [{"type": "text", "text": "Synthetic Q1"}]},
    ]
    assert first.key == {"answer": "Synthetic A1", "answer_type": "exactMatch"}
    assert out.items[1].tags["partition"] == "knowledge"
    assert hle.question_of(first.messages) == "Synthetic Q1"
    with pytest.raises(convert.SourceError):
        hle.question_of([{"role": "user", "content": "plain"}])


def test_healthbench_drops_the_physician_response() -> None:
    row = {
        "id": "hb-1",
        "conversation": {"messages": [{"role": "user", "content": "synthetic?", "extra": 1}]},
        "rubric_items": [
            {"criterion_text": "Says synthetic thing", "points": 5},
            {"criterion_text": "Is rude", "points": -3},
        ],
        "use_case": "consult",
        "type": "good_faith",
        "difficulty": "typical",
        "physician_response": "SECRET REFERENCE",
        "canary_string": "healthbench:test",
    }
    out = healthbench.convert("healthbench-professional", [row])
    item = out.items[0]
    assert item.messages == [{"role": "user", "content": "synthetic?"}]
    assert item.key == {
        "rubric": [
            {"criterion": "Says synthetic thing", "points": 5},
            {"criterion": "Is rude", "points": -3},
        ]
    }
    assert "SECRET REFERENCE" not in json.dumps([item.messages, item.key, dict(item.tags)])
    bad = dict(row, rubric_items=[{"criterion_text": "x", "points": -1}])
    with pytest.raises(convert.SourceError):
        healthbench.convert("healthbench-professional", [bad])
    ends_with_assistant = dict(
        row, conversation={"messages": [{"role": "assistant", "content": "x"}]}
    )
    with pytest.raises(convert.SourceError):
        healthbench.convert("healthbench-professional", [ends_with_assistant])


def test_graphwalks_ids_tags_and_scan() -> None:
    rows = [
        {
            "prompt": "edges...\nOperation: synthetic",
            "answer_nodes": ["n1", "n2"],
            "prompt_chars": 10,
            "problem_type": "bfs",
        },
        {"prompt": "edges 2", "answer_nodes": [], "prompt_chars": 7, "problem_type": "parents"},
    ]
    out = graphwalks.convert("graphwalks-le128k", rows)
    assert [i.item_id for i in out.items] == ["le128k-0000", "le128k-0001"]
    assert out.items[0].tags == {
        "problem_type": "bfs",
        "length_bin": "0k-chars",
        "type_bin": "bfs:0k-chars",
        "chars": len(rows[0]["prompt"]),
        "upstream_bin_chars": 10,
    }
    assert graphwalks.length_bin({"prompt_chars": 437_501}) == "437k-chars"
    assert graphwalks.length_bin({"prompt_chars": 437_413}) == "437k-chars"
    assert out.items[0].scan_strings == ("n1, n2",) and out.items[1].scan_strings == ()
    assert out.canary is None
    with pytest.raises(convert.SourceError):
        graphwalks.convert("graphwalks-le128k", [dict(rows[0], problem_type="dfs")])


def test_replies_visible_follows_each_sets_terms() -> None:
    """Who may see a hosted set's replies: none for the gated no-reveal sets (the owner included),
    owner for HealthBench Professional (its card asks that examples not be revealed online, and a
    reply can quote the question), public for GraphWalks; every hosted set states it and why."""
    doc = convert.sources()["sets"]
    visible = {k: s["replies_visible"] for k, s in doc.items() if s.get("hosted")}
    assert visible == {
        "hle": "none",
        "gpqa": "none",
        "healthbench": "owner",
        "graphwalks": "public",
    }
    for s in doc.values():
        if s.get("hosted"):
            assert s["replies_visible"] in REPLY_VISIBILITY
            assert isinstance(s["replies_visible_basis"], str) and s["replies_visible_basis"]
            if s["gated"]:
                assert s["replies_visible"] == "none"
            # "public" only for a set whose terms make no reveal request
            if s["replies_visible"] == "public":
                assert s["licence"] == "MIT" and not s["gated"] and not s["terms"]


@pytest.mark.parametrize(
    ("visibility", "owner", "public"),
    [
        ("none", False, False),
        ("owner", True, False),
        ("public", True, True),
        ("other", False, False),
    ],
)
def test_replies_shown_by_audience(visibility: str, owner: bool, public: bool) -> None:
    assert replies_shown(visibility, "owner") is owner
    assert replies_shown(visibility, "public") is public
    assert replies_shown(visibility, "anyone") is False


def test_pack_header_states_replies_visible(tmp_path: Path) -> None:
    files = build_pack(
        set_id="s",
        config_id="c",
        items=_items(),
        source=SOURCE,
        converter=CONVERTER,
        canary=None,
        replies_visible="owner",
    )
    write_pack(files, tmp_path / "v")
    assert load_pack(tmp_path / "v").replies_visible == "owner"
    assert load_pack(_pack(tmp_path)).replies_visible == "none"
    for bad in (True, False, "everyone"):
        with pytest.raises(PackError):
            build_pack(
                set_id="s",
                config_id="c",
                items=_items(),
                source=SOURCE,
                converter=CONVERTER,
                canary=None,
                replies_visible=bad,  # type: ignore[arg-type]
            )
    # a header that does not state it, or states a boolean, is refused (rebuilt consistently, so
    # only that rule applies)
    for value in (None, True):
        header = json.loads(files["pack.json"])
        if value is None:
            del header["replies_visible"]
        else:
            header["replies_visible"] = value
        (tmp_path / "v" / "pack.json").write_bytes(
            json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
        )
        with pytest.raises(PackError):
            load_pack(tmp_path / "v")
