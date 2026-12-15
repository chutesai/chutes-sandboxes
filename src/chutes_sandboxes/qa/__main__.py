"""``python -m chutes_sandboxes.qa``: build and check QA packs from your own copy of a dataset.

    python -m chutes_sandboxes.qa sources
    python -m chutes_sandboxes.qa pack --config gpqa-diamond --source gpqa_diamond.csv --out DIR
    python -m chutes_sandboxes.qa check --pack DIR

``pack`` refuses a source file that is not the pinned one (its sha256, ``qa/sources.json``).
``check`` re-reads a pack (every digest), grades each item's key against itself where a code
grader exists (it must score 1), grades a perturbed key (it must not), and runs the key scan over
every prompt (it must find nothing). Output is counts and digests only, never item text.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from chutes_sandboxes.qa import CONVERTER_VERSION
from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa.convert import check_pinned, config_entry, converter, read_source, sources
from chutes_sandboxes.qa.pack import build_pack, load_pack, write_pack


def _pack(args: argparse.Namespace) -> int:
    set_id, entry, config = config_entry(args.config)
    source = config["source"]
    path = Path(args.source)
    check_pinned(path, source)
    rows = read_source(config["converter"], path)
    converted = converter(config["converter"])(args.config, rows)
    if len(converted.items) != config["items"]:
        print(
            f"{args.config}: {len(converted.items)} items, the pin says {config['items']}",
            file=sys.stderr,
        )
        return 1
    files = build_pack(
        set_id=set_id,
        config_id=args.config,
        items=converted.items,
        source={
            "repo": source["repo"],
            "revision": source["revision"],
            "path": source["path"],
            "sha256": source["sha256"],
            "licence": entry["licence"],
            "terms": entry["terms"],
            "harness": entry["harness"],
        },
        converter={"name": config["converter"], "version": CONVERTER_VERSION},
        canary=converted.canary,
        replies_visible=entry["replies_visible"],
    )
    header_sha = write_pack(files, Path(args.out))
    header = json.loads(files["pack.json"])
    print(
        json.dumps(
            {
                "config": args.config,
                "items": header["items"],
                "scan_strings": header["scan_strings"],
                "pack_sha256": header_sha,
                "replies_visible": header["replies_visible"],
                "files": header["files"],
                "stats": converted.stats,
            },
            sort_keys=True,
        )
    )
    return 0


def _perturbed_letter(letter: str) -> str:
    return g.LETTERS[(g.LETTERS.index(letter) + 1) % 4]


def _check(args: argparse.Namespace) -> int:
    pack = load_pack(Path(args.pack))
    method = sources()["sets"][pack.header["set_id"]]["grading"]
    report: dict[str, Any] = {
        "config": pack.header["config_id"],
        "items": len(pack.item_ids),
        "method": method,
        "scan_strings": len(pack.scan),
        "scan_hits_on_prompts": 0,
        "gold_scored_1": 0,
        "perturbed_scored_below_1": 0,
        "self_check": "not applicable (judge-graded: checked in the judge calibration)",
    }
    for item_id in pack.item_ids:
        prompt = pack.prompts[item_id]
        bodies = (
            [{"messages": m} for m in prompt.messages]
            if prompt.per_sample
            else [{"messages": prompt.messages}]
        )
        report["scan_hits_on_prompts"] += sum(len(g.scan_hits(b, pack.scan)) for b in bodies)
        key = pack.keys[item_id]
        if method == "mcq_letter":
            report["self_check"] = "code grader"
            for letter in key["letters"]:
                gold = g.grade_mcq_letter(f"Answer: {letter}", letter).score_micros
                bad = g.grade_mcq_letter(
                    f"Answer: {_perturbed_letter(letter)}", letter
                ).score_micros
                report["gold_scored_1"] += gold == g.MICROS
                report["perturbed_scored_below_1"] += bad < g.MICROS
        elif method == "graphwalks_f1":
            report["self_check"] = "code grader"
            nodes = key["answer_nodes"]
            gold = g.grade_graphwalks(
                "Final Answer: [" + ", ".join(nodes) + "]", nodes
            ).score_micros
            wrong = [*nodes, "zz-not-a-node"] if nodes else ["zz-not-a-node"]
            bad = g.grade_graphwalks("Final Answer: [" + ", ".join(wrong) + "]", nodes).score_micros
            report["gold_scored_1"] += gold == g.MICROS
            report["perturbed_scored_below_1"] += bad < g.MICROS
    print(json.dumps(report, sort_keys=True))
    expected = len(pack.item_ids) * (
        len(pack.keys[pack.item_ids[0]]["letters"]) if method == "mcq_letter" else 1
    )
    ok = report["scan_hits_on_prompts"] == 0
    if report["self_check"] == "code grader":
        ok = (
            ok
            and report["gold_scored_1"] == expected
            and report["perturbed_scored_below_1"] == expected
        )
    return 0 if ok else 1


def _sources(_: argparse.Namespace) -> int:
    print(json.dumps(sources(), indent=1, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m chutes_sandboxes.qa")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pack", help="build a pack from the pinned source file")
    p.add_argument("--config", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=_pack)
    c = sub.add_parser("check", help="re-read a pack and self-check its graders and scan")
    c.add_argument("--pack", required=True)
    c.set_defaults(func=_check)
    s = sub.add_parser("sources", help="print the pins")
    s.set_defaults(func=_sources)
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
