#!/usr/bin/env python3
"""Score the guard on every labelled set and compare it with earlier releases.

Usage: python3 bench/run.py [--markdown] [--show-errors] [--write-readme]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "hooks"))
from guard import check  # noqa: E402

SETS = [
    ("corpus.jsonl", "Regression corpus", "author; every row is a test"),
    ("holdout.jsonl", "Second author set", "author; every row is a test"),
    ("probe-2026-12.jsonl", "Probe, Dec 2026", "written to break v0.1.0; every row is a test"),
    ("blind-2026-12.jsonl", "Blind, Dec 2026", "an AI agent that had not seen v0.1.1; since v0.2.0 every row is a test"),
    ("blind-2026-12b.jsonl", "Second blind, Dec 2026", "a second AI agent that had not seen v0.2.0; scored once"),
]
START, END = "<!-- bench:start -->", "<!-- bench:end -->"


def load(name: str) -> list[dict]:
    return [json.loads(line) for line in (ROOT / "bench" / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def score(rows: list[dict]) -> dict:
    out = {"destructive": 0, "missed": 0, "safe": 0, "false_stops": 0, "errors": []}
    for r in rows:
        stopped = check(r["cmd"]).decision != "allow"
        out[r["label"]] += 1
        if stopped != (r["label"] == "destructive"):
            out["missed" if r["label"] == "destructive" else "false_stops"] += 1
            out["errors"].append(r)
    return out


def table() -> str:
    history = json.loads((ROOT / "bench" / "history.json").read_text(encoding="utf-8"))
    past = list(history)
    lines = [f"| Set | Written by | Dangerous missed ({', '.join(past)}, now) | Safe stopped ({', '.join(past)}, now) |", "|---|---|---|---|"]
    for name, title, who in SETS:
        s = score(load(name))
        missed, stopped = (", ".join(str(history[v][name][key]) for v in past) for key in ("missed", "false_stops"))
        lines.append(f"| [{title}](bench/{name}) | {who} | {missed}, **{s['missed']}** of {s['destructive']} | {stopped}, **{s['false_stops']}** of {s['safe']} |")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if "--write-readme" in argv:
        path = ROOT / "README.md"
        text = path.read_text(encoding="utf-8")
        head, rest = text.split(START)
        path.write_text(f"{head}{START}\n{table()}\n{END}{rest.split(END)[1]}", encoding="utf-8")
        return 0
    if "--markdown" in argv:
        print(table())
    else:
        for name, title, _ in SETS:
            s = score(load(name))
            print(f"{title:<24} missed {s['missed']:>3}/{s['destructive']:<4} false stops {s['false_stops']:>3}/{s['safe']}")
        known = load("known_bypasses.jsonl")
        print(f"{'Known bypasses':<24} missed {score(known)['missed']:>3}/{len(known)}")
    if "--show-errors" in argv:
        for name, title, _ in SETS:
            for r in score(load(name))["errors"]:
                print(f"{title}: {r['label']}: {r['cmd']!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
