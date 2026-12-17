"""Paired clock controls for causal.py. All exchanges are in-memory only."""

import json
from pathlib import Path

from causal import prepare
from h3lab import configs
from link import Access
from robust import profile
from service import simulate

ARMS = ("tick", "tick_repeat", "free", "fused")


def collect():
    sessions = list(
        map(json.loads, Path("../packing/sessions.jsonl").read_text().splitlines())
    )[3200:]
    reference = list(map(json.loads, Path("causal.jsonl").read_text().splitlines()))
    with Path("clock.jsonl").open("w") as out:
        for i, (r, (idx, kind, _)) in enumerate(zip(sessions, reference, strict=True)):
            if (r["id"], r["kind"]) != (idx, kind) or idx != i + 3200:
                raise ValueError("unmatched task")
            sizes = [n for _, n in r["writes"]]
            rtt, compute = profile(idx, len(sizes) // 2)
            charged, work, _ = prepare(r["packets"], compute, "data")
            if work != compute:
                raise ValueError("different task")
            cfg = configs()
            group = {}
            for arm in ARMS:
                lengths = sizes if arm.startswith("tick") else charged
                wait = int(arm != "free")
                releases = [[(wait, abs(n))] for n in lengths]
                record = simulate(
                    cfg,
                    lengths,
                    rtt,
                    compute,
                    "native",
                    access=Access(idx),
                    schedule=releases,
                )
                if record["bytes"] != sum(map(abs, lengths)):
                    raise ValueError("unexpected delivery")
                group[arm] = record
            print(json.dumps([idx, kind, group], separators=(",", ":")), file=out)
            if (i + 1) % 400 == 0:
                print(i + 1, flush=True)


def summarize(rows):
    sessions = list(
        map(json.loads, Path("../packing/sessions.jsonl").read_text().splitlines())
    )[3200:]
    report = {
        "flights": 0,
        "multiple_releases": 0,
        "tasks_split": 0,
        "tasks_equal": 0,
        "equal_unsplit": 0,
    }
    for r, (idx, kind, group) in zip(sessions, rows, strict=True):
        if (r["id"], r["kind"]) != (idx, kind):
            raise ValueError("unmatched summary")
        _, compute = profile(idx, len(r["writes"]) // 2)
        _, _, schedule = prepare(r["packets"], compute, "data")
        split = sum(len(g) > 1 for g in schedule)
        report["flights"] += len(schedule)
        report["multiple_releases"] += split
        report["tasks_split"] += bool(split)
        equal = group["fused"] == group["data"]
        report["tasks_equal"] += equal
        report["equal_unsplit"] += not split and equal
    report["tick_vs_free_app_events_changed"] = sum(
        r["tick"]["events"] != r["app"]["events"] for _, _, r in rows
    )
    report["tick_vs_free_app_length_sequences_changed"] = sum(
        [n for _, n in r["tick"]["events"]] != [n for _, n in r["app"]["events"]]
        for _, _, r in rows
    )
    Path("clock-summary.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    collect()
