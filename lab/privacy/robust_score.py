"""Paired holdout and negative controls for the virtual client-side observer."""

import csv
import json
from pathlib import Path

import numpy as np

from robust import CASES
from score import fit
from service_score import compare_scores, features


def partition(rows):
    assert [r[0] for r in rows] == list(range(3200, 4800))
    usual = [i for i, (_, k, _) in enumerate(rows) if k != "mix"]
    mix = [i for i, (_, k, _) in enumerate(rows) if k == "mix"]
    assert len(usual) == 1280 and len(mix) == 320
    return usual[:640], usual[640:960], usual[960:], mix


def inputs(rows, period, timing, names=CASES):
    def observe(record):
        events = record["events"]
        if period == "first_second":
            events = [e for e in events if e[0] < 1000]
        return features({"events": events}, timing)

    return {
        name: np.asarray([observe(group[name]) for _, _, group in rows])
        for name in names
    }


def evaluate(rows, comparisons=None, periods=("all", "first_second")):
    train, cal, old, mix = partition(rows)
    if comparisons is None:
        comparisons = {
            base: (base + "_repeat", base + "_10", base + "_40", "ip", "ip_10")
            for base in ("app", "post")
        }
    names = set(comparisons).union(*comparisons.values())
    for period in periods:
        for timing in (False, True):
            x = inputs(rows, period, timing, sorted(names))
            for base, cases in comparisons.items():
                for case in cases:
                    a, b = x[base], x[case]
                    clf = fit(a[train], b[train])
                    neg, pos = clf.predict_proba(a)[:, 1], clf.predict_proba(b)[:, 1]
                    for pop, ids in (("known", old), ("mix", mix)):
                        stats = compare_scores(neg[cal], neg[ids], pos[ids])
                        stats["accepted"] = (
                            0.45 <= stats["auc"] <= 0.55
                            and stats["fp"] <= stats["n"] * 0.02
                            and stats["hits"] <= stats["n"] * 0.05
                        )
                        yield dict(
                            control=base,
                            case=case,
                            period=period,
                            observer="joint" if timing else "length",
                            tasks=pop,
                            identical=int(sum(np.all(a[ids] == b[ids], axis=1))),
                            **stats,
                        )


def cost(rows):
    _, _, a, b = partition(rows)
    report = {}
    for name in CASES:
        heldout = [rows[i][2][name] for i in a + b]
        durations = np.array([r["completion"] for r in heldout])
        wire = sum(abs(x) for r in heldout for _, x in r["events"])
        report[name] = {
            "median_ms": float(np.median(durations)),
            "p95_ms": round(float(np.percentile(durations, 95)), 2),
            "over_one_second": int(sum(durations >= 1000)),
            "wire_bytes": wire,
        }
    return report


if __name__ == "__main__":
    data = list(map(json.loads, Path("robust.jsonl").read_text().splitlines()))
    report = list(evaluate(data))
    with open("robust.csv", "w", newline="") as out:
        wr = csv.DictWriter(out, fieldnames=report[0])
        wr.writeheader()
        wr.writerows(report)
    Path("robust-cost.json").write_text(json.dumps(cost(data), indent=2) + "\n")
    for row in report:
        if row["period"] == "all" and row["observer"] == "joint":
            print(
                *(
                    row[k]
                    for k in (
                        "control",
                        "case",
                        "tasks",
                        "auc",
                        "hits",
                        "fp",
                        "accepted",
                    )
                )
            )
