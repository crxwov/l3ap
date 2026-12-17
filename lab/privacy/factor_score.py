"""Paired counterfactuals, preserving the original four-way task split."""

import csv
import json
from pathlib import Path

import numpy as np
from robust_score import partition
from score import fit
from service_score import compare_scores, features


def read():
    primary = list(map(json.loads, Path("robust.jsonl").read_text().splitlines()))
    second = list(map(json.loads, Path("factor.jsonl").read_text().splitlines()))
    for r, s in zip(primary, second, strict=True):
        if r[:2] != s[:2]:
            raise ValueError("unpaired workloads")
        r[2].update(s[2])
    return primary


def evaluate(rows):
    train, cal, old, mix = partition(rows)
    for timing in (False, True):
        vectors = {
            name: np.asarray([features(row[name], timing) for _, _, row in rows])
            for name in rows[0][2]
        }
        for delay in (0, 10):
            names = (
                ("app_10", "B10", "C10", "ip_10")
                if delay
                else ("app_repeat", "B", "C", "ip")
            )
            for base in ("app", "post"):
                for letter, case in zip("ABCD", names, strict=True):
                    a, b = vectors[base], vectors[case]
                    clf = fit(a[train], b[train])
                    neg, pos = clf.predict_proba(a)[:, 1], clf.predict_proba(b)[:, 1]
                    for workload, ids in (("known", old), ("mix", mix)):
                        stats = compare_scores(neg[cal], neg[ids], pos[ids])
                        yield dict(
                            control=base,
                            case=letter,
                            delay=delay,
                            observer="joint" if timing else "length",
                            tasks=workload,
                            **stats,
                        )


def check(report):
    with open("robust.csv", newline="") as src:
        reference = {
            (r["control"], r["case"], r["observer"], r["tasks"]): r
            for r in csv.DictReader(src)
            if r["period"] == "all"
        }
    checked = 0
    for r in report:
        if r["case"] == "D" or (r["case"] == "A" and r["control"] == "app"):
            case = (
                ("ip_10" if r["delay"] else "ip")
                if r["case"] == "D"
                else ("app_10" if r["delay"] else "app_repeat")
            )
            old = reference[r["control"], case, r["observer"], r["tasks"]]
            assert all(float(old[k]) == r[k] for k in ("auc", "hits", "fp"))
            checked += 1
    assert checked == 24


if __name__ == "__main__":
    result = list(evaluate(read()))
    check(result)
    with open("factor.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=result[0])
        writer.writeheader()
        writer.writerows(result)
    for row in result:
        if row["observer"] == "joint" and row["control"] == "app":
            print(*(row[k] for k in ("case", "delay", "tasks", "auc", "hits", "fp")))
