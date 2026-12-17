"""Use the same observers and fixed calibration as the access-link experiment."""

import csv
import json
from pathlib import Path

from causal import CASES
from clock_audit import ARMS, summarize
from robust_score import evaluate


def read(extra=False):
    primary = list(map(json.loads, Path("robust.jsonl").read_text().splitlines()))
    files = [("causal.jsonl", CASES)]
    if extra:
        files.append(("clock.jsonl", ARMS))
    for path, names in files:
        second = list(map(json.loads, Path(path).read_text().splitlines()))
        for r, s in zip(primary, second, strict=True):
            if r[:2] != s[:2] or set(s[2]) != set(names):
                raise ValueError("unpaired workloads")
            r[2].update(s[2])
    return primary


def write(rows, filename, comparisons, periods=("all", "first_second")):
    report = list(evaluate(rows, comparisons, periods))
    with open(filename, "w", newline="") as out:
        wr = csv.DictWriter(out, fieldnames=report[0])
        wr.writeheader()
        wr.writerows(report)
    for row in report:
        if (
            row["observer"] == "joint"
            and row["period"] == "all"
            and row["control"] != "post"
        ):
            print(
                *(row[k] for k in ("control", "case", "tasks", "auc", "hits", "fp")),
                flush=True,
            )


if __name__ == "__main__":
    rows = read(extra=True)
    summarize(rows)
    write(rows, "causal.csv", {"app": CASES, "post": CASES})
    write(
        rows,
        "clock.csv",
        {
            "app": ("tick", "free"),
            "tick": ("tick_repeat", "fused", *CASES),
            "fused": ("data",),
        },
    )
