"""Paired sensitivity to serializing control flights on a virtual FIFO link."""

import json
from pathlib import Path
from statistics import median

from causal_score import read, write
from robust_score import partition


def joined():
    rows = read(extra=True)
    overlap = map(json.loads, Path("overlap.jsonl").read_text().splitlines())
    for r, s in zip(rows, overlap, strict=True):
        if r[:2] != s[:2]:
            raise ValueError("unmatched tasks")
        r[2].update(s[2])
        for a, b in (
            ("app", "paired_app"),
            ("data", "paired_data"),
            ("warm", "concurrent"),
        ):
            if r[2][a]["bytes"] != r[2][b]["bytes"]:
                raise ValueError("unbalanced charges")
    return rows


def cost(rows):
    _, _, known, mix = partition(rows)
    groups = [rows[i][2] for i in known + mix]

    def delta(case, metric):
        return median(
            row[case][metric] - row["paired_app"]["completion"] for row in groups
        )

    def wire(case):
        def volume(r):
            return sum(abs(x) for t, x in r["events"])

        return round(
            median(volume(row[case]) / volume(row["paired_app"]) - 1 for row in groups),
            6,
        )

    return {
        "tasks": len(groups),
        "application_ms": median(row["paired_app"]["completion"] for row in groups),
        "data_extra_ms": delta("paired_data", "completion"),
        "warm_extra_ms": delta("warm", "completion"),
        "concurrent_response_extra_ms": delta("concurrent", "response"),
        "concurrent_drained_extra_ms": delta("concurrent", "completion"),
        "warm_extra_wire_fraction": wire("warm"),
        "concurrent_extra_wire_fraction": wire("concurrent"),
    }


if __name__ == "__main__":
    data = joined()
    Path("overlap-summary.json").write_text(json.dumps(cost(data), indent=2) + "\n")
    write(
        data,
        "overlap.csv",
        {
            "paired_app": ("paired_data", "concurrent"),
            "paired_data": ("concurrent",),
            "warm": ("concurrent",),
            "tick": ("concurrent",),
        },
    )
    for _, _, row in data:
        for name in ("paired_app", "paired_data", "concurrent"):
            trace = row[name]
            trace["events"] = trace["events"] + trace["tail"]
    write(
        data,
        "fixed-window.csv",
        {"paired_app": ("paired_data", "concurrent"), "paired_data": ("concurrent",)},
        periods=("first_second",),
    )
