"""Causality and byte-accounting stress test for a virtual link, using lengths only."""

import json
from itertools import groupby
from pathlib import Path
from statistics import median

from h3lab import configs
from link import Access
from robust import profile
from service import simulate

CASES = ("data", "warm", "whole")


def buckets(arrivals):
    """Charge a two-byte record size and close completed ticks. No future writes."""
    result = []
    previous = 0
    for t, n in arrivals:
        if t < previous or n <= 0:
            raise ValueError("invalid arrival")
        previous = t
        tick = t // 1000 + 1
        if result and result[-1][0] == tick:
            result[-1] = (tick, result[-1][1] + n + 2)
        else:
            result.append((tick, n + 2))
    return result


def selected(rows, scenario):
    if scenario not in CASES:
        raise ValueError("unknown scenario")
    return [
        p
        for p in rows
        if scenario == "whole" or (p[3] and (scenario == "warm" or p[2]))
    ]


def prepare(rows, compute, scenario):
    """Create serialized flights. Only the task generator sees application phases."""
    packets = selected(rows, scenario)
    if not packets or packets[0][1] <= 0:
        raise ValueError("expected client first")
    sizes, work, schedule = [], [], []
    pending = False
    used = 0
    for outgoing, flight in groupby(packets, key=lambda p: p[1] > 0):
        group = list(flight)
        start = group[0][0]
        releases = buckets((p[0] - start, abs(p[1])) for p in group)
        schedule.append(releases)
        sizes.append((1 if outgoing else -1) * sum(n for _, n in releases))
        has_data = any(p[2] and p[3] for p in group)
        if outgoing:
            pending |= has_data
        elif pending and has_data:
            if used >= len(compute):
                raise ValueError("missing service time")
            work.append(compute[used])
            used += 1
            pending = False
        else:
            work.append(0)
    if used != len(compute) or pending:
        raise ValueError("incomplete exchange")
    if sum(map(abs, sizes)) != sum(abs(p[1]) + 2 for p in packets):
        raise ValueError("packet length accounting")
    return sizes, work, schedule


def collect():
    sessions = list(
        map(json.loads, Path("../packing/sessions.jsonl").read_text().splitlines())
    )[3200:]
    reference = list(map(json.loads, Path("robust.jsonl").read_text().splitlines()))
    totals = {
        arm: {"packets": 0, "flights": 0, "inner": 0, "charged": 0} for arm in CASES
    }
    durations = {arm: [] for arm in CASES}
    wire = {arm: [] for arm in CASES}
    with Path("causal.jsonl").open("w") as out:
        for i, (r, (idx, kind, base)) in enumerate(
            zip(sessions, reference, strict=True)
        ):
            if (r["id"], r["kind"]) != (idx, kind) or idx != i + 3200:
                raise ValueError("unmatched task")
            rtt, compute = profile(idx, len(r["writes"]) // 2)
            cfg = configs()
            group = {}
            for arm in CASES:
                sizes, work, schedule = prepare(r["packets"], compute, arm)
                result = simulate(
                    cfg,
                    sizes,
                    rtt,
                    work,
                    "native",
                    access=Access(idx),
                    schedule=schedule,
                )
                packets = selected(r["packets"], arm)
                total = totals[arm]
                total["packets"] += len(packets)
                total["flights"] += len(sizes)
                total["inner"] += sum(abs(p[1]) for p in packets)
                total["charged"] += result["bytes"]
                if result["bytes"] != sum(map(abs, sizes)):
                    raise ValueError("incomplete delivery")
                ref = base["app"]

                def volume(q):
                    return sum(abs(n) for t, n in q["events"])

                durations[arm].append(result["completion"] - ref["completion"])
                wire[arm].append(volume(result) / volume(ref) - 1)
                group[arm] = result
            print(json.dumps([idx, kind, group], separators=(",", ":")), file=out)
            if (i + 1) % 400 == 0:
                print(i + 1, flush=True)
    for arm, results in totals.items():
        results["median_extra_completion_ms"] = median(durations[arm])
        results["median_extra_wire_fraction"] = round(median(wire[arm]), 6)
    Path("causal-summary.json").write_text(json.dumps(totals, indent=2) + "\n")


if __name__ == "__main__":
    collect()
