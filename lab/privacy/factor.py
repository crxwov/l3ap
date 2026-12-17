"""Factorial negative controls. Inputs carry sizes only, not IP traffic."""

import json
import random
from itertools import accumulate, pairwise
from pathlib import Path

from h3lab import configs
from link import Access
from robust import profile
from service import simulate

EXTRA = ("B", "C", "B10", "C10")


def partition_bytes(total, group):
    # Preserve the count and relative proportions, not the content of fragments.
    if not group or total < len(group) or min(group) < 1:
        raise ValueError("invalid accounting")
    boundaries = [0] + [round(total * x / sum(group)) for x in accumulate(group)]
    pieces = [y - x for x, y in pairwise(boundaries)]
    if min(pieces) < 1 or sum(pieces) != total:
        raise ValueError("infeasible control")
    return pieces


def trial(cfg, row, case):
    idx, _, sizes, groups = row
    delay = 10 if case.endswith("10") else 0
    if case.startswith("B"):
        parts = [partition_bytes(abs(n), g) for n, g in zip(sizes, groups, strict=True)]
    else:
        parts = None
        sizes = [sum(g) * (1 - 2 * (i % 2)) for i, g in enumerate(groups)]
    rtt, compute = profile(idx, len(sizes) // 2)
    result = simulate(
        cfg,
        sizes,
        rtt,
        [t + delay for t in compute],
        "native",
        access=Access(idx),
        segments=parts,
    )
    if result["bytes"] != sum(map(abs, sizes)):
        raise ValueError("accounting mismatch")
    return result


if __name__ == "__main__":
    rng = random.Random(63289)
    with Path("factor.jsonl").open("w") as out:
        for i, row in enumerate(
            map(json.loads, Path("profiles.jsonl").read_text().splitlines())
        ):
            assert row[0] == 3200 + i
            cfg = configs()
            group = {
                case: trial(cfg, row, case) for case in rng.sample(EXTRA, len(EXTRA))
            }
            print(json.dumps([row[0], row[1], group], separators=(",", ":")), file=out)
            if (i + 1) % 400 == 0:
                print(i + 1, flush=True)
