"""One observation point and heterogeneous processing costs. Never sends traffic."""

import json
import random
from pathlib import Path

from h3lab import configs
from link import Access
from service import simulate

CASES = (
    "app",
    "app_repeat",
    "app_10",
    "app_40",
    "post",
    "post_repeat",
    "post_10",
    "post_40",
    "ip",
    "ip_10",
)


def profile(idx, turns):
    rng = random.Random(3017 + idx)
    rtt = 2 * rng.randint(5, 40)
    typical = rng.choice((4, 10, 20, 40, 80))
    compute = [
        min(500, max(1, round(rng.lognormvariate(0, 0.65) * typical)))
        for _ in range(turns)
    ]
    return rtt, compute


def trial(cfg, row, case):
    idx, _, sizes, trains = row
    body = case.startswith("ip")
    if body:
        sizes = [sum(v) * (1 - 2 * (j % 2)) for j, v in enumerate(trains)]
    delay = 10 if case.endswith("_10") else 40 if case.endswith("_40") else 0
    rtt, times = profile(idx, len(sizes) // 2)
    result = simulate(
        cfg,
        sizes,
        rtt,
        [v + delay for v in times],
        "post" if case.startswith("post") else "native",
        access=Access(idx),
        segments=trains if body else None,
    )
    if (
        result["bytes"] != sum(map(abs, sizes))
        or result["events"][-1][0] != result["completion"]
    ):
        raise ValueError("invalid accounting")
    return result


def collect():
    rng = random.Random(782)
    with Path("robust.jsonl").open("w") as out:
        for i, row in enumerate(
            map(json.loads, Path("profiles.jsonl").read_text().splitlines())
        ):
            idx, kind, _, _ = row
            assert idx == i + 3200
            cfg = configs()
            group = {
                case: trial(cfg, row, case) for case in rng.sample(CASES, len(CASES))
            }
            print(json.dumps([idx, kind, group], separators=(",", ":")), file=out)
            if (i + 1) % 100 == 0:
                print(i + 1, flush=True)


if __name__ == "__main__":
    collect()
