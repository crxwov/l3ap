"""Additional primary checks, using Python standard library only."""

import json
import random
from collections import Counter
from pathlib import Path
from coding import blocks, wire, encode
from study import windows, metrics


def audit():
    rng = random.Random(920)
    totals = Counter()
    pairs = []
    for line in Path("mtu-1360.jsonl").read_text().splitlines():
        row = json.loads(line)
        fees = Counter()
        for w in windows(row, 1000):
            for mode in ("raw", "code", "copy"):
                fees[mode] += metrics(w, 60, mode)["bytes"]
            for g in blocks(w, 60, "code"):
                primary, other, tails = g
                if not tails:
                    continue
                k = len(primary)
                raw = [rng.randbytes(n) for n in primary + other]
                encoded = encode(raw, k, tails)
                null = encoded.copy()
                null[-1] = (
                    raw[k - 1],
                    rng.randbytes(len(encoded[-1][1])),
                    encoded[-1][2],
                )

                def sizes(group):
                    return [len(a) + len(b) + 68 for a, b, n in group]

                assert sizes(encoded) == sizes(null) == wire(g, 60)
                totals["identical_groups"] += 1
                totals["n_anchor"] += k
                totals["n_protected"] += len(other)
                totals["protected_bytes"] += sum(other)
        pairs.append((fees["raw"], fees["copy"], fees["code"]))
        totals["sessions_net_gain"] += fees["code"] < fees["raw"]
        totals["sessions_beating_copy"] += fees["code"] < fees["copy"]
        for k, v in fees.items():
            totals[k] += v
        for w in windows({"packets": [p for p in row["packets"] if p[2] > 0]}, 1000):
            for mode in ("raw", "code"):
                totals[mode + "_payload_only"] += metrics(w, 60, mode)["bytes"]
    interval = []
    for _ in range(2500):
        raw, copy, code = map(sum, zip(*rng.choices(pairs, k=len(pairs))))
        interval.append((100 * (1 - code / raw), 100 * (1 - code / copy)))
    for i, name in enumerate(("raw", "copy")):
        vals = sorted(v[i] for v in interval)
        totals["ci_vs_" + name] = [vals[62], vals[2437]]
    return totals


if __name__ == "__main__":
    report = audit()
    print(report)
    Path("audit.json").write_text(json.dumps(report, indent=2))
