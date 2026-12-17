"""Paired batch accounting, exact conditional loss estimates. No transmitted packets."""

import csv
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path
from coding import blocks, wire, encode, decode


def windows(row, delay):
    for sign in (1, -1):
        active = []
        deadline = 0
        for t, n, _, _ in row["packets"]:
            if sign * n <= 0:
                continue
            if active and (not delay or t > deadline):
                yield tuple(active)
                active = []
            if not active:
                deadline = t + delay
            active.append(abs(n))
        if active:
            yield tuple(active)


def failure(k, p):
    return 1 - (1 - p) ** k - k * p * (1 - p) ** (k - 1)


@lru_cache(maxsize=60000)
def metrics(sizes, h, mode):
    m = Counter()
    for g in blocks(sizes, h, mode):
        main, other, tails = g
        lengths = wire(g, h)
        assert max(lengths) <= 1500
        m["bytes"] += sum(lengths)
        m["sent"] += len(lengths)
        m["source"] += len(main) + len(other)
        m["protected"] += len(other)
        m["xor_groups"] += int(sum(bool(t) for t in tails) > 2)
        m["groups"] += bool(other)
        if not tails and len(main) > 1:
            m["joint"] += 1
        if tails:
            m["parity"] += tails[-1]
            k = sum(n > 0 for n in tails)
            m["burst_extra"] += sum(
                a > 0 and b > 0 for a, b in zip(tails, tails[1:])
            ) * len(other)
            for p in (1, 5):
                m["loss" + str(p)] += len(other) * failure(k, p / 100)
        for p in (1, 5):
            m["loss" + str(p)] += len(main) * p / 100
    assert m["source"] == len(sizes)
    return m


def study():
    matched = None
    for mtu in (1360, 1280, 1420):
        rows = list(map(json.loads, Path(f"mtu-{mtu}.jsonl").read_text().splitlines()))
        tasks = [(r["id"], r["kind"], [n for t, n in r["writes"]]) for r in rows]
        if matched is None:
            matched = tasks
        assert tasks == matched and len(rows) == 1200
        for delay in (1000, 0, 250, 5000):
            counts = Counter(win for row in rows for win in windows(row, delay))
            for h in (60, 44, 72):
                for mode in ("raw", "plain", "copy", "code"):
                    m = Counter()
                    for win, count in counts.items():
                        for key, val in metrics(win, h, mode).items():
                            m[key] += val * count
                    if mode == "raw":
                        ref = m["bytes"]
                        orig = m["source"]
                    assert orig == m["source"]
                    yield dict(
                        mtu=mtu,
                        wait_us=delay if mode != "raw" else 0,
                        window=delay,
                        header=h,
                        mode=mode,
                        source=orig,
                        sent=m["sent"],
                        total_bytes=m["bytes"],
                        saving_pct=round(100 * (1 - m["bytes"] / ref), 5),
                        protected=m["protected"],
                        groups=m["groups"],
                        xor_groups=m["xor_groups"],
                        repair_bytes=m["parity"],
                        joint_pct=round(100 * m["joint"] / m["sent"], 5),
                        loss_1_pct=round(m["loss1"] * 100 / orig, 6),
                        loss_5_pct=round(m["loss5"] * 100 / orig, 6),
                        burst_extra=m["burst_extra"],
                    )


def verify_primary():
    # One single or double consecutive erasure, uniformly placed in a session-direction.
    # Check every used coded group with actual byte vectors.
    total = Counter()
    for line in Path("mtu-1360.jsonl").read_text().splitlines():
        row = json.loads(line)
        for sign in (1, -1):
            side = {"packets": [p for p in row["packets"] if p[1] * sign > 0]}
            for mode in ("raw", "plain", "copy", "code"):
                harm = []
                extra = 0
                for win in windows(side, 1000):
                    for main, other, tails in blocks(win, 60, mode):
                        if not tails:
                            harm.append(len(main))
                            continue
                        harm.extend([1] * len(main))
                        extra += sum(
                            a > 0 and b > 0 for a, b in zip(tails, tails[1:])
                        ) * len(other)
                        if mode == "code":
                            k = len(main)
                            raw = [
                                bytes([i + 1]) * n for i, n in enumerate(main + other)
                            ]
                            batch = encode(raw, k, tails)
                            assert decode(batch) == raw
                            for i in range(k):
                                lost = batch.copy()
                                lost[i] = None
                                expected = raw.copy()
                                expected[i] = None
                                assert decode(lost) == expected
                                total["erasure_checks"] += 1
                total[mode + "_max"] = max(total[mode + "_max"], max(harm))
                total[mode + "_positions"] += len(harm) - 1
                total[mode + "_lost"] += 2 * sum(harm) - harm[0] - harm[-1] + extra
    return total


if __name__ == "__main__":
    with open("summary.csv", "w", newline="") as f:
        for i, row in enumerate(study()):
            if i == 0:
                writer = csv.DictWriter(f, fieldnames=row.keys())
                writer.writeheader()
            writer.writerow(row)
    result = verify_primary()
    Path("burst.json").write_text(json.dumps(result, indent=2))
    print(result)
