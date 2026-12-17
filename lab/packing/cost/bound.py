"""Offline lower bound, no network code. All times are integer microseconds."""
import csv
import json
import random
from collections import defaultdict
from pathlib import Path
from statistics import median


def minimum(rows, delay):
    # At t we only use arrivals up through t, including simultaneous arrivals.
    deadlines = defaultdict(dict)
    for i, row in enumerate(rows):
        total = 0
        for t, n in row:
            total += n
            deadlines[t + delay][i] = total
    arrived = [0] * len(rows)
    served = [0] * len(rows)
    cursor = [0] * len(rows)
    cost = 0
    for now, required in sorted(deadlines.items()):
        need = max(target - served[i] for i, target in required.items())
        if need <= 0:
            continue
        cost += need
        for i, row in enumerate(rows):
            j = cursor[i]
            while j < len(row) and row[j][0] <= now:
                arrived[i] += row[j][1]
                j += 1
            cursor[i] = j
            served[i] = min(arrived[i], served[i] + need)
    assert served == [sum(n for _, n in row) for row in rows]
    return cost


def buckets(rows, delay):
    maxima = defaultdict(int)
    for row in rows:
        counts = defaultdict(int)
        for t, n in row:
            counts[t // (delay + 1)] += n
        for k, n in counts.items():
            maxima[k] = max(maxima[k], n)
    return sum(maxima.values())


def read(row):
    start = row["packets"][0][0]
    return [[(t - start, abs(n)) for t,n,_,_ in row["packets"] if n*sign > 0]
            for sign in (1, -1)]


def run():
    path = Path(__file__).resolve().parent
    sessions = list(map(json.loads, (path.parent / "sessions.jsonl").read_text().splitlines()))[3600:]
    assert [s["id"] for s in sessions] == list(range(3600,4800))
    traces = {s["id"]: read(s) for s in sessions}
    with (path / "cost.csv").open("w", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["groups","k","delay_us","optimal_extra_pct","fixed_extra_pct","median_group_extra_pct","input_bytes","optimal_bytes","fixed_bytes"])
        for mode in ("random", "same_kind", "volume_oracle", "prefix_1ms", "direction_oracle"):
            order = list(traces)
            random.Random(71).shuffle(order)
            if mode == "same_kind":
                order.sort(key=lambda i:sessions[i-3600]["kind"])
            if mode == "volume_oracle":
                order.sort(key=lambda i:sum(n for r in traces[i] for _,n in r))
            if mode in ("prefix_1ms", "direction_oracle"):
                def profile(i):
                    a, b = [sum(n for t,n in r if mode == "direction_oracle" or t <= 1000)
                            for r in traces[i]]
                    return (int(10*a/(a+b)), a+b)
                order.sort(key=profile)
            for k in (2,4,8,16):
                for delay in (0,100,500,1000,2000,5000,10000,None):
                    total = optimal = fixed = 0
                    extra = []
                    for j in range(0,len(order),k):
                        group = [traces[i] for i in order[j:j+k]]
                        base = needed = simple = 0
                        for direction in zip(*group):
                            sizes = [sum(n for _,n in row) for row in direction]
                            base += sum(sizes)
                            floor = max(sizes)
                            m = minimum(direction,delay) if delay is not None else floor
                            b = buckets(direction,delay) if delay is not None else floor
                            assert floor <= m <= b <= sum(sizes)
                            needed += k*m
                            simple += k*b
                        total += base
                        optimal += needed
                        fixed += simple
                        extra.append(100*(needed/base-1))
                    writer.writerow([mode,k,delay if delay is not None else "inf",
                                     round(100*(optimal/total-1),3),round(100*(fixed/total-1),3),
                                     round(median(extra),3),total,optimal,fixed])


if __name__ == "__main__":
    run()
