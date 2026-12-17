"""Offline accounting for strictly alternating application messages."""
import json
from collections import Counter
from itertools import groupby
from math import log
from pathlib import Path
from statistics import median


def frames(messages, mode):
    out = []
    for n in messages:
        sign = 1 if n > 0 else -1
        size = abs(n)
        if mode == 'pull':
            out.extend([sign * 64, -sign * 64])
        for offset in range(0, size, 1200):
            if mode == 'grant' and offset == 1200:
                out.append(-sign * 64)
            out.append(sign * (64 + min(size - offset, 1200)))
    return out


def recover(trace):
    data = (n for n in trace if abs(n) != 64)
    return [(1 if positive else -1) * sum(abs(n)-64 for n in run)
            for positive, run in groupby(data, lambda n: n > 0)]


def elapsed(trace, rtt):
    runs = sum(1 for _ in groupby(trace, lambda n: n > 0))
    return runs * rtt / 2 + sum(map(abs, trace)) * 8 / 20000


def classify(rows, traces):
    features = [(log(sum(n for n in t if n > 0)),
                 log(sum(-n for n in t if n < 0))) for t in traces]
    hits = 0
    for i, (x, y) in enumerate(features[800:], 800):
        distances = sorted(((x-a)**2 + (y-b)**2, j)
                           for j, (a, b) in enumerate(features[:800]))
        votes = Counter(rows[j][1] for _, j in distances[:5])
        hits += votes.most_common(1)[0][0] == rows[i][1]
    return hits


def evaluate(rows, mode, baseline):
    traces = [frames(msg, mode) for _, _, msg in rows]
    hits = classify(rows, traces)
    result = dict(correct=hits, test_size=len(rows)-800,
                  exact_sessions=sum(recover(t) == row[2] for t, row in zip(traces, rows)),
                  total_bytes=sum(sum(map(abs, t)) for t in traces))
    for rtt in [5, 40, 100]:
        times = [elapsed(t, rtt) for t in traces]
        penalties = [100*(t/elapsed(b, rtt)-1) for t,b in zip(times, baseline)]
        result[str(rtt)] = dict(median_ms=round(median(times), 3),
                                median_penalty_pct=round(median(penalties), 3))
    return result


if __name__ == '__main__':
    rows = list(map(json.loads, Path('workloads.jsonl').read_text().splitlines()))
    assert [r[0] for r in rows] == list(range(1200))
    assert all(a*b < 0 for _,_,m in rows for a,b in zip(m,m[1:]))
    baseline = [frames(m, 'push') for _,_,m in rows]
    report = {mode:evaluate(rows, mode, baseline) for mode in ('push','pull','grant')}
    Path('results.json').write_text(json.dumps(report, indent=2))
    print(report)
