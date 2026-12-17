"""Separate network-observable features from simulator-only cost fields."""

import csv
import itertools
import json
from pathlib import Path

import numpy as np
from score import fit, vector
from service import ARMS
from sklearn.metrics import roc_auc_score


def features(row, with_time):
    times, sizes = zip(*row["events"])
    out = vector(list(sizes)) + vector(list(reversed(sizes)))
    out.extend([len(sizes), sum(a * b < 0 for a, b in itertools.pairwise(sizes))])
    for sign in (-1, 1):
        mags = [sign * x for x in sizes if sign * x > 0]
        out.extend([len(mags), sum(mags), min(mags, default=0), max(mags, default=0)])
    if with_time:
        gaps = [t - s for s, t in itertools.pairwise(times)]
        out += vector(gaps) + vector(list(reversed(gaps)))
        out.append(times[-1] - times[0])
        for sign in (-1, 1):
            # Summarize inter-flight times using only directions and send timestamps.
            turns = sorted(
                dt
                for dt, a, b in zip(gaps, sizes, sizes[1:])
                if sign * a > 0 > sign * b
            )
            out += (
                [turns[0], turns[len(turns) // 2], turns[-1], sum(turns)]
                if turns
                else [0] * 4
            )
    return out


def split(rows):
    assert [r[0] for r in rows] == list(range(1200, 3200))
    known = [i for i, (_, kind, _) in enumerate(rows) if kind != "mix"]
    mix = [i for i, (_, kind, _) in enumerate(rows) if kind == "mix"]
    assert len(known) == 1600 and len(mix) == 400
    return known[:800], known[800:1200], known[1200:], mix


def paired_interval(neg, pos):
    """Fixed model, 1000 paired bootstrap samples of evaluation tasks."""
    if len(neg) != len(pos):
        raise ValueError("unpaired")
    n = len(neg)
    samples = np.random.default_rng(8143).integers(0, n, (1000, n))
    # Compress score ties, then count sampled negatives below each positive.
    _, code = np.unique(np.r_[neg, pos], return_inverse=True)
    offsets = (int(code.max()) + 1) * np.arange(len(samples))[:, None]
    counts = np.bincount(
        (code[:n][samples] + offsets).ravel(),
        minlength=len(samples) * (int(code.max()) + 1),
    ).reshape(len(samples), -1)
    below = np.cumsum(counts, axis=1) - 0.5 * counts
    auc = np.take_along_axis(below, code[n:][samples], axis=1).mean(axis=1) / n
    return tuple(round(float(x), 6) for x in np.quantile(auc, [0.025, 0.975]))


def compare_scores(cal, neg, pos):
    low, high = paired_interval(neg, pos)
    threshold = sorted(cal, reverse=True)[len(cal) // 100]
    truth = np.repeat([0, 1], [len(neg), len(pos)])
    return {
        "n": len(pos),
        "lo": low,
        "hi": high,
        "auc": round(float(roc_auc_score(truth, np.r_[neg, pos])), 6),
        "calibration_fp": int(sum(cal > threshold)),
        "fp": int(sum(neg > threshold)),
        "hits": int(sum(pos > threshold)),
    }


def evaluate(rows):
    tr, cal, known, mix = split(rows)
    for timing in (False, True):
        vectors = {
            name: np.asarray([features(row[name], timing) for _, _, row in rows])
            for name in ARMS
        }
        for base in ("native", "post"):
            for name in ("replicate", "delegate10", "delegate40", "envelope"):
                a, b = vectors[base], vectors[name]
                model = fit(a[tr], b[tr])
                scores_a = model.predict_proba(a)[:, 1]
                scores_b = model.predict_proba(b)[:, 1]
                for workload, ids in (("known", known), ("mix", mix)):
                    r = compare_scores(scores_a[cal], scores_a[ids], scores_b[ids])
                    r["accepted"] = (
                        0.45 <= r["auc"] <= 0.55
                        and r["fp"] <= 0.02 * r["n"]
                        and r["hits"] <= 0.05 * r["n"]
                    )
                    yield dict(
                        control=base,
                        case=name,
                        observer="joint" if timing else "length",
                        tasks=workload,
                        identical=int(sum(np.all(a[ids] == b[ids], axis=1))),
                        **r,
                    )


def cost(rows):
    _, _, a, b = split(rows)
    result = {}
    for name in ARMS:
        samples = [rows[i][2][name] for i in a + b]
        durations = np.array([r["completion"] for r in samples])
        wire = sum(abs(x) for r in samples for _, x in r["events"])
        if name == "native":
            baseline = durations
            reference = wire
        result[name] = {
            "median_ms": float(np.median(durations)),
            "p95_ms": float(np.percentile(durations, 95)),
            "paired_median_extra_ms": float(np.median(durations - baseline)),
            "wire_bytes": wire,
            "change_pct": round((wire / reference - 1) * 100, 4),
        }
    return result


if __name__ == "__main__":
    data = list(map(json.loads, Path("service.jsonl").read_text().splitlines()))
    report = list(evaluate(data))
    with open("service.csv", "w", newline="") as out:
        wr = csv.DictWriter(out, fieldnames=report[0])
        wr.writeheader()
        wr.writerows(report)
    Path("cost.json").write_text(json.dumps(cost(data), indent=2))
    for row in report:
        if row["control"] == "native":
            print(
                *(
                    row[k]
                    for k in (
                        "case",
                        "observer",
                        "tasks",
                        "auc",
                        "hits",
                        "fp",
                        "identical",
                        "accepted",
                    )
                )
            )
