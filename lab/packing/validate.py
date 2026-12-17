"""Paired validation with measured TLS/TCP outer features in independent namespaces."""

import json
from pathlib import Path

import numpy as np

from evaluate import fit, paired
from model import NAMES, features, native


def recalibrate(first, second):
    rng = np.random.default_rng(3589)
    n = len(first[0])
    m = len(first[1])
    deltas = []
    for _ in range(40):
        cal = rng.integers(0, n, (100, n))
        test = rng.integers(0, m, (100, m))
        rates = []
        index = n - 1 - n // 100
        for negative, positive in (first, second):
            thresholds = np.partition(negative[cal], index, axis=1)[:, index]
            rates.append((positive[test] > thresholds[:, None]).mean(axis=1))
        deltas.extend(rates[0] - rates[1])
    return np.quantile(deltas, [0.025, 0.975]).tolist()


def comparison(control, arrays, split, all_arms=False):
    output, results, scores = {}, {}, {}
    for name in NAMES if all_arms else ("pad", "pad_delay", "pack_matched"):
        scores[name] = []
        output[name], results[name] = fit(
            control, arrays[name], split, scores=scores[name]
        )
    for name in ("pad", "pad_delay"):
        pair = paired(results[name], results["pack_matched"])
        if all_arms:
            pair["recalibrated_ci"] = recalibrate(
                scores[name][0], scores["pack_matched"][0]
            )
        output["vs_" + name] = pair
    return output


def audit_cost(rows, test, arm):
    values = np.asarray([rows[i]["arms"][arm][1:] for i in test])
    direct = sum(rows[i]["arms"]["direct"][1] for i in test)
    total = int(values[:, 0].sum())
    return {
        "bytes": total,
        "over_direct": total / direct - 1,
        "avg_dispatch_late_us": float(values[:, 1].sum() / values[:, 2].sum()),
        "p95_session_max_late_us": float(np.percentile(values[:, 3], 95)),
    }


def evaluate(rows, original):
    assert [r["id"] for r in rows] == list(range(4800))
    assert all(len(r["arms"]) == 17 for r in rows)
    tr, cal, te = np.split(np.arange(4800), [2400, 3600])
    split = tr, cal, te

    def load(arm):
        arr = np.array([r["arms"][arm][0] for r in rows])
        assert arr.shape == (4800, 55)
        assert np.isfinite(arr).all()
        assert all(r["arms"][arm][1] == v[29] + v[39] for v, r in zip(arr, rows))
        return arr

    direct = load("direct")
    repeat = load("repeat")
    first = np.array([features(native(x)) for x in original])
    output = {
        "direct_replay_vs_repeat": fit(direct, repeat, split)[0],
        "direct_replay_vs_original": fit(direct, first, split)[0],
        "negative_control_cost": audit_cost(rows, te, "repeat"),
        "direct_cost": audit_cost(rows, te, "direct"),
        "retried_sessions": sum(r["retries"] > 0 for r in rows),
        "discarded_replays": sum(r["retries"] for r in rows),
    }
    print("control audit", output, flush=True)
    no_retry = tuple(np.array([i for i in s if not rows[i]["retries"]]) for s in split)
    held = tuple(s[s % 5 != 4] for s in split[:2]) + (te[te % 5 == 4],)
    keep = np.r_[0:16, 28:48, 53:55]
    for phase in ("full", "body", "data"):
        data = {name: load(phase + "_" + name) for name in NAMES}
        metrics = comparison(direct, data, split, True)
        for name in NAMES:
            metrics[name].update(audit_cost(rows, te, phase + "_" + name))
        budget = [
            rows[i]["arms"][phase + "_pack_matched"][1]
            / rows[i]["arms"][phase + "_pad_delay"][1]
            - 1
            for i in te
        ]
        metrics["cost_diff_pct_95"] = float(np.percentile(np.abs(budget), 95) * 100)
        metrics["sizes_only"] = comparison(
            direct[:, keep], {k: v[:, keep] for k, v in data.items()}, split
        )
        metrics["held_mix"] = comparison(direct, data, held)
        if phase == "body":
            metrics["exclude_retries"] = comparison(direct, data, no_retry)
            metrics["shuffled"] = fit(
                direct, data["pack_matched"], split, shuffle=True
            )[0]
        print(phase, metrics["vs_pad_delay"], flush=True)
        output[phase] = metrics
    return output


if __name__ == "__main__":
    rows = list(map(json.loads, Path("native_sessions.jsonl").read_text().splitlines()))
    original = list(map(json.loads, Path("sessions.jsonl").read_text().splitlines()))
    metrics = evaluate(rows, original)
    Path("native_results.json").write_text(json.dumps(metrics, indent=2) + "\n")
