"""Paired offline classification, training and evaluation. No live connections."""

import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

from model import NAMES, arms, direct, features, native


def cutoff(negative):
    # Score > threshold. The next lower distinct threshold would exceed budget.
    return float(sorted(negative, reverse=True)[len(negative) // 100])


def fit(x0, x1, split, shuffle=False, scores=None):
    tr, cal, te = split
    x = np.concatenate((x0[tr], x1[tr]))
    y = np.repeat([0, 1], len(tr))
    if shuffle:
        # Flip labels within session, keeping exactly one control and one case.
        flips = np.random.default_rng(2026).integers(0, 2, len(tr))
        y = np.r_[flips, 1 - flips]
    forest = RandomForestClassifier(
        n_estimators=160, min_samples_leaf=4, random_state=71, n_jobs=1
    )
    forest.fit(x, y)
    calibration = forest.predict_proba(x0[cal])[:, 1]
    threshold = cutoff(calibration)
    prob = forest.predict_proba(np.concatenate([x0[te], x1[te]]))[:, 1]
    truth = np.repeat([0, 1], len(te))
    if shuffle:
        flips = np.random.default_rng(710).integers(0, 2, len(te))
        truth = np.r_[flips, 1 - flips]
    if scores is not None:
        scores.append((calibration, prob[truth == 1]))
    auc = roc_auc_score(truth, prob)
    hits = prob[truth == 1] > threshold
    return {
        "auc": float(auc),
        "tpr": float(hits.mean()),
        "fpr": float((prob[truth == 0] > threshold).mean()),
        "threshold": threshold,
        "detected": int(hits.sum()),
        "tests": len(te),
    }, hits


def paired(a, b):
    # Positive benefit means reduced detection at the locked operating point.
    diff = a.astype(int) - b.astype(int)
    rng = np.random.default_rng(1109)
    samples = rng.choice(diff, (4000, len(diff))).mean(axis=1)
    return {
        "benefit": float(diff.mean()),
        "ci": np.quantile(samples, [0.025, 0.975]).tolist(),
        "only_pad": int((a & ~b).sum()),
        "only_pack": int((b & ~a).sum()),
    }


def dataset(rows, phase):
    out = {name: [] for name in NAMES}
    costs = {name: [] for name in NAMES}
    delays = []
    for row in rows:
        sample = arms(row, phase)
        assert sample["pad"][2] == sample["pack_matched"][2] == sample["pad_delay"][2]
        assert sample["pad_delay"][1] == sample["pack_matched"][1]
        for name, (packets, wait, bytes_) in sample.items():
            out[name].append(features(packets))
            costs[name].append(bytes_)
        delays.append(sample["pack"][1])
    return {k: np.asarray(v) for k, v in out.items()}, costs, delays


def compare(x0, data, split, names=NAMES):
    metrics = {}
    hits = {}
    for name in names:
        metrics[name], hits[name] = fit(x0, data[name], split)
    metrics["paired"] = paired(hits["pad_delay"], hits["pack_matched"])
    metrics["paired_simple"] = paired(hits["pad"], hits["pack_matched"])
    return metrics


def main():
    rows = list(map(json.loads, Path("sessions.jsonl").read_text().splitlines()))
    assert [row["id"] for row in rows] == list(range(4800))
    train, cal, test = np.split(np.arange(4800), [2400, 3600])
    split = train, cal, test
    direct_x = np.array([features(direct(r)) for r in rows])
    native_x = np.array([features(native(r)) for r in rows])
    same = [list(zip(*direct(r)))[1] == list(zip(*native(r)))[1] for r in rows]
    results = {"size_match": sum(same), "count": len(rows)}
    results["native_vs_model"] = fit(direct_x, native_x, split)[0]
    # Compare independent HTTPS controls, ensuring no source overlap.
    halves = tuple(
        np.arange(len(s) // 2) + start for s, start in zip(split, [0, 1200, 1800])
    )
    results["negative"] = fit(direct_x[::2], direct_x[1::2], halves)[0]
    print("audit", results, flush=True)
    for phase in ["full", "body", "data"]:
        data, costs, delays = dataset(rows, phase)
        metrics = compare(direct_x, data, split)
        metrics["delay_us"] = np.percentile(
            [n for i in test for n in delays[i]], [50, 95, 99]
        ).tolist()
        base = sum(sum(abs(n) for t, n in direct(rows[i])) for i in test)
        payload = sum(sum(abs(n) for t, n in rows[i]["writes"]) for i in test)
        inner = sum(
            sum(
                abs(n)
                for _, n, p, app in rows[i]["packets"]
                if phase == "full" or (app and (phase == "body" or p))
            )
            for i in test
        )
        metrics["direct_bytes"] = base
        metrics["application_bytes"] = payload
        metrics["inner_bytes"] = inner
        for name in NAMES:
            total = sum(costs[name][i] for i in test)
            metrics[name].update(
                bytes=total, over_direct=total / base - 1, over_inner=total / inner - 1
            )
        if phase == "body":
            metrics["shuffled"] = fit(
                direct_x, data["pack_matched"], split, shuffle=True
            )[0]
            subset = ("pad", "pad_delay", "pack_matched")
            keep = np.r_[0:16, 28:48, 53:55]
            metrics["sizes_only"] = compare(
                direct_x[:, keep],
                {k: v[:, keep] for k, v in data.items()},
                split,
                subset,
            )
            held = tuple(s[s % 5 != 4] for s in split[:2]) + (test[test % 5 == 4],)
            metrics["held_mix"] = compare(direct_x, data, held, subset)
            metrics["native_control"] = compare(native_x, data, split, subset)
        results[phase] = metrics
        print(phase, metrics["paired"], flush=True)
        Path("results.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
