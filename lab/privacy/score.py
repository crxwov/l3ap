"""Paired length-only privacy audit. Models are in memory, no weights are exported."""

import csv
import json
from pathlib import Path

import numpy as np
from collect import MODES
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score


def vector(lengths):
    return (lengths + [0] * 32)[:32]


def fit(a, b):
    forest = RandomForestClassifier(
        n_estimators=120, min_samples_leaf=6, random_state=71, n_jobs=1
    )
    return forest.fit(np.vstack([a, b]), np.repeat([0, 1], [len(a), len(b)]))


def report(neg, pos):
    clf_auc = roc_auc_score(np.repeat([0, 1], [len(neg), len(pos)]), np.r_[neg, pos])
    return {
        "n": len(pos),
        "detected": int(sum(pos >= 0.5)),
        "false_alarms": int(sum(neg >= 0.5)),
        "auc": round(float(clf_auc), 6),
        "agreement": int(sum((pos >= 0.5) == (neg >= 0.5))),
    }


def audit(rows, reference):
    old = [i for i, (_, k, _) in enumerate(rows) if k != "mix" and i < 450]
    others = sorted(set(range(600)) - set(old))
    new = list(range(600, 1200))
    assert len(rows) == len({r[0] for r in rows}) == 1200
    assert len(old) == 360 and len(others) == 240 and len(new) == 600
    assert [r[:2] for r in rows[:600]] == [r[:2] for r in reference]
    for phase in ("post", "wire", "payload"):
        x = {}
        for mode in MODES:
            seq = []
            for _, _, bag in rows:
                wire, start, body = bag[mode]
                seq.append(
                    vector(wire[{"post": start, "wire": 0, "payload": body}[phase] :])
                )
            x[mode] = np.array(seq)
        for train in ("reference", "app", "post"):
            if train == "reference" and phase != "post":
                continue
            for view in ("length", "direction"):
                v = x if view == "length" else {k: np.sign(a) for k, a in x.items()}
                if train == "reference":
                    arrays = [
                        np.array([vector(reference[i][2][m]) for i in old])
                        for m in (0, 1)
                    ]
                    model = fit(
                        *(arrays if view == "length" else list(map(np.sign, arrays)))
                    )
                else:
                    model = fit(v[train][old], v["proxy"][old])
                scores = {k: model.predict_proba(a)[:, 1] for k, a in v.items()}
                for pop, ids in [("prior", others), ("fresh", new)]:
                    for case in MODES[:-1]:
                        same = np.all(v[case][ids] == v["proxy"][ids], axis=1)
                        yield dict(
                            phase=phase,
                            train=train,
                            view=view,
                            test=pop,
                            case=case,
                            same=int(same.sum()),
                            **report(scores[case][ids], scores["proxy"][ids]),
                        )


def main():
    rows = list(map(json.loads, Path("observations.jsonl").read_text().splitlines()))
    reference = json.loads(Path("../external/traces.json").read_text())
    out = list(audit(rows, reference))
    assert len(out) == 112
    with open("h3-audit.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=out[0])
        writer.writeheader()
        writer.writerows(out)
    for r in out:
        if r["test"] == "fresh" and (
            r["train"] == "reference" or r["case"] == r["train"] == "app"
        ):
            print(
                *(
                    r[k]
                    for k in (
                        "phase",
                        "train",
                        "view",
                        "case",
                        "n",
                        "detected",
                        "false_alarms",
                        "auc",
                        "same",
                    )
                )
            )


if __name__ == "__main__":
    main()
