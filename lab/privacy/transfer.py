"""Aggregate evaluation on complete USBVPN2022 files by workload and family."""

import csv
from functools import lru_cache
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

FAMILY = {
    "WireGuard": "udp",
    "L2TP": "udp",
    "L2TP IPsec": "udp",
    "PPTP": "gre",
    "OpenVPN": "tcp",
    "SSTP": "tcp",
}


def sample(data, family, individual):
    arrays = [a for k, a in data.items() if not family or family == k]
    if not arrays:
        return np.empty((0, 34), dtype=np.int32)
    rows = arrays[0] if len(arrays) == 1 else np.vstack(arrays)
    if individual:
        rows = rows[rows[:, 1] == 1]
    if len(arrays) > 1:
        rows = rows[np.argsort(rows[:, 0], kind="stable")]
    if len(rows) > 2000:
        rows = rows[np.linspace(0, len(rows) - 1, 2000, dtype=int)]
    return rows.copy()


@lru_cache(maxsize=256)
def read(label, kind, family, individual):
    with np.load(Path("windows") / f"{label}_{kind}.npz") as f:
        return sample(
            {key: f[key] for key in f.files if not family or family == key},
            family,
            individual,
        )


def flow_weights(ids):
    _, index, counts = np.unique(ids, return_counts=True, return_inverse=True)
    return 1 / counts[index]


def external_scores(a, b, scores, seen):
    labels = np.repeat([0, 1], [len(a), len(b)])
    weights = np.r_[flow_weights(a[:, 0]), flow_weights(b[:, 0])]
    fresh = np.array([tuple(x) not in seen for x in np.vstack((a[:, 2:], b[:, 2:]))])
    auc_new = (
        None
        if len(np.unique(labels[fresh])) < 2
        else round(float(roc_auc_score(labels[fresh], scores[fresh])), 6)
    )
    return {
        "n0": len(a),
        "n1": len(b),
        "flows0": len(np.unique(a[:, 0])),
        "flows1": len(np.unique(b[:, 0])),
        "auc": round(float(roc_auc_score(labels, scores)), 6),
        "flow_auc": round(
            float(roc_auc_score(labels, scores, sample_weight=weights)), 6
        ),
        "overlap": int(sum(~fresh)),
        "novel_auc": auc_new,
        "detected": int(sum(scores[len(a) :] >= 0.5)),
        "false_alarms": int(sum(scores[: len(a)] >= 0.5)),
    }


def evaluate():
    for vpn, proto in FAMILY.items():
        for variant in ["mixed", "matched", "individual"]:
            family = proto if variant != "mixed" else None

            def pair(kind, family=family, variant=variant, vpn=vpn):
                return [
                    read(label, kind, family, variant == "individual")
                    for label in ("Non VPN", vpn)
                ]

            normal, target = pair("non_streaming")
            supported = min(len(normal), len(target)) >= 2
            if supported:
                train = np.vstack((normal[:, 2:], target[:, 2:]))
                model = RandomForestClassifier(
                    n_estimators=120,
                    min_samples_leaf=6,
                    random_state=71,
                    n_jobs=1,
                    class_weight="balanced",
                )
                model.fit(train, np.repeat([0, 1], [len(normal), len(target)]))
                seen = set(map(tuple, train))
            for activity in ("streaming", "meet"):
                c, d = pair(activity)
                row = {
                    "protocol": vpn,
                    "family": proto,
                    "variant": variant,
                    "activity": activity,
                    "train0": len(normal),
                    "train1": len(target),
                    "n0": len(c),
                    "n1": len(d),
                }
                if supported and len(c) and len(d):
                    prob = model.predict_proba(np.vstack((c[:, 2:], d[:, 2:])))[:, 1]
                    row.update(external_scores(c, d, prob, seen))
                yield row


if __name__ == "__main__":
    rows = list(evaluate())
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with open("transport.csv", "w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        if row["variant"] == "individual":
            print(
                row["protocol"],
                row["activity"],
                row["n0"],
                row["n1"],
                row.get("auc"),
                row.get("flow_auc"),
            )
