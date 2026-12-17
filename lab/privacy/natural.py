"""Challenge the synthetic control on an independent source of message sizes."""

import csv
import json
from pathlib import Path

import numpy as np
from h3lab import configs, run
from score import fit, report, vector


def select():
    tasks = []
    counts = {}
    for f in sorted(Path("windows").glob("Non VPN_*.npz")):
        name = f.stem.split("_", 1)[1]
        with np.load(f) as data:
            a = data["udp"]
        rows = a[a[:, 1] == 1]
        x = rows[:, 2:]
        valid = (
            (x.min(axis=1) < 0)
            & (x.max(axis=1) > 0)
            & (abs(x).max(axis=1) <= 1128)
            & (abs(x).min(axis=1) > 28)
        )
        subset = rows[valid]
        _, idx = np.unique(subset[:, 0], return_index=True)
        for row in subset[idx]:
            tasks.append([name, row[2:].tolist()])
        counts[name] = {
            "total": len(a),
            "individual": len(rows),
            "fit_both": len(subset),
            "flows": len(idx),
        }
    Path("task-counts.json").write_text(json.dumps(counts, indent=2))
    Path("natural-tasks.json").write_text(json.dumps(tasks))
    return tasks


def observe(tasks):
    result = []
    for name, lengths in tasks:
        cfg = configs()
        bag = {}
        for cost in (28, 0):
            sizes = [n - (cost if n > 0 else -cost) for n in lengths]
            for mode in ("app", "proxy"):
                value = run(cfg, sizes, mode)
                assert value["verified"] == sum(map(abs, sizes))
                bag[f"{cost}-{mode}"] = {
                    k: value[k] for k in ("wire", "post", "payload")
                }
        result.append([name, bag])
    Path("independent.json").write_text(json.dumps(result, separators=(",", ":")))
    return result


def compare(rows):
    frozen = json.loads(Path("../external/traces.json").read_text())
    prev = list(map(json.loads, Path("observations.jsonl").read_text().splitlines()))
    tr = [i for i, (_, k, _) in enumerate(frozen) if k != "mix" and i < 450]
    archived = fit(*[np.array([vector(frozen[i][2][m]) for i in tr]) for m in (0, 1)])
    train = [i for i, (name, _) in enumerate(rows) if name == "non_streaming"]
    test = [i for i, (name, _) in enumerate(rows) if name != "non_streaming"]
    assert train and test
    for phase in ("wire", "post", "payload"):

        def observation(i, mode, phase=phase):
            wire, start, body = prev[i][2][mode]
            return vector(wire[{"wire": 0, "post": start, "payload": body}[phase] :])

        synthetic = fit(
            *[np.array([observation(i, m) for i in tr]) for m in ("app", "proxy")]
        )
        for cost in (28, 0):
            a, b = [
                np.array([vector(bag[f"{cost}-{m}"][phase]) for _, bag in rows])
                for m in ("app", "proxy")
            ]
            models = {"synthetic_app": synthetic, "public_app": fit(a[train], b[train])}
            if phase == "post":
                models["old_post"] = archived
            for source, model in models.items():
                scores = [model.predict_proba(x[test])[:, 1] for x in (a, b)]
                yield dict(
                    phase=phase, train=source, assumed_overhead=cost, **report(*scores)
                )


if __name__ == "__main__":
    tasks = select()
    obs = observe(tasks)
    out = list(compare(obs))
    with open("independent.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=out[0])
        writer.writeheader()
        writer.writerows(out)
    print(len(tasks), "eligible flows")
    for row in out:
        if row["assumed_overhead"] == 28:
            print(row)
