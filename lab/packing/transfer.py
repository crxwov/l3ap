"""Secondary audit: swap only negative test examples; never adjust training or calibration."""

import json
from pathlib import Path

import numpy as np

from evaluate import fit
from model import NAMES, features, native

rows = list(map(json.loads, Path("native_sessions.jsonl").read_text().splitlines()))
original = list(map(json.loads, Path("sessions.jsonl").read_text().splitlines()))
reference = json.loads(Path("native_results.json").read_text())
split = np.split(np.arange(4800), [2400, 3600])
control = np.array([r["arms"]["direct"][0] for r in rows])
control[split[2]] = np.array([features(native(original[i])) for i in split[2]])
results = {}
for phase in ("full", "body", "data"):
    results[phase] = {}
    for arm in NAMES:
        observations = np.array([r["arms"][phase + "_" + arm][0] for r in rows])
        result, _ = fit(control, observations, split)
        assert reference[phase][arm]["detected"] == result["detected"]
        results[phase][arm] = result
    print(phase, {name: round(res["fpr"], 5) for name, res in results[phase].items()})
Path("transfer.json").write_text(json.dumps(results, indent=2) + "\n")
