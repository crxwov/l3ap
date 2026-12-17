"""Exploratory post-hoc checks. Run with the archived lab data and dependencies."""
import json
from pathlib import Path
import numpy as np
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import maximum_bipartite_matching
from sklearn.tree import DecisionTreeClassifier

native = [json.loads(line)["arms"] for line in Path("native_sessions.jsonl").read_text().splitlines()]
direct = np.array([r["direct"][0] for r in native])
for name in ("full_pack_matched", "full_pad_delay", "body_pack_matched"):
    case = np.array([r[name][0] for r in native])
    model = DecisionTreeClassifier(max_depth=1, random_state=71)
    model.fit(np.vstack([direct[:2400], case[:2400]]), np.repeat([0, 1], 2400))
    print(name, "feature, FP, TP:", model.tree_.feature[0],
          model.predict(direct[3600:]).sum(), model.predict(case[3600:]).sum())

rows = list(map(json.loads, Path("sessions.jsonl").read_text().splitlines()))[3600:]
capacity = direct[3600:, [29, 39]]
for phase in ("full", "body"):
    demand = np.array([[sum(abs(n) for t,n,p,a in r["packets"]
                            if n*s > 0 and (phase == "full" or a))
                        for s in (1, -1)] for r in rows])
    for cap in (.1, .25, .5, 1, np.inf):
        fits = (capacity[None,:,:] >= demand[:,None,:]).all(2)
        fits &= capacity.sum(1)[None,:] <= demand.sum(1)[:,None]*(1+cap)
        matches = maximum_bipartite_matching(csr_matrix(fits), perm_type="column")
        print(phase, cap, "matched:", (matches >= 0).sum())
