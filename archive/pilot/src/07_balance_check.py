"""Robustness check asked for after the results were seen; nothing here changes the reported detectors.

1. Equal class sizes in training (random draws, recordings as even as possible) instead of weights, scored on side B.
2. A validation split made from side-A recordings only: which tree depth would it choose?      python src/07_balance_check.py
"""
import importlib.util
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("experiment", ROOT / "src/03_experiment.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
PAIR = [c for c in e.TIME if c != "prev_servers"]
ARMS = {"notime": e.FLOW + ["dport"], "time": e.FLOW + ["dport"] + PAIR}
recs = pd.read_csv(ROOT / "src/recordings.csv")
a, b = (e.load(recs.name[recs.side == s]) for s in "AB")
classes = sorted(a.label.unique())


def score(d, pred):
    c, rec = e.cells(d, pred, classes)
    return e.macro_f1(c, rec)[:2]


def equal(d, rng):
    """The same number of flows per class; small recordings give all they have, the others share the rest."""
    n, out = d.label.value_counts().min(), []
    for _, g in d.groupby("label"):
        left, parts = n, sorted((x for _, x in g.groupby("recording")), key=len)
        for i, x in enumerate(parts):
            k = min(len(x), int(np.ceil(left / (len(parts) - i))))
            out.append(x.iloc[rng.choice(len(x), k, replace=False)])
            left -= k
    return pd.concat(out)


rows = []
for arm, cols in ARMS.items():
    m = e.models()["tree"].fit(a[cols], a.label, sample_weight=e.weights(a))
    f, per = score(b, m.predict(b[cols]))
    rows.append({"training": "weights, all flows", "detector": arm, "draw": -1, "flows": len(a), "macro_f1": f, **dict(zip(classes, per))})
    for seed in range(20):
        t = equal(a, np.random.default_rng(seed))
        f, per = score(b, e.models()["tree"].fit(t[cols], t.label).predict(b[cols]))
        rows.append({"training": "equal class sizes", "detector": arm, "draw": seed, "flows": len(t), "macro_f1": f, **dict(zip(classes, per))})
r = pd.DataFrame(rows)
r.to_csv(ROOT / "results/balance_check.csv", index=False, float_format="%.4f")
print(r.groupby(["training", "detector"])[["flows", "macro_f1", *classes]].mean().round(3).to_string())
print(r[r.draw >= 0].groupby("detector").macro_f1.agg(["min", "max", "std"]).round(3).to_string())
x = r[r.draw >= 0].pivot(index="draw", columns="detector", values="macro_f1")
print("time better than notime in", int((x.time > x.notime).sum()), "of 20 draws, mean gain", round((x.time - x.notime).mean(), 3))

fold = {n: i % 2 for _, g in recs[recs.side == "A"].groupby("label") for i, n in enumerate(g.name)}
print("validation folds", json.dumps(fold))
rows = []
for arm, cols in ARMS.items():
    for depth in (2, 4, 6, 8, 12, None):
        f = []
        for k in (0, 1):
            v = a.recording.map(fold) == k
            t = a[~v]
            m = DecisionTreeClassifier(max_depth=depth, min_samples_leaf=5, random_state=e.SEED)
            f.append(score(a[v], m.fit(t[cols], t.label, sample_weight=e.weights(t)).predict(a.loc[v, cols]))[0])
        rows.append({"detector": arm, "max_depth": depth or "none", "fold_0": f[0], "fold_1": f[1], "mean": np.mean(f)})
v = pd.DataFrame(rows)
v.to_csv(ROOT / "results/validation_check.csv", index=False, float_format="%.4f")
print(v.round(3).to_string())
