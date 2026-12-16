"""Step 4: choose features, class balancing, model and settings. Reads train and validation only.

    python part1_intrusion_detection/select_model.py
"""
import itertools
import json
import pickle
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

import scoring
from features import BUILT, HERE, RAW, TIME, load

SEED, CAP, DRAWS, TOLERANCE = 42, 20_000, 3, 0.02
DROP = {"c_fin", "s_fin", "s_synack", "bytes_per_s", "refused_share_1s"}    # nearly the same as a kept feature (notebook 01)
FLOW = [c for c in RAW + BUILT if c not in DROP]
PAST = [c for c in TIME if c not in DROP]
SETS = {"flow": FLOW, "flow+port": FLOW + ["dport"], "flow+time": FLOW + PAST, "flow+port+time": FLOW + ["dport"] + PAST}
MODELS = {f"tree depth={d} leaf={l}": (DecisionTreeClassifier, dict(max_depth=d, min_samples_leaf=l, random_state=SEED))
          for d, l in itertools.product((4, 6, 8, 12), (5, 50))}
MODELS |= {f"forest depth={d} leaf={l}": (RandomForestClassifier, dict(n_estimators=200, max_depth=d, min_samples_leaf=l,
                                                                    n_jobs=-1, random_state=SEED))
           for d, l in itertools.product((8, 16), (5, 50))}
MODELS |= {f"boosting leaves={n} rate={r}": (HistGradientBoostingClassifier, dict(max_leaf_nodes=n, learning_rate=r,
                                                                               early_stopping=False, random_state=SEED))
           for n, r in itertools.product((7, 31), (0.05, 0.1))}


def cap(d, seed=SEED):
    """At most CAP flows per class and recording. Recordings are weighted equally, so this only saves time."""
    d = d.sample(frac=1, random_state=seed)
    return d[d.groupby(["label", "recording"]).cumcount() < CAP]


def equal(d, seed):
    """The same number of flows per class, spread as evenly as possible over the recordings of the class."""
    rng, n, out = np.random.default_rng(seed), d.label.value_counts().min(), []
    for _, g in d.groupby("label"):
        left, parts = n, sorted((x for _, x in g.groupby("recording")), key=len)
        for i, x in enumerate(parts):
            k = min(len(x), int(np.ceil(left / (len(parts) - i))))
            out.append(x.iloc[rng.choice(len(x), k, replace=False)])
            left -= k
    return pd.concat(out)


def fit(d, cols, model, balance, seed=0):
    cls, kw = MODELS[model]
    if balance == "equal":
        t = equal(d, seed)
        return cls(**kw).fit(t[cols], t.label)
    t = cap(d)
    w = scoring.weights(t)
    return cls(**kw).fit(t[cols], t.label, sample_weight=w * len(t) / w.sum())


def score(d, pred, classes):
    c, rec = scoring.cells(d, pred, classes)
    return scoring.macro_f1(c, rec)[:2]


if __name__ == "__main__":
    tr, va = load("train"), load("val")
    classes = sorted(tr.label.unique())
    small = {"train": cap(tr), "val": cap(va)}
    rows = []
    for (s, cols), model, balance in itertools.product(SETS.items(), MODELS, ("weights", "equal")):
        f, size, t0 = {"val": [], "train": []}, [], time.time()
        for seed in range(DRAWS if balance == "equal" else 1):
            for fit_on, on, to in ((tr, "train", "val"), (va, "val", "train")):
                m = fit(fit_on, cols, model, balance, seed)
                f[to].append(score(small[to], m.predict(small[to][cols]), classes)[0])
                size.append(len(pickle.dumps(m)) / 1024)
        rows.append({"features": s, "n_features": len(cols), "model": model, "balance": balance,
                     "fit_train_score_val": np.mean(f["val"]), "fit_val_score_train": np.mean(f["train"]),
                     "mean": (np.mean(f["val"]) + np.mean(f["train"])) / 2, "size_kb": np.mean(size),
                     "seconds": time.time() - t0})
    r = pd.DataFrame(rows).sort_values("mean", ascending=False)
    r.to_csv(HERE / "results/selection.csv", index=False, float_format="%.4f")
    chosen = {}
    for name, group in (("time", r[r.features.str.contains("time")]), ("notime", r[~r.features.str.contains("time")])):
        near = group[group["mean"] >= group["mean"].max() - TOLERANCE].sort_values(["size_kb", "n_features"])
        chosen[name] = near.iloc[0][["features", "model", "balance", "mean"]].to_dict()
    json.dump(chosen, open(HERE / "results/chosen.json", "w"), indent=1)
    pd.set_option("display.width", 200)
    print(r.head(15).round(3).to_string(index=False))
    for k in ("features", "balance"):
        print("\nbest and average per", k, "\n", r.groupby(k)["mean"].agg(["max", "mean"]).round(3).to_string())
    fam = r.model.str.split().str[0]
    print("\nper model family\n", r.groupby(fam)["mean"].agg(["max", "mean"]).round(3).to_string())
    print("\nchosen\n", json.dumps(chosen, indent=1))
