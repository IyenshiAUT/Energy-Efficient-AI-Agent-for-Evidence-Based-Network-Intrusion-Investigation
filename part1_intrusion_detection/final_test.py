"""Fit the chosen setups and score them on the test recordings.

    python part1_intrusion_detection/final_test.py            main result: fitted on the training part only
    python part1_intrusion_detection/final_test.py --first    first scoring: fitted on training + validation, with the
                                                              nine mislabelled pings (PROTOCOL.md, changes 7 and 9)

Writes models/ and results/ (or models/first_fit/ and results/first_test/), and the prediction and class scores of
every test flow to data/predictions/. Stops if the results exist already.
"""
import argparse
import json
import pickle
import time

import joblib
import numpy as np
import pandas as pd

import scoring
import select_model as sel
from features import HERE, ROOT, load

ap = argparse.ArgumentParser()
ap.add_argument("--first", action="store_true")
first = ap.parse_args().first
# Folders for the results, the models and the predictions
OUT, MODELS = HERE / "results" / ("first_test" if first else ""), HERE / "models" / ("first_fit" if first else "")
PRED = ROOT / "data/predictions" / ("first_test" if first else "")
# Stop if the test was already scored
if (OUT / "test_scores.csv").exists():
    raise SystemExit(f"Already scored; see {OUT / 'test_scores.csv'}")
for d in (OUT, MODELS, PRED):
    d.mkdir(parents=True, exist_ok=True)
# The setups chosen on validation, plus the same tree without history
chosen = json.load(open(HERE / "results/chosen.json"))
setups = {k: (v["features"], v["model"], v["balance"]) for k, v in chosen.items()}
setups["notime_tree"] = ("flow+port", chosen["time"]["model"], chosen["time"]["balance"])

# Load the data for training and for the test
fit_on, test = load("train", keep_pings=first), load("test", keep_pings=first)
if first:
    fit_on = pd.concat([fit_on, load("val", keep_pings=True)], ignore_index=True)
classes = sorted(fit_on.label.unique())
counts = test.groupby(["label", "recording"]).size()


def report(m):
    """Accuracy, precision, recall and F1 from a confusion matrix (rows = true class)."""
    tp = np.diag(m)
    p, r = tp / np.maximum(m.sum(0), 1e-12), tp / m.sum(1)
    f = 2 * p * r / np.maximum(p + r, 1e-12)
    total = {"accuracy": tp.sum() / m.sum(), "macro_precision": p.mean(), "macro_recall": r.mean(), "macro_f1": f.mean(),
             "benign_flagged": 1 - m[0, 0] / m[0].sum()}
    return total, pd.DataFrame({"class": classes, "precision": p, "recall": r, "f1": f})


rows, recall, conf, per_class, cs = [], [], [], [], []
for name, (features, model, balance) in setups.items():
    cols = sel.SETS[features]
    # Train the model and save it
    m = sel.fit(fit_on, cols, model, balance)
    joblib.dump({"model": m, "columns": cols, "setup": setups[name]}, MODELS / f"{name}.joblib")
    # Predict the test flows and save every prediction
    proba = m.predict_proba(test[cols])
    pred = m.classes_[proba.argmax(1)]
    keep = test[["recording", "t", "client", "server", "sport", "dport", "proto", "label"]].assign(predicted=pred)
    keep[[f"score_{c}" for c in m.classes_]] = proba.round(4)
    keep.to_csv(PRED / f"{name}.csv.gz", index=False)
    # Time for one flow: average of 200 predictions, in milliseconds
    one = test[cols].iloc[[0]]
    t0 = time.perf_counter()
    for _ in range(200):
        m.predict_proba(one)
    ms = (time.perf_counter() - t0) * 5
    # Score in two ways: recordings weighted equally, and every flow weighted equally
    c, rec = scoring.cells(test, pred, classes)
    cs.append(c)
    weighted, flows = scoring.macro_f1(c, rec)[2], c.sum(0).astype(float)
    for counting, cm in (("recordings equal", weighted), ("per flow", flows)):
        total, table = report(cm)
        rows.append({"setup": name, "features": features, "model": model, "balance": balance, "counting": counting, **total,
                     **{f"f1_{k}": v for k, v in zip(classes, table.f1)}, "size_kb": len(pickle.dumps(m)) / 1024,
                     "ms_per_flow": ms})
        per_class.append(table.assign(setup=name, counting=counting))
        conf.append(pd.DataFrame(cm, columns=classes).assign(setup=name, counting=counting, true=classes))
    # Share of each test recording that was given each class
    t = pd.crosstab([test.label, test.recording], pred, normalize="index").reindex(columns=classes, fill_value=0)
    recall.append(t.assign(setup=name, flows=counts).reset_index())
# 95% intervals from the bootstrap
boot, names = scoring.bootstrap(cs, rec), list(setups)
main = [r for r in rows if r["counting"] == "recordings equal"]
for r, col in zip(main, boot.T):
    r["ci_low"], r["ci_high"] = np.percentile(col, [2.5, 97.5])
# Difference between the setups with and without history
diff = []
for other in ("notime", "notime_tree"):
    i, j = names.index("time"), names.index(other)
    d = boot[:, i] - boot[:, j]
    diff.append({"comparison": f"time minus {other}", "difference": main[i]["macro_f1"] - main[j]["macro_f1"],
                 "ci_low": np.percentile(d, 2.5), "ci_high": np.percentile(d, 97.5)})
pd.set_option("display.width", 250)
# Save and print all tables
for n, t in (("test_scores", pd.DataFrame(rows)), ("test_per_class", pd.concat(per_class)),
             ("test_differences", pd.DataFrame(diff)), ("test_by_recording", pd.concat(recall)),
             ("test_confusion", pd.concat(conf))):
    t.to_csv(OUT / f"{n}.csv", index=False, float_format="%.4f")
    print("\n" + n + "\n" + t.round(3).to_string(index=False))
