"""Steps 5 and 6: refit the chosen setups on train + validation and score the test recordings once.

    python part1_intrusion_detection/final_test.py
"""
import json

import joblib
import numpy as np
import pandas as pd

import scoring
import select_model as sel
from features import HERE, load

OUT, MODELS = HERE / "results", HERE / "models"
if (OUT / "test_scores.csv").exists():
    raise SystemExit("The test part has already been scored; see results/test_scores.csv")
MODELS.mkdir(exist_ok=True)
chosen = json.load(open(OUT / "chosen.json"))
setups = {k: (v["features"], v["model"], v["balance"]) for k, v in chosen.items()}
setups["notime_tree"] = ("flow+port", chosen["time"]["model"], chosen["time"]["balance"])

fit_on, test = pd.concat([load("train"), load("val")], ignore_index=True), load("test")
classes = sorted(fit_on.label.unique())
counts = test.groupby(["label", "recording"]).size()
print(counts.to_string())
rows, recall, conf, cs = [], [], [], []
for name, (features, model, balance) in setups.items():
    cols = sel.SETS[features]
    m = sel.fit(fit_on, cols, model, balance)
    joblib.dump({"model": m, "columns": cols, "setup": setups[name]}, MODELS / f"{name}.joblib")
    pred = m.predict(test[cols])
    c, rec = scoring.cells(test, pred, classes)
    cs.append(c)
    f, per, cm = scoring.macro_f1(c, rec)
    rows.append({"setup": name, "features": features, "model": model, "balance": balance, "macro_f1": f,
                 **{f"f1_{k}": v for k, v in zip(classes, per)}, "benign_flagged": 1 - cm[0, 0]})
    conf.append(pd.DataFrame(cm, columns=classes).assign(setup=name, true=classes))
    t = pd.crosstab([test.label, test.recording], pred, normalize="index").reindex(columns=classes, fill_value=0)
    recall.append(t.assign(setup=name, flows=counts).reset_index())
boot = scoring.bootstrap(cs, rec)
for r, col in zip(rows, boot.T):
    r["ci_low"], r["ci_high"] = np.percentile(col, [2.5, 97.5])
names = list(setups)
diff = []
for other in ("notime", "notime_tree"):
    i, j = names.index("time"), names.index(other)
    d = boot[:, i] - boot[:, j]
    diff.append({"comparison": f"time minus {other}", "difference": rows[i]["macro_f1"] - rows[j]["macro_f1"],
                 "ci_low": np.percentile(d, 2.5), "ci_high": np.percentile(d, 97.5)})
for n, t in (("test_scores", pd.DataFrame(rows)), ("test_differences", pd.DataFrame(diff)),
             ("test_by_recording", pd.concat(recall)), ("test_confusion", pd.concat(conf))):
    t.to_csv(OUT / f"{n}.csv", index=False, float_format="%.4f")
    print("\n" + n + "\n" + t.round(3).to_string(index=False))
