"""Check added after the test: pings inside DoS recordings had been labelled as attacks (PROTOCOL.md, change 7).

    python part1_intrusion_detection/label_check.py

Leaves those flows out and scores again, first with the saved models, then with models refitted without them.
Setups and settings stay as chosen. The planned results in results/test_scores.csv are not touched.
"""
import joblib
import numpy as np
import pandas as pd

import scoring
import select_model as sel
from features import HERE, load

OUT, NAMES = HERE / "results", ("time", "notime", "notime_tree")


def drop_pings(d):
    ping = (d.label == "dos") & (d.proto == 1) & (d.subtype != "icmp")
    print(d[ping].groupby("recording").size().to_string())
    return d[~ping].reset_index(drop=True)


fit_on = drop_pings(pd.concat([load("train"), load("val")], ignore_index=True))
test = drop_pings(load("test"))
classes = sorted(fit_on.label.unique())
rows, recall = [], []
for version in ("saved models", "refitted models"):
    cs, part = [], []
    for name in NAMES:
        saved = joblib.load(HERE / f"models/{name}.joblib")
        cols, m = saved["columns"], saved["model"]
        if version == "refitted models":
            m = sel.fit(fit_on, cols, *saved["setup"][1:])
        pred = m.predict(test[cols])
        c, rec = scoring.cells(test, pred, classes)
        cs.append(c)
        f, per, cm = scoring.macro_f1(c, rec)
        part.append({"version": version, "setup": name, "macro_f1": f,
                     **{f"f1_{k}": v for k, v in zip(classes, per)}, "benign_flagged": 1 - cm[0, 0]})
        t = pd.crosstab([test.label, test.recording], pred, normalize="index").reindex(columns=classes, fill_value=0)
        recall.append(t.assign(version=version, setup=name).reset_index())
    boot = scoring.bootstrap(cs, rec)
    for i, r in enumerate(part):
        r["ci_low"], r["ci_high"] = np.percentile(boot[:, i], [2.5, 97.5])
        r["time_minus_this"] = part[0]["macro_f1"] - r["macro_f1"]
        r["diff_low"], r["diff_high"] = np.percentile(boot[:, 0] - boot[:, i], [2.5, 97.5])
    rows += part
t = pd.DataFrame(rows)
t.to_csv(OUT / "label_check_scores.csv", index=False, float_format="%.4f")
pd.concat(recall).to_csv(OUT / "label_check_by_recording.csv", index=False, float_format="%.4f")
print(t.round(3).to_string(index=False))
