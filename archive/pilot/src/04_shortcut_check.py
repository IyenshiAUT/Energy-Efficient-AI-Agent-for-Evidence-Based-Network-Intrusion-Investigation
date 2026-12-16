"""Exploratory check, added after the results were seen: does the gain from time survive without prev_servers?

Attack traffic leaves the edge as 192.168.0.1 and internet traffic as 172.18.139.27, so the number of servers a
client contacted may reveal the network path instead of behaviour.      python src/04_shortcut_check.py
"""
import importlib.util
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("experiment", ROOT / "src/03_experiment.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

PAIR = [c for c in e.TIME if c != "prev_servers"]
SETS = {"flow": e.FLOW, "flow+prev_servers only": e.FLOW + ["prev_servers"],
        "flow+time without prev_servers": e.FLOW + PAIR, "flow+time": e.FLOW + e.TIME}
recs = pd.read_csv(ROOT / "src/recordings.csv")
a, b = (e.load(recs.name[recs.side == s]) for s in "AB")
classes = sorted(a.label.unique())
rows, confusion = [], []
for tag, train, test in (("train A, test B", a, b), ("train B, test A", b, a)):
    for model in ("tree", "forest"):
        cs = []
        for name, cols in SETS.items():
            pred = e.models()[model].fit(train[cols], train.label, sample_weight=e.weights(train)).predict(test[cols])
            c, rec = e.cells(test, pred, classes)
            cs.append(c)
            f, per, m = e.macro_f1(c, rec)
            rows.append({"run": tag, "model": model, "features": name, "macro_f1": f,
                         **{f"f1_{k}": v for k, v in zip(classes, per)}})
            t = pd.DataFrame(m, columns=classes).assign(run=tag, model=model, features=name, true=classes)
            confusion.append(t)
        boot = e.bootstrap(cs, rec)
        for r, col in zip(rows[-len(SETS):], (boot - boot[:, [0]]).T):
            r["gain_over_flow"] = r["macro_f1"] - rows[-len(SETS)]["macro_f1"]
            r["gain_low"], r["gain_high"] = np.percentile(col, [2.5, 97.5])
out = pd.DataFrame(rows)
out.to_csv(ROOT / "results/shortcut_check.csv", index=False, float_format="%.4f")
pd.concat(confusion).to_csv(ROOT / "results/shortcut_check_confusion.csv", index=False, float_format="%.4f")
print(out.round(3).to_string())
x = pd.concat(confusion)
print(x[(x.model == "tree") & x.run.str.startswith("train A")].round(3).to_string())
