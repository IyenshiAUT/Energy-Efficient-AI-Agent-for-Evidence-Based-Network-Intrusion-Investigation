"""Where the chosen setups fail on validation. The agent's "known weaknesses" come from this table.

    python part1_intrusion_detection/validation_errors.py

Also writes class_distribution.csv (flows per class and recording in every part).
"""
import json

import pandas as pd

import select_model as sel
from features import HERE, RECS, load

# Count the flows per class and recording. From the test part, only these counts are used
part = {s: load(s) for s in ("train", "val", "test")}
n = pd.concat(d.groupby(["recording", "label"]).size().unstack(fill_value=0) for d in part.values())
n = RECS[["side", "subtype", "tool"]].join(n).fillna({c: 0 for c in n}).astype({c: int for c in n})
n.to_csv(HERE / "results/class_distribution.csv")

# The chosen setups, plus the same tree without history
ch, out = json.load(open(HERE / "results/chosen.json")), []
setups = {k: (v["features"], v["model"], v["balance"]) for k, v in ch.items()}
setups["notime_tree"] = ("flow+port", ch["time"]["model"], ch["time"]["balance"])
for name, (features, model, balance) in setups.items():
    # Train on one part and look at the errors on the other
    for a, b in (("train", "val"), ("val", "train")):
        cols, d = sel.SETS[features], part[b]
        pred = sel.fit(part[a], cols, model, balance).predict(d[cols])
        # Share of each recording that was given each class
        r = pd.crosstab([d.label, d.recording], pred, normalize="index").round(3)
        r.insert(0, "flows", d.groupby(["label", "recording"]).size())
        out.append(r.reset_index().assign(setup=name, direction=f"{a}->{b}"))
# Save the table
t = pd.concat(out)
t = t[["setup", "direction", *[c for c in t if c not in ("setup", "direction")]]]
t.to_csv(HERE / "results/validation_by_recording.csv", index=False)
print(n.to_string(), "\n\n", t[t.label != "benign"].to_string(index=False))
