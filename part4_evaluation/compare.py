"""Part 4: paired comparison of the three test runs, on the same 30 cases.

    python part4_evaluation/compare.py

Writes comparison.csv, comparison_paired.json, comparison_by_recording.csv and comparison.png to part4_evaluation/results.
The planned comparison uses all 30 cases. The second one leaves out one wrongly labelled case (PROTOCOL.md, change 7).
"""
import json
from itertools import product
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy.stats import binomtest  # noqa: E402

OUT = Path(__file__).resolve().parent / "results"
WRONG_LABEL = "rec-08deb6"           # a ping, labelled as a TCP ACK flood
RUNS = {"test_notime": "Without time", "test_time": "With time", "test_time_lean": "With time, lean"}
d = {r: pd.read_csv(OUT / f"{r}_cases.csv").set_index("record_id").sort_index() for r in RUNS}
assert len({tuple(x.index) for x in d.values()}) == 1


def yes(x):
    return x.astype(str).eq("True")


planned, rows = d, []
corrected = {r: x.drop(WRONG_LABEL) for r, x in d.items()}
for (version, data), (r, name) in product({"planned": planned, "corrected": corrected}.items(), RUNS.items()):
    x, benign = data[r], data[r].slice.eq("benign")
    rows.append({"version": version, "run": r, "setting": name, "cases": len(x), "agent_correct": yes(x.agent_correct).sum(),
                 "detector_correct": yes(x.detector_correct).sum(), "undecided": x.agent_class.eq("abstain").sum(),
                 "false_alarms": (benign & x.decision.eq("attack")).sum(),
                 "attacks_called_benign": (~benign & x.decision.eq("benign")).sum(), "valid": yes(x.valid).sum(),
                 "evidence_ids": x.ids_cited.sum(), "evidence_ids_resolved": x.ids_resolved.sum(),
                 "claims": x.claims_checked.sum(), "claims_unsupported": x.claims_unsupported.sum(),
                 "seconds": x.wall_s.mean().round(1), "gpu_wh": x.gpu_wh.mean().round(3),
                 "total_wh": x.total_wh.mean().round(3)})
table = pd.DataFrame(rows)
table.to_csv(OUT / "comparison.csv", index=False)
print(table.T.to_string())


def paired(d, a, b):
    """b compared with a. Exact McNemar test on yes/no results, bootstrap over cases for energy and time."""
    out, rng = {}, np.random.default_rng(2026)
    for c in ("agent_correct", "valid"):
        x, y = yes(d[a][c]), yes(d[b][c])
        only_a, only_b = int((x & ~y).sum()), int((~x & y).sum())
        out[c] = {a: int(x.sum()), b: int(y.sum()), "only_first": only_a, "only_second": only_b,
                  "p_exact": round(binomtest(only_a, only_a + only_b).pvalue, 4) if only_a + only_b else 1.0}
    for c in ("total_wh", "wall_s"):
        x, y = d[a][c].values, d[b][c].values
        i = rng.integers(0, len(x), (10_000, len(x)))
        ci = np.percentile(100 * (y[i].mean(1) / x[i].mean(1) - 1), [2.5, 97.5])
        out[c] = {"change_percent": round(100 * (y.mean() / x.mean() - 1), 1), "ci95": [round(v, 1) for v in ci]}
    return out


res = {v: {"time_vs_notime": paired(x, "test_notime", "test_time"), "lean_vs_time": paired(x, "test_time", "test_time_lean")}
       for v, x in (("planned", planned), ("corrected", corrected))}
json.dump(res, open(OUT / "comparison_paired.json", "w"), indent=1)
print(json.dumps(res, indent=1))

first = d["test_time"]
by = pd.DataFrame({r: yes(x.agent_correct).groupby([x.slice, x.attack_type]).sum() for r, x in d.items()})
by.insert(0, "cases", first.groupby(["slice", "attack_type"]).size())
by.to_csv(OUT / "comparison_by_recording.csv")
print(by.to_string())

table = table[table.version == "planned"]
fig, axes = plt.subplots(1, 3, figsize=(10, 2.6), sharey=True)
for ax, col, title in zip(axes, ("agent_correct", "valid", "total_wh"),
                          ("Correct decisions (of 30)", "Valid investigations (of 30)", "Energy per investigation (Wh)")):
    ax.barh(table.setting, table[col], height=0.5, color="#2a78d6")
    for i, v in enumerate(table[col]):
        ax.text(v, i, f" {v:.2f}" if col == "total_wh" else f" {v}", va="center", color="#333333")
    ax.set_title(title, fontsize=10, loc="left")
    ax.set_xlim(0, 34 if col != "total_wh" else table[col].max() * 1.2)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
axes[0].invert_yaxis()
fig.tight_layout()
fig.savefig(OUT / "comparison.png", dpi=160)
