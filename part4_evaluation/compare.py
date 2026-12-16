"""Part 4: compare the agent runs on the same 30 cases, by the rules of PROTOCOL.md, change 10.

    python part4_evaluation/compare.py

Writes comparison.csv, comparison_paired.json, comparison_by_recording.csv and comparison.png to part4_evaluation/results.
Decisions and validity: first run of each setting, exact McNemar test. Energy and time: mean of the runs per case,
bootstrap over cases.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy.stats import binomtest  # noqa: E402

OUT = Path(__file__).resolve().parent / "results"
# The runs of each setting
SETTINGS = {"With history": ["time_r1", "time_r2"], "With history, lean": ["lean_r1", "lean_r2"], "Without history": ["notime_r1"]}
# Scores per case; all runs must have the same cases
d = {r: pd.read_csv(OUT / f"{r}_cases.csv").set_index("record_id").sort_index() for runs in SETTINGS.values() for r in runs}
assert len({tuple(x.index) for x in d.values()}) == 1


def yes(x):
    """Turn a True/False column from a CSV file into real booleans."""
    return x.astype(str).eq("True")


# One row of totals per run
rows = []
for name, runs in SETTINGS.items():
    for r in runs:
        x = d[r]
        benign = x.attack_category.eq("benign")
        rows.append({"run": r, "setting": name, "cases": len(x), "agent_correct": yes(x.agent_correct).sum(),
                     "detector_correct": yes(x.detector_correct).sum(), "undecided": x.agent_class.eq("abstain").sum(),
                     "false_alarms": (benign & x.decision.eq("attack")).sum(),
                     "attacks_called_benign": (~benign & x.decision.eq("benign")).sum(),
                     "wrong_with_high_confidence": (~yes(x.agent_correct) & x.confidence.eq("high")).sum(),
                     "valid": yes(x.valid).sum(), "evidence_ids": x.ids_cited.sum(), "evidence_ids_resolved": x.ids_resolved.sum(),
                     "claims": x.claims_checked.sum(), "claims_unsupported": x.claims_unsupported.sum(),
                     "seconds": x.wall_s.mean().round(1), "gpu_wh": x.gpu_wh.mean().round(3), "total_wh": x.total_wh.mean().round(3)})
table = pd.DataFrame(rows)
table.to_csv(OUT / "comparison.csv", index=False)
print(table.T.to_string())


def paired(a, b):
    """Setting b compared with setting a."""
    out, rng = {}, np.random.default_rng(2026)
    # McNemar test: count the cases where only one setting is right (or valid)
    for c in ("agent_correct", "valid"):
        x, y = yes(d[SETTINGS[a][0]][c]), yes(d[SETTINGS[b][0]][c])
        only_a, only_b = int((x & ~y).sum()), int((~x & y).sum())
        out[c] = {"first": int(x.sum()), "second": int(y.sum()), "only_first": only_a, "only_second": only_b,
                  "p_exact": round(binomtest(only_a, only_a + only_b).pvalue, 4) if only_a + only_b else 1.0}
    # Bootstrap: draw the cases again 10,000 times for the interval
    for c in ("total_wh", "wall_s"):
        x, y = (np.mean([d[r][c].values for r in SETTINGS[s]], axis=0) for s in (a, b))
        i = rng.integers(0, len(x), (10_000, len(x)))
        ci = np.percentile(100 * (y[i].mean(1) / x[i].mean(1) - 1), [2.5, 97.5])
        out[c] = {"first": round(x.mean(), 3), "second": round(y.mean(), 3),
                  "change_percent": round(100 * (y.mean() / x.mean() - 1), 1), "ci95": [round(v, 1) for v in ci]}
    return out


def repeat(a, b):
    """Run-to-run variation: the same setting, run twice."""
    x, y = d[a], d[b]
    return {"same_decision_and_class": int((x.agent_class == y.agent_class).sum()), "same_validity": int((yes(x.valid) == yes(y.valid)).sum()),
            "energy_change_percent": round(100 * (y.total_wh.mean() / x.total_wh.mean() - 1), 2),
            "largest_case_energy_change_percent": round(100 * (y.total_wh / x.total_wh - 1).abs().max(), 1)}


# Compare the settings and the repeated runs
res = {"lean_vs_normal": paired("With history", "With history, lean"),
       "with_vs_without_history": paired("Without history", "With history"),
       "repeat_normal": repeat("time_r1", "time_r2"), "repeat_lean": repeat("lean_r1", "lean_r2")}
json.dump(res, open(OUT / "comparison_paired.json", "w"), indent=1)
print(json.dumps(res, indent=1))

# Correct decisions per recording
first = d["time_r1"]
by = pd.DataFrame({r: yes(x.agent_correct).groupby([x.slice, x.attack_type]).sum() for r, x in d.items()})
by.insert(0, "cases", first.groupby(["slice", "attack_type"]).size())
by.to_csv(OUT / "comparison_by_recording.csv")
print(by.to_string())

# Bar charts of all runs
names = [f"{s}, run {SETTINGS[s].index(r) + 1}" if len(SETTINGS[s]) > 1 else s for r, s in zip(table.run, table.setting)]
fig, axes = plt.subplots(1, 3, figsize=(10.5, 3), sharey=True)
for ax, col, title in zip(axes, ("agent_correct", "valid", "total_wh"),
                          ("Correct decisions (of 30)", "Valid investigations (of 30)", "Energy per investigation (Wh)")):
    ax.barh(names, table[col], height=0.55, color="#2a78d6")
    for i, v in enumerate(table[col]):
        ax.text(v, i, f" {v:.2f}" if col == "total_wh" else f" {v}", va="center", color="#333333")
    ax.set_title(title, fontsize=10, loc="left")
    ax.set_xlim(0, 34 if col != "total_wh" else table[col].max() * 1.2)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
axes[0].invert_yaxis()
fig.tight_layout()
fig.savefig(OUT / "comparison.png", dpi=160)
