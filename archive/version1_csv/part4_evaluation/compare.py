"""Baseline vs improved configuration on the same 37 test cases. Run score.py on every label first.

    python part4_evaluation/compare.py

Writes results/comparison.csv (one row per setup), comparison_paired.json (paired differences, variation between
repeats) and results/comparison_screening.csv (validation cases used to choose the setup).
Energy per case = GPU (measured) + CPU and RAM (modelled by CodeCarbon).
"""
import json
from math import comb
from pathlib import Path

import numpy as np
import pandas as pd

RES = Path(__file__).parent / "results"
SETUPS = {"baseline (14B)": ["eff_baseline_r1", "eff_baseline_r2"],
          "lean (14B, no closing summary)": ["eff_lean_r1", "eff_lean_r2"],
          "smaller model (8B)": ["eff_qwen8b_r1"]}
SCREEN = {"baseline (14B)": "dev_eff_baseline", "compact tool results": "dev_eff_compact",
          "smaller model (8B)": "dev_eff_qwen8b", "lean (no closing summary)": "dev_eff_lean1",
          "lean + concise assessment": "dev_eff_lean2"}
RESOURCES = ["wall_s", "gpu_wh", "cpu_wh", "ram_wh", "total_wh", "prompt_tokens", "output_tokens", "llm_calls",
             "tool_calls"]


def load(label):
    e = pd.read_csv(RES / f"energy/{label}.csv").set_index("record_id")
    q = pd.read_csv(RES / f"{label}_cases.csv").set_index("record_id")
    assert e.index.is_unique and set(e.index) == set(q.index), label
    q = q.drop(columns=[c for c in e.columns if c in q.columns])
    return e.join(q)


def describe(name, labels):
    runs = [load(x) for x in labels]
    m = json.load(open(RES / f"{labels[0]}_metrics.json"))
    mean = sum(r[RESOURCES] for r in runs) / len(runs)          # per case, averaged over the repeats
    ok = runs[0].agent_correct & runs[0].valid
    row = {"setup": name, "passes": len(runs), "cases": len(mean), "correct": int(runs[0].agent_correct.sum()),
           "accuracy": m["agent_accuracy"], "macro_f1": m["agent_macro_f1"], "abstained": m["abstained"],
           "false_alarms": int((~runs[0].true_attack & runs[0].agent_attack).sum()), "valid": int(runs[0].valid.sum()),
           "correct_and_valid": int(ok.sum()), "evidence_ids_resolved": m["evidence_ids_resolved"],
           "auto_unsupported_claim_rate": m["auto_unsupported_claim_rate"],
           "runs_with_model_evidence_problems": m["runs_with_model_evidence_problems"]}
    row |= {f"mean_{c}": round(mean[c].mean(), 3) for c in RESOURCES}
    row |= {"sd_total_wh_between_cases": round(mean.total_wh.std(), 3),
            "peak_vram_mb": int(max(r.peak_vram_mb.max() for r in runs)),
            "peak_ram_mb": int(max(r.peak_ram_mb.max() for r in runs)),
            "total_wh_per_correct_and_valid_case": round(mean.total_wh.sum() / ok.sum(), 2)}
    return row, runs, mean


def mcnemar(a, b):
    """Exact two-sided McNemar test on paired yes/no outcomes."""
    x, y = int((a & ~b).sum()), int((~a & b).sum())
    n = x + y
    return {"only_first": x, "only_second": y,
            "p": round(min(1, 2 * sum(comb(n, i) for i in range(min(x, y) + 1)) / 2 ** n), 4) if n else 1.0}


rows, data = [], {}
for name, labels in SETUPS.items():
    row, runs, mean = describe(name, labels)
    rows.append(row)
    data[name] = (runs, mean)
table = pd.DataFrame(rows)
table.to_csv(RES / "comparison.csv", index=False)

(b_runs, b), out = data["baseline (14B)"], {}
rng = np.random.default_rng(2026)
for name in list(SETUPS)[1:]:
    runs, mean = data[name]
    mean = mean.loc[b.index]
    o = out[name] = {}
    for c in ("wall_s", "gpu_wh", "total_wh", "output_tokens", "prompt_tokens"):
        pick = rng.integers(0, len(b), (10000, len(b)))         # bootstrap over cases, pairs kept together
        ratios = mean[c].values[pick].sum(1) / b[c].values[pick].sum(1) - 1
        o[c] = {"change_pct": round(100 * (mean[c].sum() / b[c].sum() - 1), 1),
                "ci95_pct": [round(100 * v, 1) for v in np.percentile(ratios, [2.5, 97.5])],
                "cases_lower": int((mean[c] < b[c]).sum())}
    r0 = runs[0].loc[b.index]
    o["correct_baseline_vs_setup"] = mcnemar(b_runs[0].agent_correct, r0.agent_correct)
    o["valid_baseline_vs_setup"] = mcnemar(b_runs[0].valid, r0.valid)
    o["same_decision_as_baseline"] = int((b_runs[0].agent_class == r0.agent_class).sum())
out["between_repeats"] = {}
for name, (runs, _) in data.items():
    if len(runs) == 2:
        x, y = runs[0], runs[1].loc[runs[0].index]
        out["between_repeats"][name] = {
            "same_decisions": int((x.agent_class == y.agent_class).sum()),
            "same_output_tokens": int((x.output_tokens == y.output_tokens).sum()),
            "mean_total_wh": [round(x.total_wh.mean(), 3), round(y.total_wh.mean(), 3)],
            "mean_wall_s": [round(x.wall_s.mean(), 2), round(y.wall_s.mean(), 2)],
            "mean_abs_difference_per_case_pct": round(100 * ((x.total_wh - y.total_wh).abs() / x.total_wh).mean(), 1),
            "max_abs_difference_per_case_pct": round(100 * ((x.total_wh - y.total_wh).abs() / x.total_wh).max(), 1)}
json.dump(out, open(RES / "comparison_paired.json", "w"), indent=2)

scr = []
for name, label in SCREEN.items():
    row, _, _ = describe(name, [label])
    scr.append(row)
pd.DataFrame(scr).to_csv(RES / "comparison_screening.csv", index=False)

pd.set_option("display.width", 200)
print(table.set_index("setup").T.to_string())
print(json.dumps(out, indent=2))
print(pd.DataFrame(scr)[["setup", "correct", "valid", "mean_wall_s", "mean_gpu_wh", "mean_total_wh",
                         "mean_output_tokens"]].to_string(index=False))
