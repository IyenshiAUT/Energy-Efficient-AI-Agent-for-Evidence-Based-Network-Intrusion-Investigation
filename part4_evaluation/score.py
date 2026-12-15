"""Score an agent batch against the hidden labels (labels are only read here, after the runs).

    python part4_evaluation/score.py test_baseline

Writes part4_evaluation/results/<label>_cases.csv (one row per case) and
<label>_metrics.json, and prints a short table.
"""
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
label = sys.argv[1]
runs = ROOT / "part2_agent/runs" / label
summ = pd.read_csv(runs / "summary.csv")
cases = pd.read_csv(Path(__file__).parent / "cases_with_labels.csv")
df = summ.merge(cases, on="record_id", how="left")

# agent's class: "benign" for a benign decision, otherwise its suspected class
df["agent_class"] = df.apply(lambda r: "benign" if r.decision == "benign"
                             else ("abstain" if r.decision == "insufficient_evidence" else r.suspected_class), axis=1)
df["agent_correct"] = df.agent_class == df.attack_category
df["detector_correct"] = df.predicted_class == df.attack_category
df["agent_attack"] = df.decision == "attack"
df["true_attack"] = df.attack_category != "benign"

fc_rows = []
for rd in df.run_dir:
    f = json.load(open(ROOT / rd / "factcheck.json", encoding="utf-8"))
    fc_rows.append({"claims_checked": f["claims_checked"], "claims_unsupported": f["claims_unsupported"],
                    "citation_mismatch": f["claims_with_citation_mismatch"],
                    "model_evidence_problems": len(f.get("model_evidence_problems", []))})
df = pd.concat([df.reset_index(drop=True), pd.DataFrame(fc_rows)], axis=1)

benign = df[~df.true_attack]
m = {
    "label": label, "n_cases": len(df),
    "agent_accuracy": round(df.agent_correct.mean(), 3),
    "detector_accuracy_same_cases": round(df.detector_correct.mean(), 3),
    "agent_detector_agreement": round((df.agent_class == df.predicted_class).mean(), 3),
    "abstained": int((df.decision == "insufficient_evidence").sum()),
    "agent_false_positive_rate": round(benign.agent_attack.mean(), 3) if len(benign) else None,
    "agent_missed_attacks": int((df.true_attack & (df.decision == "benign")).sum()),
    "valid_rate": round(df.valid.mean(), 3),
    "complete_rate": round((df.status == "complete").mean(), 3),
    "mean_evidence_resolution": round(df.evidence_resolution.mean(), 3),
    "claims_checked": int(df.claims_checked.sum()),
    "auto_unsupported_claim_rate": round(df.claims_unsupported.sum() / max(df.claims_checked.sum(), 1), 3),
    "runs_with_model_evidence_problems": int((df.model_evidence_problems > 0).sum()),
    "confidence_counts": df.confidence.value_counts().to_dict(),
    "accuracy_when_high_confidence": round(df[df.confidence == "high"].agent_correct.mean(), 3),
    "mean_seconds": round(df.seconds.mean(), 1), "mean_tool_calls": round(df.tool_calls.mean(), 2),
    "mean_llm_calls": round(df.llm_calls.mean(), 2),
    "mean_total_tokens": round((df.prompt_tokens + df.output_tokens).mean()),
    "by_slice": {s: {"n": len(g), "agent_acc": round(g.agent_correct.mean(), 3),
                     "detector_acc": round(g.detector_correct.mean(), 3)} for s, g in df.groupby("slice")},
}
out = Path(__file__).parent / "results"
out.mkdir(exist_ok=True)
df.to_csv(out / f"{label}_cases.csv", index=False)
json.dump(m, open(out / f"{label}_metrics.json", "w"), indent=2)

print(json.dumps(m, indent=2))
print("\nPer attack type (agent / detector correct):")
print(df.groupby("attack_type")[["agent_correct", "detector_correct"]].agg(["sum", "count"]).to_string())
print("\nErrors and disagreements:")
cols = ["record_id", "slice", "attack_type", "predicted_class", "decision", "agent_class", "confidence",
        "claims_unsupported", "model_evidence_problems"]
print(df[(~df.agent_correct) | (df.agent_class != df.predicted_class)][cols].to_string(index=False))
