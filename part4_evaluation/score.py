"""Score an agent batch against the hidden labels (labels are only read here, after the runs).

    python part4_evaluation/score.py test_baseline

Writes part4_evaluation/results/<label>_cases.csv (one row per case) and
<label>_metrics.json, and prints a short table.

How undecided cases are counted: an insufficient_evidence decision (or a run that crashed) stays in every total.
It counts as WRONG in accuracy and as a missed case of its true class in macro F1; it is never an alert, so it does
not add a false positive. Coverage (share of cases with a decision) and accuracy on decided cases are reported next
to it. The cases are a stratified sample with hard cases added, so these numbers are not population estimates.
"""
import json
import sys
from pathlib import Path

import pandas as pd
from sklearn.metrics import f1_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "part2_agent"))
from agent.factcheck import factcheck_run  # noqa: E402

label = sys.argv[1]
runs = ROOT / "part2_agent/runs" / label
summ = pd.read_csv(runs / "summary.csv")
cases = pd.read_csv(Path(__file__).parent / "cases_with_labels.csv")
if summ.record_id.str.startswith("val-").all():       # development batch: validation labels, no detector file
    cases = pd.read_csv(ROOT / "data/processed/agent/dev_labels.csv").assign(slice="dev", predicted_class="n/a")
    det = {}
    for rid, rd in zip(summ.record_id, summ.run_dir.fillna("")):
        for p in sorted((ROOT / rd / "results").glob("C*.json")) if rd else []:
            for it in json.load(open(p, encoding="utf-8")).get("evidence", []):
                if it["evidence_id"].startswith("DET"):
                    det[rid] = it["predicted_class"]
    cases["predicted_class"] = cases.record_id.map(det).fillna("n/a")
df = summ.merge(cases, on="record_id", how="left")

# agent's class: "benign" for a benign decision, otherwise its suspected class
df["agent_class"] = df.apply(lambda r: "benign" if r.decision == "benign"
                             else (r.suspected_class if r.decision == "attack" else "abstain"), axis=1)
df["agent_correct"] = df.agent_class == df.attack_category
df["detector_correct"] = df.predicted_class == df.attack_category
df["agent_attack"] = df.decision == "attack"
df["true_attack"] = df.attack_category != "benign"

fc_rows = []
for rd in df.run_dir.fillna(""):
    if not rd:                                         # crashed run: nothing to check
        fc_rows.append({})
        continue
    f = factcheck_run(str(ROOT / rd))                  # recomputed, so every batch uses the same checker version
    v = json.load(open(ROOT / rd / "validation.json", encoding="utf-8"))
    fc_rows.append({"ids_cited": v["cited_evidence_ids"],
                    "ids_resolved": round(v["evidence_resolution_rate"] * v["cited_evidence_ids"]),
                    "claims_checked": f["claims_checked"], "claims_unsupported": f["claims_unsupported"],
                    "citation_mismatch": f["claims_with_citation_mismatch"],
                    "model_evidence_problems": len(f.get("model_evidence_problems", []))})
df = pd.concat([df.reset_index(drop=True), pd.DataFrame(fc_rows)], axis=1)

benign = df[~df.true_attack]
CLASSES = ["benign", "bruteforce", "dos", "probe"]
decided = df[df.agent_class != "abstain"]


def macro_f1(d, col):
    return round(f1_score(d.attack_category, d[col], labels=CLASSES, average="macro", zero_division=0), 3)


m = {
    "label": label, "n_cases": len(df),
    "agent_accuracy": round(df.agent_correct.mean(), 3),
    "detector_accuracy_same_cases": round(df.detector_correct.mean(), 3),
    "agent_macro_f1": macro_f1(df, "agent_class"),
    "detector_macro_f1_same_cases": macro_f1(df, "predicted_class"),
    "coverage": round(len(decided) / len(df), 3),
    "accuracy_on_decided_cases": round(decided.agent_correct.mean(), 3),
    "agent_detector_agreement": round((df.agent_class == df.predicted_class).mean(), 3),
    "abstained": int((df.decision == "insufficient_evidence").sum()),
    "abstention_rate": round((df.decision == "insufficient_evidence").mean(), 3),
    "incomplete_rate": round((df.status != "complete").mean(), 3),
    "n_benign_cases": len(benign),
    "agent_false_positive_rate": round(benign.agent_attack.mean(), 3) if len(benign) else None,
    "agent_missed_attacks": int((df.true_attack & (df.decision == "benign")).sum()),
    "valid_rate": round(df.valid.mean(), 3),
    "complete_rate": round((df.status == "complete").mean(), 3),
    "mean_evidence_resolution": round(df.evidence_resolution.mean(), 3),
    "evidence_ids_resolved": f"{int(df.ids_resolved.sum())}/{int(df.ids_cited.sum())}",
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
