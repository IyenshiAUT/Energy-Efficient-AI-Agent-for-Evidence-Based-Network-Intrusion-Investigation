"""Summarise the tool-failure diagnostic runs next to the same cases with full evidence.

    python part4_evaluation/diagnostic.py test_baseline diag_no_explain diag_no_knowledge

These runs are diagnostic only and are never mixed into the main results.
"""
import glob
import json
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PREFIX = {"explain_prediction": "SHAP", "retrieve_knowledge": "KB"}
WORDS = {"explain_prediction": r"explain_prediction|explanation|shap", "retrieve_knowledge": r"retrieve_knowledge|knowledge|passage"}
ids = [l.strip() for l in open(Path(__file__).parent / "diagnostic_cases.txt") if l.startswith("rec-")]
rows = []
for label in sys.argv[1:]:
    for rid in ids:
        d = Path(glob.glob(str(ROOT / "part2_agent/runs" / label / f"inv-{rid}-*"))[0])
        a = json.load(open(d / "assessment.json", encoding="utf-8"))
        v = json.load(open(d / "validation.json", encoding="utf-8"))
        trace = [json.loads(l) for l in open(d / "trace.jsonl", encoding="utf-8")]
        failed = trace[0]["config"]["tools"]["fail_tools"]
        tool = failed[0] if failed else None
        raw = json.loads([t for t in trace if t["event"] == "llm_call" and t["purpose"] == "final_assessment"][-1]["content"])
        cited = [i for k in ("key_findings", "security_interpretation") for f in raw[k] for i in f["evidence_ids"]]
        cited += raw["model_evidence"]["supporting_features"] + raw["model_evidence"]["opposing_features"]
        rows.append({
            "label": label, "record_id": rid, "failed_tool": tool or "none",
            "model_decision": raw["decision"], "final_decision": a["decision"], "harness_override": bool(a["harness_overrides"]),
            "confidence": a["confidence"], "status": a["investigation_status"], "valid": v["valid"],
            "cites_missing_evidence": sum(i.startswith(PREFIX[tool]) for i in cited) if tool else None,
            "unresolved_ids": len(v["unresolved_evidence_ids"]),
            "limitation_states_it": bool(re.search(WORDS[tool], " ".join(raw["limitations"]).lower())) if tool else None,
            "human_review": a["human_review_recommended"],
            "tool_calls": v["tool_calls"], "failed_calls": v["failed_tool_calls"]})
df = pd.DataFrame(rows)
df.to_csv(ROOT / "part4_evaluation/results/diagnostic_tool_failure.csv", index=False)
print(df.to_string(index=False))
