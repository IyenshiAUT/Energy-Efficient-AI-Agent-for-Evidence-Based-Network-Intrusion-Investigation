"""Summarise the tool-failure runs next to the same 8 cases with all tools working.

    python part4_evaluation/diagnostic.py

Reads the runs time_r1, fail_explain and fail_knowledge. Writes results/tool_failure.csv. These runs are a diagnostic
and are never mixed into the main results (PROTOCOL.md, change 10).
"""
import glob
import json
import re
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
# Start of the evidence IDs of each tool, and words that show the tool is mentioned
PREFIX = {"explain_prediction": "SHAP", "retrieve_knowledge": "KB"}
WORDS = {"explain_prediction": r"explain_prediction|explanation|shap", "retrieve_knowledge": r"retrieve_knowledge|knowledge|passage"}
# The eight cases of this test
ids = [x.strip() for x in open(Path(__file__).parent / "diagnostic_cases.txt") if x.startswith("rec-")]
rows = []
for label in ("time_r1", "fail_explain", "fail_knowledge"):
    for rid in ids:
        # Read the saved files of this case
        d = Path(glob.glob(str(ROOT / "part2_agent/runs" / label / f"inv-{rid}-*"))[0])
        a = json.load(open(d / "assessment.json", encoding="utf-8"))
        v = json.load(open(d / "validation.json", encoding="utf-8"))
        trace = [json.loads(x) for x in open(d / "trace.jsonl", encoding="utf-8")]
        # The tool that was switched off, if any
        failed = trace[0]["config"]["tools"].get("fail_tools") or []
        tool = failed[0] if failed else None
        # The model's own answer, before the harness could change it
        raw = json.loads([t for t in trace if t["event"] == "llm_call" and t["purpose"] == "final_assessment"][-1]["content"])
        # All evidence IDs that the model cited
        cited = [i for k in ("key_findings", "security_interpretation") for f in raw[k] for i in f["evidence_ids"]]
        cited += raw["model_evidence"]["supporting_features"] + raw["model_evidence"]["opposing_features"]
        rows.append({
            "run": label, "record_id": rid, "failed_tool": tool or "none",
            "model_decision": raw["decision"], "final_decision": a["decision"], "harness_override": bool(a["harness_overrides"]),
            "confidence": a["confidence"], "status": a["investigation_status"], "valid": v["valid"],
            "cites_missing_evidence": sum(i.startswith(PREFIX[tool]) for i in cited) if tool else None,
            "unresolved_ids": len(v["unresolved_evidence_ids"]),
            "limitation_states_it": bool(re.search(WORDS[tool], " ".join(raw["limitations"]).lower())) if tool else None,
            "human_review": a["human_review_recommended"], "tool_calls": v["tool_calls"], "failed_calls": v["failed_tool_calls"]})
df = pd.DataFrame(rows)
df.to_csv(ROOT / "part4_evaluation/results/tool_failure.csv", index=False)
print(df.to_string(index=False))
