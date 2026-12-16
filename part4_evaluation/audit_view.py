"""Print one investigation for the manual audit: every claim next to the saved evidence it cites.

    python part4_evaluation/audit_view.py <run_dir>
"""
import glob
import json
import os
import sys

# Folder of the run, its assessment and all its evidence items
d = sys.argv[1]
A = json.load(open(os.path.join(d, "assessment.json"), encoding="utf-8"))
items = {}
for p in sorted(glob.glob(os.path.join(d, "results", "C*.json"))):
    for it in json.load(open(p, encoding="utf-8")).get("evidence", []):
        items[it["evidence_id"]] = it


def show(i):
    """One evidence item as a line of text."""
    it = items.get(i)
    if it is None:
        return f"{i}: NOT IN ANY TOOL RESULT"
    if i.startswith("KB"):
        return f"{i} [{it['passage_id']}] {it['text']}"
    if i.startswith("OBS"):
        return f"{i} = {it.get('value')} | {it.get('comparison')}"
    if i.startswith("SHAP") and "." in i:
        return f"{i} = {it.get('value', it.get('feature_value'))} | {it.get('direction')} {it.get('contribution', it.get('shap_value'))}"
    return f"{i} " + json.dumps({k: v for k, v in it.items() if k not in ('evidence_id', 'record_id', 'method', 'note')}, default=str)


# Decision and summary
print("=" * 100, "\n", A["case_id"], A["decision"], A["suspected_class"], A["severity"], A["confidence"], "review:", A["human_review_recommended"])
print("SUMMARY:", A["summary"])
# Each claim with its evidence below it
for sec, key in (("key_findings", "finding"), ("security_interpretation", "claim")):
    print("---", sec)
    for n, f in enumerate(A[sec], 1):
        print(f"{n}. {f[key]}")
        for i in f["evidence_ids"]:
            print("     ", show(i))
print("--- observed:", A["observed_behaviour"])
# The explanation of the detector's score
me = A["model_evidence"]
print("--- model:", me["explained_class"], "|", me["output_scale"], "|", me["summary"])
print("   +", [show(i) for i in me["supporting_features"]], "\n   -", [show(i) for i in me["opposing_features"]])
for k in ("conflicting_evidence", "alternative_explanations", "limitations", "recommended_response"):
    print("---", k, ":", A[k])
