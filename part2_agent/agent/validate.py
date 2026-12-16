"""Structural validation of one investigation run (works on the saved files only).

Checks
1. every required tool has at least one successful call in the trace
2. every saved result file exists and matches the SHA-256 recorded in the trace
3. every evidence ID cited in the assessment resolves to an item in a successful tool result
4. the security interpretation cites at least one retrieved passage (KB evidence ID)
Usage:  python -m agent.validate <run_dir>
"""
import hashlib
import json
import os
import sys

REQUIRED = ["inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge"]


def cited_ids(a):
    """All evidence IDs cited in the assessment, and those of knowledge passages separately."""
    ev, pas = [], []
    for f in a.get("key_findings", []):
        ev += f.get("evidence_ids", [])
    me = a.get("model_evidence") or {}
    if isinstance(me, dict):
        ev += me.get("supporting_features", []) + me.get("opposing_features", [])
    for s in a.get("security_interpretation", []):
        ev += s.get("evidence_ids", [])
        pas += [e for e in s.get("evidence_ids", []) if e.startswith("KB")]
    return ev, pas


def validate_run(run_dir):
    """Check one run, save the result as validation.json and return it."""
    trace = [json.loads(l) for l in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8")]
    a = json.load(open(os.path.join(run_dir, "assessment.json"), encoding="utf-8"))
    calls = [t for t in trace if t["event"] == "tool_call"]

    # Build the registry of evidence IDs from successful calls, checking each result file on the way

    registry, passages, file_problems, registry_passage = {}, set(), [], {}
    for c in calls:
        path = os.path.join(run_dir, c["result_file"])
        if not os.path.exists(path):
            file_problems.append(f"{c['call_id']}: result file missing")
            continue
        data = open(path, encoding="utf-8").read()
        # A different checksum means that the file was changed after the call
        if hashlib.sha256(data.encode("utf-8")).hexdigest() != c["result_sha256"]:
            file_problems.append(f"{c['call_id']}: result file changed after the call")
        if c["status"] != "ok":
            continue
        for item in json.loads(data).get("evidence", []):
            registry[item["evidence_id"]] = c["call_id"]
            if "passage_id" in item:
                passages.add(item["passage_id"])
                registry_passage[item["evidence_id"]] = item["passage_id"]

    # Required tools and citations
    tools_ok = {t: any(c["tool"] == t and c["status"] == "ok" for c in calls) for t in REQUIRED}
    ev, pas = cited_ids(a)
    unresolved_ev = sorted({e for e in ev if e not in registry})
    unresolved_pas = []                      # KB IDs are checked with the other evidence IDs
    kb_cited = sorted({registry_passage[p] for p in pas if p in registry_passage})
    findings_without_evidence = sum(1 for f in a.get("key_findings", []) if not f.get("evidence_ids"))

    result = {
        "run_dir": os.path.basename(run_dir),
        "required_tools_completed": tools_ok,
        "all_required_tools_completed": all(tools_ok.values()),
        "tool_calls": len(calls),
        "failed_tool_calls": sum(c["status"] != "ok" for c in calls),
        "cached_tool_calls": [f"{c['call_id']} (origin {c.get('cache_origin')})" for c in calls if c.get("cached")],
        "result_file_problems": file_problems,
        "cited_evidence_ids": len(ev),
        "unresolved_evidence_ids": unresolved_ev,
        "cited_passages": kb_cited,
        "unresolved_passage_ids": unresolved_pas,
        "evidence_resolution_rate": round(1 - sum(e in unresolved_ev for e in ev) / max(1, len(ev)), 4),
        "findings_without_evidence": findings_without_evidence,
        "knowledge_cited": len(kb_cited) > 0,
    }
    # Valid only if every check passed
    result["valid"] = (result["all_required_tools_completed"] and not file_problems
                       and not unresolved_ev and findings_without_evidence == 0 and len(kb_cited) > 0)
    json.dump(result, open(os.path.join(run_dir, "validation.json"), "w", encoding="utf-8"), indent=2)
    return result


if __name__ == "__main__":
    print(json.dumps(validate_run(sys.argv[1]), indent=2))
