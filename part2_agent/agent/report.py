"""Render a readable incident report (Markdown) from a run's saved files.

Values quoted next to each citation are taken from the saved tool results, not from the model's text,
so a reader can compare what the agent claimed with what the tools returned.
"""
import json
import os


def _load(run_dir):
    """Read all saved files of a run and collect the evidence items by ID."""
    trace = [json.loads(l) for l in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8")]
    a = json.load(open(os.path.join(run_dir, "assessment.json"), encoding="utf-8"))
    # Validation and fact check may be missing
    v_path = os.path.join(run_dir, "validation.json")
    v = json.load(open(v_path, encoding="utf-8")) if os.path.exists(v_path) else None
    f_path = os.path.join(run_dir, "factcheck.json")
    fc = json.load(open(f_path, encoding="utf-8")) if os.path.exists(f_path) else None
    # Evidence ID -> evidence item, from the successful tool calls
    items = {}
    for t in trace:
        if t["event"] == "tool_call" and t["status"] == "ok":
            for it in json.load(open(os.path.join(run_dir, t["result_file"]), encoding="utf-8")).get("evidence", []):
                items[it["evidence_id"]] = it
    return trace, a, v, fc, items


def _ev(eid, items):
    """One cited evidence ID, with the value taken from the saved tool result."""
    it = items.get(eid)
    if it is None:
        return f"`{eid}` (**does not resolve**)"
    if eid.startswith("OBS"):
        return f"`{eid}` {it['feature']} = {it['value']} ({it['comparison']})"
    if eid.startswith("DET"):
        return f"`{eid}` predicted {it['predicted_class']}, scores {it['class_scores']}"
    if eid.startswith("SHAP") and "." not in eid:
        w = f"; warning: {it['shortcut_warning']}" if it.get("shortcut_warning") else ""
        return f"`{eid}` SHAP for {it['target_class']}: base {it['base_value']} -> score {it['target_score']}{w}"
    if eid.startswith("SHAP"):
        return f"`{eid}` {it['feature']} = {it['value']}: {it['contribution']:+.4f} to P({it['target_class']}) ({it['direction']})"
    if eid.startswith("KB"):
        return f"`{eid}` [{it['passage_id']}] {it['source_title']}"
    return f"`{eid}`"


def render_report(run_dir):
    """Build the report as Markdown text, one section after the other."""
    trace, a, v, fc, items = _load(run_dir)
    start = next(t for t in trace if t["event"] == "investigation_start")
    end = next((t for t in trace if t["event"] == "investigation_end"), {})
    # L collects the lines of the report. First: header and decision
    L = [f"# Incident report: {a['case_id']}", "",
         f"| | |\n|---|---|\n| Investigation | `{a['investigation_id']}` |\n| Started | {start['timestamp']} |"
         f"\n| Agent model | {a['model']} (local, Ollama) |\n| Detector | {a['detector_model_id']} |"
         f"\n| Status | {a['investigation_status']} ({a['stop_reason']}) |", "",
         "## Decision", "",
         f"| Decision | Suspected class | Severity | Agent confidence | Human review |\n|---|---|---|---|---|\n"
         f"| **{a['decision']}** | {a['suspected_class']} | {a['severity']} | {a['confidence']} | "
         f"{'yes' if a['human_review_recommended'] else 'no'} |", "",
         a["summary"], "", "## Key findings", ""]
    # Each finding with the evidence it cites
    for f in a["key_findings"]:
        L.append(f"- {f['finding']}")
        for e in f["evidence_ids"]:
            L.append(f"  - {_ev(e, items)}")
    L += ["", "## Observed behaviour", "", a["observed_behaviour"], "",
          "## Model evidence", ""]
    # What the detector based its score on
    me = a["model_evidence"]
    if isinstance(me, dict):
        L += [f"Explained class: **{me['explained_class']}**; output scale: {me['output_scale']}.", "",
              me["summary"], ""]
        L += ["Supporting features:"] + [f"- {_ev(e, items)}" for e in me["supporting_features"]] + [""]
        L += ["Opposing features:"] + ([f"- {_ev(e, items)}" for e in me["opposing_features"]] or ["- none"]) + [""]
        L += ["*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*", ""]
    else:
        L += [str(me), ""]
    L += ["## Conflicting evidence", ""] + ([f"- {x}" for x in a.get("conflicting_evidence", [])] or ["- none reported"])
    L += ["", "## Security interpretation", ""]
    for s in a["security_interpretation"]:
        L.append(f"- {s['claim']}")
        for e in s["evidence_ids"]:
            L.append(f"  - {_ev(e, items)}")
    L += ["", "## Alternative explanations", ""] + [f"- {x}" for x in a["alternative_explanations"]]
    L += ["", "## Limitations", ""] + [f"- {x}" for x in a["limitations"]]
    L += ["", "## Recommended response", "", a["recommended_response"], ""]
    if a.get("harness_overrides"):
        L += ["**Harness overrides:** " + "; ".join(a["harness_overrides"]), ""]

    L += ["## Sources cited", ""]
    # List each cited passage once
    seen = set()
    for it in items.values():
        if it.get("passage_id") and it["evidence_id"] in json.dumps(a) and it["passage_id"] not in seen:
            seen.add(it["passage_id"])
            L.append(f"- `{it['passage_id']}`: {it['source_title']}, {it['publisher']}. {it['url']}")
    L += ["", "## Execution trace", "", "| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |",
          "|---|---|---|---|---|---|---|"]
    # Table of all tool calls
    for t in trace:
        if t["event"] == "tool_call":
            L.append(f"| {t['call_id']} | {t['tool']} | {t.get('purpose') or ''} | `{json.dumps(t['arguments'])}` | "
                     f"{t['status']} | {t['duration_ms']:.0f} | {len(t['evidence_ids'])} |")
    L += ["", f"LLM calls: {end.get('llm_calls')}, tool calls: {end.get('tool_calls')}, tokens in/out: "
              f"{end.get('prompt_tokens')}/{end.get('output_tokens')}, wall-clock: {end.get('seconds')} s", ""]
    # Results of the validator
    if v:
        L += ["## Validation", "",
              f"- All required tools completed: **{v['all_required_tools_completed']}** {v['required_tools_completed']}",
              f"- Evidence references resolving: {v['evidence_resolution_rate']:.0%} "
              f"(unresolved: {v['unresolved_evidence_ids'] or 'none'})",
              f"- Retrieved passages cited: {', '.join(v['cited_passages']) or 'none'}",
              f"- Result files intact: {not v['result_file_problems']}",
              f"- **Valid: {v['valid']}**", ""]
    # Results of the fact check
    if fc:
        L += ["## Automatic fact check", "",
              f"- Claims checked: {fc['claims_checked']}; flagged as unsupported: **{fc['claims_unsupported']}**; "
              f"citation mismatches (true value, imprecise citation): {fc['claims_with_citation_mismatch']}"]
        for c in fc["claims"]:
            for p in c["problems"]:
                L.append(f"  - {p['rule']}: {p['detail']} (claim: \"{c['claim'][:90]}\")")
        for f in fc["free_text_numbers_not_in_evidence"]:
            L.append(f"  - {f['field']}: number {f['number']} does not appear in any tool result")
        for m in fc["model_evidence_problems"]:
            L.append(f"  - model evidence: {m}")
        L += ["- Whether each cited passage supports its claim is checked in the manual audit.", ""]
    return "\n".join(L)
