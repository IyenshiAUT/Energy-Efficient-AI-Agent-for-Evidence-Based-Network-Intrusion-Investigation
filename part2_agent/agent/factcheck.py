"""Automatic factual-support checks for one investigation run (complements the structural validator).

The validator only checks that cited evidence IDs exist. This module checks whether the *content* of each
claim agrees with the evidence it cites. Rules (deterministic, conservative):

  number      a number in a claim appears in NO tool result of the run (unsupported number)
  citation    a number appears in the run's evidence, but not in the evidence the claim cites
              (allowing rounding and percent/fraction forms)
  percentile  a claim says "above the 95th" / "below the 5th percentile" but the cited observation does not
  shap_sign   a claim that a feature "supports" / "opposes" the class must match the SHAP direction
  prediction  "predicted <class>" must match the detector output
  comparison  a claim calling a cited value high / low / unusual must not cite an observation the tool
              described as typical of benign traffic (and vice versa)
  uncited     a finding or claim without any evidence ID

A claim with at least one failed rule counts as an *automatically flagged* claim. These checks cannot judge
whether a cited passage really supports a claim; that is part of the manual audit (Part 4).
Usage:  python -m agent.factcheck <run_dir>
"""
import json
import os
import re
import sys

CLASSES = ["benign", "dos", "probe", "bruteforce"]
# Words that say a value is high or low
HIGH_WORDS = r"\b(high|higher|above|exceed\w*|unusual(ly)?|abnormal(ly)?|elevated|excessive|large)\b"
LOW_WORDS = r"\b(low|lower|below|small|short)\b"
TYPICAL = "typical of benign traffic"


def numbers_in(text):
    """Numbers written in a claim, ignoring evidence IDs, ordinals (95th) and the record ID."""
    text = re.sub(r"\b(OBS|DET|SHAP|KB)\d+(\.[\w.]+)?", " ", text)
    text = re.sub(r"\b(rec|val)-[0-9a-f]{6}\b", " ", text)
    text = re.sub(r"\b\d+(st|nd|rd|th)\b", " ", text)                  # 5th, 95th percentile
    out = []
    for m in re.finditer(r"(?<![\w.])[-+]?\d[\d,]*\.?\d*(%?)", text):
        raw = m.group(0)
        try:
            v = float(raw.rstrip("%").replace(",", ""))
        except ValueError:
            continue
        out.append((raw, v, raw.endswith("%")))
    return out


def candidates(item):
    """All numbers an evidence item can support."""
    vals = []

    def walk(x):
        """Collect all numbers inside a nested item."""
        if isinstance(x, bool):
            vals.append(float(x))
        elif isinstance(x, (int, float)):
            vals.append(float(x))
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            for m in re.finditer(r"[-+]?\d[\d,]*\.?\d*", x):
                try:
                    vals.append(float(m.group(0).replace(",", "")))
                except ValueError:
                    pass
    # Passage text is included: a number quoted from a cited passage (e.g. "FTP (21/TCP)") is supported by it
    walk({k: v for k, v in item.items() if k not in ("evidence_id", "record_id", "url", "passage_id")})
    return vals


def supported(v, is_pct, cands):
    """True if a number matches one of the candidates, allowing for rounding and percent."""
    for c in cands:
        for target in ((c, c * 100) if not is_pct else (c * 100, c)):
            if target == 0 and v == 0:
                return True
            if target != 0 and (abs(v - target) <= max(0.0051, abs(target) * 0.01)
                                or round(target, 1) == v or round(target, 2) == v or round(target) == v):
                return True
    return False


def check_claim(text, ids, items, all_cands):
    """Compare one claim with the evidence it cites and return the problems found."""
    problems = []
    # The evidence items that the claim cites
    cited = [items[i] for i in ids if i in items]
    if not ids:
        problems.append({"rule": "uncited", "detail": "no evidence ID"})
        return problems
    cands = [c for it in cited for c in candidates(it)]
    # Rules number and citation: is each number in the evidence?
    for raw, v, pct in numbers_in(text):
        if supported(v, pct, cands):
            continue
        if supported(v, pct, all_cands):
            problems.append({"rule": "citation", "detail": f"{raw} is in the run's evidence but not in the cited items"})
        else:
            problems.append({"rule": "number", "detail": f"{raw} does not appear in any tool result"})
    low = text.lower()
    for it in cited:
        # Rule shap_sign: does supports or opposes match?
        if it["evidence_id"].startswith("SHAP") and "feature" in it and it["feature"].lower() in low:
            f = it["feature"].lower()
            near = low[max(0, low.find(f) - 120): low.find(f) + 160]
            says_support = re.search(r"\bsupport", near) and not re.search(r"\boppos", near)
            says_oppose = re.search(r"\boppos|\bagainst\b|\bdecreas|\blower\w* the (score|probability)", near) \
                and not re.search(r"\bsupport", near)
            if says_support and it["direction"] == "opposes":
                problems.append({"rule": "shap_sign", "detail": f"{it['evidence_id']} opposes, claim says supports"})
            if says_oppose and it["direction"] == "supports":
                problems.append({"rule": "shap_sign", "detail": f"{it['evidence_id']} supports, claim says opposes"})
        # Rule prediction: is it the class that the detector gave?
        if it["evidence_id"].startswith("DET"):
            m = re.search(r"predict\w*\s+(?:the\s+class\s+(?:as\s+)?|as\s+|class\s+)?['\"]?(benign|dos|probe|bruteforce)", low)
            if m and m.group(1) != it["predicted_class"]:
                problems.append({"rule": "prediction", "detail": f"claim says {m.group(1)}, detector predicted {it['predicted_class']}"})
        # Rules comparison and percentile: does high or low match the tool?
        if it["evidence_id"].startswith("OBS") and it["feature"].lower() in low:
            comp = it.get("comparison", "")
            f = it["feature"].lower()
            near = low[max(0, low.find(f) - 80): low.find(f) + 120]
            if TYPICAL in comp and re.search(HIGH_WORDS + "|" + LOW_WORDS, near) and "typical" not in near:
                problems.append({"rule": "comparison", "detail": f"{it['evidence_id']} is typical of benign traffic, claim calls it unusual/high/low"})
            if comp.startswith("HIGHER") and re.search(LOW_WORDS, near) and not re.search(HIGH_WORDS, near):
                problems.append({"rule": "comparison", "detail": f"{it['evidence_id']} is above the benign 95th percentile, claim says low"})
            if comp.startswith("LOWER") and re.search(HIGH_WORDS, near) and not re.search(LOW_WORDS, near):
                problems.append({"rule": "comparison", "detail": f"{it['evidence_id']} is below the benign 5th percentile, claim says high"})
            above = re.search(r"above (the )?(benign )?95th", near)
            below = re.search(r"below (the )?(benign )?5th", near)
            if above and not (comp.startswith("HIGHER") or "above benign 95th" in comp):
                problems.append({"rule": "percentile", "detail": f"claim says above the 95th percentile; tool: {comp!r}"})
            if below and not (comp.startswith("LOWER") or "below benign 5th" in comp):
                problems.append({"rule": "percentile", "detail": f"claim says below the 5th percentile; tool: {comp!r}"})
    return problems


def factcheck_run(run_dir):
    """Check all claims of one run, save the result as factcheck.json and return it."""
    trace = [json.loads(l) for l in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8")]
    a = json.load(open(os.path.join(run_dir, "assessment.json"), encoding="utf-8"))
    # Evidence ID -> evidence item, from the successful tool calls
    items = {}
    for t in trace:
        if t["event"] == "tool_call" and t["status"] == "ok":
            for it in json.load(open(os.path.join(run_dir, t["result_file"]), encoding="utf-8")).get("evidence", []):
                items[it["evidence_id"]] = it

    # Collect all claims with the IDs they cite
    claims = [("key_finding", f["finding"], f.get("evidence_ids", [])) for f in a.get("key_findings", [])]
    claims += [("security_interpretation", s["claim"], s.get("evidence_ids", [])) for s in a.get("security_interpretation", [])]
    me = a.get("model_evidence")
    if isinstance(me, dict) and me.get("summary"):
        claims.append(("model_evidence", me["summary"], me.get("supporting_features", []) + me.get("opposing_features", [])))

    all_cands = [c for it in items.values() for c in candidates(it)]
    results = []
    for kind, text, ids in claims:
        probs = check_claim(text, ids, items, all_cands)
        results.append({"kind": kind, "claim": text, "evidence_ids": ids, "flagged": bool(probs), "problems": probs})

    # Free-text fields: every number must appear somewhere in the run's evidence
    free = []
    for field in ("summary", "observed_behaviour"):
        for raw, v, pct in numbers_in(a.get(field, "") or ""):
            if not supported(v, pct, all_cands):
                free.append({"field": field, "number": raw})

    # Model-evidence consistency: explained class and scale must match an explanation actually run
    me_problems = []
    if isinstance(me, dict):
        explained = {it["target_class"] for it in items.values() if it["evidence_id"].startswith("SHAP") and "." not in it["evidence_id"]}
        if explained and me.get("explained_class") not in explained:
            me_problems.append(f"explained_class {me.get('explained_class')!r} was never explained (explained: {sorted(explained)})")
        for eid in me.get("supporting_features", []):
            if eid in items and items[eid].get("direction") == "opposes":
                me_problems.append(f"{eid} listed as supporting but opposes")
        for eid in me.get("opposing_features", []):
            if eid in items and items[eid].get("direction") == "supports":
                me_problems.append(f"{eid} listed as opposing but supports")

    # A claim is "unsupported" if a rule other than the softer citation-mismatch rule fails
    for r_ in results:
        r_["unsupported"] = any(p["rule"] != "citation" for p in r_["problems"])
    # Totals for the run
    n = len(results)
    flagged = sum(r["unsupported"] for r in results)
    out = {"run_dir": os.path.basename(run_dir), "claims_checked": n, "claims_unsupported": flagged,
           "auto_unsupported_claim_rate": round(flagged / n, 4) if n else None,
           "claims_with_citation_mismatch": sum(any(p["rule"] == "citation" for p in r["problems"]) for r in results),
           "flags_by_rule": {rule: sum(any(p["rule"] == rule for p in r["problems"]) for r in results)
                             for rule in ("number", "citation", "percentile", "shap_sign", "prediction", "comparison", "uncited")},
           "free_text_numbers_not_in_evidence": free, "model_evidence_problems": me_problems, "claims": results}
    json.dump(out, open(os.path.join(run_dir, "factcheck.json"), "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    return out


if __name__ == "__main__":
    r = factcheck_run(sys.argv[1])
    print(json.dumps({k: v for k, v in r.items() if k != "claims"}, indent=2))
    for c in r["claims"]:
        if c["flagged"]:
            print("FLAG", c["kind"], "|", c["claim"][:120], "|", c["problems"])
