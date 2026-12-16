"""Claim-level verdicts of the manual audit (run time_r1). Each verdict was drafted by reading the claim next to the
evidence it cites (audit_view.py). Running this writes claims.csv and prints the totals.

    python part4_evaluation/audit/build_audit.py

Unit: one key finding (KF) or security interpretation (SI), numbered in report order.
  S supported    the cited evidence backs the whole claim (numbers, direction, meaning)
  P partial      part of the claim is backed, or the passage is related but does not establish it
  U unsupported  the cited evidence is off-topic or contradicts the claim
Claims not listed under P or U are S.
"""
import csv
import glob
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES = {   # record: (group, {claim: (verdict, reason)})
    "rec-bb328b": ("benign, correct", {
        "KF4": ("P", "the value is right, but the tool says 'high for benign traffic', not 'typical'"),
        "KF6": ("P", "the values are right, but the tool says 'high for benign traffic', not 'typical'"),
        "SI1": ("U", "the passages describe TCP flag scans; this flow is UDP, and they do not show that scanning is absent")}),
    "rec-1b10bc": ("benign, correct", {
        "KF1": ("P", "none of the three cited values is in the typical range: one is low, two are high for benign traffic"),
        "KF4": ("U", "the passages explain how to build a custom Nmap scan; they say nothing about benign traffic"),
        "SI1": ("U", "same off-topic Nmap passages")}),
    "rec-cc4e38": ("attack, correct", {
        "SI1": ("P", "the passage is about logging in over SSH with valid accounts; it does not describe password guessing"),
        "SI2": ("P", "the passage is about SSH but does not mention port 22")}),
    "rec-7906dc": ("attack, correct", {
        "KF5": ("P", "the value and SHAP sign are right, but UDP has no connection to close, so the explanation means nothing here")}),
    "rec-27aff6": ("attack, correct", {
        "SI1": ("P", "the passages describe Null, FIN and Xmas scans; this flow has a SYN, so it is another scan type")}),
    "rec-7ead25": ("difficult: missed attack", {
        "SI2": ("P", "correct as a definition, but this flow is one unanswered UDP packet; no tool reported the state SF")}),
    "rec-b36a3d": ("difficult: undecided, detector right", {
        "KF3": ("P", "packet counts are typical, but 'accepted' is not: only 43.5% of benign flows have it"),
        "KF5": ("P", "the mechanism is right, but 54,191 attempts on one port in 60 s do fit a flood, so the conclusion does not follow")}),
    "rec-785002": ("difficult: undecided, detector wrong", {
        "KF5": ("P", "true for dst_rst, but attempts_60s opposes the class dos (-0.0849)"),
        "KF6": ("U", "the passage describes SYN and ACK floods; it does not mention RST packets"),
        "SI1": ("U", "same passage, no RST packets in it")}),
}

# Read the claims of each case and add the verdicts
rows = []
for rid, (group, verdicts) in CASES.items():
    d = glob.glob(str(ROOT / "part2_agent/runs/time_r1" / f"inv-{rid}-*"))[0]
    a = json.load(open(Path(d) / "assessment.json", encoding="utf-8"))
    claims = {f"KF{i}": (f["finding"], f["evidence_ids"]) for i, f in enumerate(a["key_findings"], 1)}
    claims |= {f"SI{i}": (s["claim"], s["evidence_ids"]) for i, s in enumerate(a["security_interpretation"], 1)}
    assert set(verdicts) <= set(claims), rid
    for k, (text, ids) in claims.items():
        v, why = verdicts.get(k, ("S", ""))
        rows.append({"record_id": rid, "group": group, "claim_no": k, "verdict": v, "reason": why,
                     "evidence_ids": " ".join(ids), "claim": text})
# Save the table
with open(HERE / "claims.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)


def line(name, rs):
    """Print the totals for one group of claims."""
    n, c = len(rs), {v: sum(r["verdict"] == v for r in rs) for v in "SPU"}
    print(f"{name:40s} n={n:3d}  S={c['S']:3d}  P={c['P']:2d}  U={c['U']:2d}  unsupported={c['U'] / n:.1%}  partial={c['P'] / n:.1%}")


line("all claims", rows)
kb = [r for r in rows if "KB" in r["evidence_ids"]]
line("claims citing a retrieved passage", kb)
line("claims citing only tool measurements", [r for r in rows if r not in kb])
for rid in CASES:
    line(rid, [r for r in rows if r["record_id"] == rid])
