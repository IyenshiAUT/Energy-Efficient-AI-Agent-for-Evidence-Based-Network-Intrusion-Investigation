"""Claim-level verdicts of the manual audit (test_baseline). Each verdict was assigned by reading the claim next to
the evidence it cites (audit_view.py). Running this writes claims.csv and prints the totals.

Unit: one key_finding or security_interpretation item.
  S supported    the cited evidence backs the whole claim (numbers, direction, meaning)
  P partial      part of the claim is backed, or the passage is related but does not establish it
  U unsupported  the cited evidence is off-topic or contradicts the claim
KF = key finding, SI = security interpretation, numbered in report order. Claims not listed under P or U are S.
"""
import csv
import glob
import json
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = {   # record: (group, {claim: (verdict, reason)})
 "rec-2369e6": ("benign", {
    "KF2": ("P", "Zeek text backs 'originator sent a RST after establishment' but lists RSTO as aborted, not as a normal termination (that is SF)"),
    "SI1": ("U", "calls RSTO 'a normal part of TCP termination'; the cited text distinguishes it from normal termination")}),
 "rec-f0bc8f": ("benign", {
    "SI2": ("P", "cites SYN-flood passages only; other DoS types such as slow HTTP on port 80 are not ruled out")}),
 "rec-de3dbd": ("attack", {
    "SI1": ("P", "passages describe half-open connections, but the observed state REJ means the server refused the connection, so none was left half-open")}),
 "rec-99c1ad": ("attack", {
    "KF6": ("U", "cited passage is about 802.11 Wi-Fi probe requests, not port scanning"),
    "SI1": ("U", "same off-topic Wi-Fi passage")}),
 "rec-f54a5e": ("attack", {}),
 "rec-f1f481": ("difficult: missed ICMP flood", {
    "KF3": ("P", "SHAP values are right, but that says nothing about whether the behaviour fits a probe"),
    "KF4": ("U", "1.1 million packets in one flow is called 'not typical of DoS'; nothing cited says so and it is what a flood looks like"),
    "SI1": ("P", "one of two passages describes a scan type; the other is about password guessing"),
    "SI2": ("U", "claim about normal connections cites a password-guessing passage and the SHAP paper"),
    "SI3": ("U", "claim about flooding cites a password-guessing passage and out-of-band management advice")}),
 "rec-5ad900": ("difficult: false alarm", {
    "KF4": ("U", "Wi-Fi probe-request passage cited for port scanning"),
    "SI1": ("U", "same off-topic Wi-Fi passage")}),
 "rec-69819f": ("difficult: wrong class", {}),
 "rec-5791ab": ("difficult: abstained, detector right", {
    "SI1": ("P", "half-open mechanism does not match the observed REJ state"),
    "SI2": ("P", "SYN scan is plausible, but the passages cover NULL/FIN/Xmas and Window scans")}),
 "rec-eeab18": ("difficult: abstained, detector wrong", {
    "KF5": ("P", "'does not align with probe' is asserted; the general scan passages do not show why")}),
}

rows = []
for rid, (group, verdicts) in CASES.items():
    d = glob.glob(os.path.join(ROOT, "part2_agent/runs/test_baseline", f"inv-{rid}-*"))[0]
    a = json.load(open(os.path.join(d, "assessment.json"), encoding="utf-8"))
    claims = {f"KF{i}": (f["finding"], f["evidence_ids"]) for i, f in enumerate(a["key_findings"], 1)}
    claims |= {f"SI{i}": (s["claim"], s["evidence_ids"]) for i, s in enumerate(a["security_interpretation"], 1)}
    assert set(verdicts) <= set(claims), rid
    for k, (text, ids) in claims.items():
        v, why = verdicts.get(k, ("S", ""))
        rows.append({"record_id": rid, "group": group, "claim_no": k, "verdict": v, "reason": why,
                     "evidence_ids": " ".join(ids), "claim": text})
with open(os.path.join(os.path.dirname(__file__), "claims.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)


def line(name, rs):
    n = len(rs)
    c = {v: sum(r["verdict"] == v for r in rs) for v in "SPU"}
    print(f"{name:42s} n={n:3d}  S={c['S']:3d}  P={c['P']:2d}  U={c['U']:2d}  unsupported={c['U']/n:.1%}  partial={c['P']/n:.1%}")


line("all claims", rows)
kb = [r for r in rows if "KB" in r["evidence_ids"]]
line("claims citing a retrieved passage", kb)
line("claims citing only tool measurements", [r for r in rows if r not in kb])
for rid in CASES:
    line(rid, [r for r in rows if r["record_id"] == rid])
