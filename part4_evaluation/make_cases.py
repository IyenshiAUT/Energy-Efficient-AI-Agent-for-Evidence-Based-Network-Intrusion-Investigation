"""Pick the held-out test cases for the agent evaluation (fixed seed, written once).

Stratified sample: 6 benign + 3 of every attack subtype (so rare classes such as
ICMP flood are present), plus up to 4 records the detector got wrong, so we can
see whether the agent notices detector errors. Labels are used only to choose
cases; the agent never sees them. rec-e419e3 was used in an early smoke test and
is excluded.
"""
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AG = ROOT / "data/processed/agent"
SEED = 2026
lab = pd.read_csv(AG / "labels.csv")
pred = pd.read_csv(AG / "predictions.csv")
df = lab.merge(pred[["record_id", "predicted_class"]], on="record_id")
df = df[df.record_id != "rec-e419e3"]

picks = []
for sub, g in df.groupby("attack_type"):
    n = 6 if sub == "benign" else 3
    picks.append(g.sample(min(n, len(g)), random_state=SEED).assign(slice="stratified"))
chosen = pd.concat(picks)
wrong = df[(df.predicted_class != df.attack_category) & ~df.record_id.isin(chosen.record_id)]
chosen = pd.concat([chosen, wrong.sample(min(4, len(wrong)), random_state=SEED).assign(slice="detector_error")])
chosen = chosen.sample(frac=1, random_state=SEED)  # run order not grouped by class

out = Path(__file__).parent
chosen.to_csv(out / "cases_with_labels.csv", index=False)
(out / "cases.txt").write_text("\n".join(chosen.record_id) + "\n")
print(chosen.groupby(["slice", "attack_type"]).size().to_string())
print(len(chosen), "cases")
