"""Energy of detector training, reported separately from investigations.

Refits the final Decision Tree exactly as notebook 02 does (training split, same encoding and parameters), checks that
it predicts the same as the saved detector, and measures time and energy. Nothing is saved over the existing model.
CPU and RAM energy are MODELLED by CodeCarbon (training runs on the CPU only). The cost of the 120-fit model search is
ESTIMATED: recorded fit times from model_search.csv times the modelled power during the refits.
"""
import json
import time
from pathlib import Path

import joblib
import pandas as pd
from codecarbon import OfflineEmissionsTracker
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
REPEATS = 20
info = json.load(open(ROOT / "data/processed/features.json"))
card = json.load(open(ROOT / "part1_intrusion_detection/models/model_card.json"))
enc = json.load(open(ROOT / "part1_intrusion_detection/models/encoders.json"))["codes"]
saved = joblib.load(ROOT / "part1_intrusion_detection/models/detector.joblib")
saved = saved["model"] if isinstance(saved, dict) else saved

tracker = OfflineEmissionsTracker(country_iso_code="IRL", measure_power_secs=1, save_to_file=False,
                                  log_level="critical", allow_multiple_runs=True)
tracker.start_task("load")
t = time.perf_counter()
df = pd.read_csv(ROOT / "data/processed/cleaned_dataset.csv")
df = df[df["split"] == "train"]
X = df[info["model_features"]].copy()
for c in info["text_features"]:
    X[c] = df[c].map(enc[c]).fillna(-1).astype(int)
load_s, load_e = time.perf_counter() - t, tracker.stop_task()

times = []
tracker.start_task("fit")
for _ in range(REPEATS):                       # one fit is short, so the average of several is measured
    t = time.perf_counter()
    m = DecisionTreeClassifier(**card["parameters"]).fit(X, df["attack_category"])
    times.append(time.perf_counter() - t)
fit_e = tracker.stop_task()
same = float((m.predict(X) == saved.predict(X)).mean())

wh = lambda e: (e.cpu_energy + e.ram_energy) * 1000
power_w = wh(fit_e) / (sum(times) / 3600)
search = pd.read_csv(ROOT / "part1_intrusion_detection/results/model_search.csv")
search_s = float(search["train_s"].sum() * 4)  # mean fit time per fold x 4 folds
out = {"rows": len(X), "refit_agrees_with_saved_model": same,
       "load_and_encode": {"seconds": round(load_s, 1), "cpu_ram_wh_modelled": round(wh(load_e), 4)},
       "final_fit": {"repeats": REPEATS, "mean_seconds": round(sum(times) / REPEATS, 2),
                     "cpu_ram_wh_modelled": round(wh(fit_e) / REPEATS, 5)},
       "model_search_120_fits": {"fit_seconds": round(search_s, 1), "cpu_ram_wh_estimated": round(power_w * search_s / 3600, 2)},
       "modelled_power_w_during_fit": round(power_w, 1)}
json.dump(out, open(ROOT / "part4_evaluation/results/energy/detector_training.json", "w"), indent=2)
print(json.dumps(out, indent=2))
