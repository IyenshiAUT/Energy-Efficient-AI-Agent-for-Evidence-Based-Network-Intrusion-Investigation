"""Energy of training the detector, kept apart from the energy of investigations.

    python part4_evaluation/measure_training.py

Refits the `time` detector on the training part, checks that it predicts the same as the saved one, and measures time
and energy. The saved model is not changed. CPU and RAM energy are MODELLED by CodeCarbon (training uses the CPU only).
The cost of the model selection is an ESTIMATE: its recorded seconds times the modelled power during the refits.
"""
import json
import sys
import time
from pathlib import Path

import joblib
import pandas as pd
from codecarbon import OfflineEmissionsTracker

ROOT = Path(__file__).resolve().parents[1]
PART1 = ROOT / "part1_intrusion_detection"
sys.path.insert(0, str(PART1))
import select_model as sel  # noqa: E402
from features import load  # noqa: E402

# How often the detector is trained again
REPEATS = 20
# The chosen setup, its features and the saved model
setup = json.load(open(PART1 / "results/chosen.json"))["time"]
cols = sel.SETS[setup["features"]]
saved = joblib.load(PART1 / "models/time.joblib")["model"]


def wh(e):
    """CPU and memory energy of one measurement, in Wh."""
    return (e.cpu_energy + e.ram_energy) * 1000


tracker = OfflineEmissionsTracker(country_iso_code="IRL", measure_power_secs=1, save_to_file=False,
                                  log_level="critical", allow_multiple_runs=True)
# Measure loading the training data
tracker.start_task("load")
t = time.perf_counter()
train = load("train")
load_s, load_e = time.perf_counter() - t, tracker.stop_task()

# Measure the training
tracker.start_task("fit")
t = time.perf_counter()
for _ in range(REPEATS):                       # one fit is short, so the average of several is measured
    m = sel.fit(train, cols, setup["model"], setup["balance"])
fit_s, fit_e = time.perf_counter() - t, tracker.stop_task()

# Estimate the energy of the model selection from its time and this power
power = wh(fit_e) / (fit_s / 3600)
search = pd.read_csv(PART1 / "results/selection.csv")
out = {"training_flows": len(train), "flows_used_for_fitting": len(sel.cap(train)),
       "refit_agrees_with_saved_model": float((m.predict(train[cols]) == saved.predict(train[cols])).mean()),
       "load_features": {"seconds": round(load_s, 1), "cpu_ram_wh_modelled": round(wh(load_e), 4)},
       "one_fit": {"repeats": REPEATS, "mean_seconds": round(fit_s / REPEATS, 3), "cpu_ram_wh_modelled": round(wh(fit_e) / REPEATS, 5)},
       "model_selection": {"setups": len(search), "seconds": round(search.seconds.sum()),
                           "cpu_ram_wh_estimated": round(power * search.seconds.sum() / 3600, 2)},
       "modelled_power_w_during_fit": round(power, 1)}
json.dump(out, open(ROOT / "part4_evaluation/results/energy/detector_training.json", "w"), indent=2)
print(json.dumps(out, indent=2))
