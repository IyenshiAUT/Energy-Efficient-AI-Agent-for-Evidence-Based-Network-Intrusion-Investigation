"""Build part1_intrusion_detection/02_detector_training.ipynb (cells only, no outputs).

Run:  python scripts/build_02_detector_training.py  then  cd part1_intrusion_detection && python scripts/run_notebook.py 02_detector_training.ipynb
"""
import os
import nbformat as nbf

cells = []
def md(s): cells.append(nbf.v4.new_markdown_cell(s.strip()))
def code(s): cells.append(nbf.v4.new_code_cell(s.strip("\n")))

# ---------------------------------------------------------------------------
md("""
# 02 · Intrusion Detector Training and Evaluation

**Part 1.2 of the exercise.** Train one lightweight detector that classifies a network flow as **benign, dos, probe or bruteforce**. The agent will call this model through its *run intrusion detector* tool.

| Item | Details |
|---|---|
| Input | `data/processed/cleaned_dataset.csv` and `features.json` from `01_data_preparation` (de-duplicated, background flows removed) |
| Split | Session-grouped 60 / 20 / 20 split from notebook 01 (no session group appears in two parts) |
| Outputs | Trained model, category encoders, benign reference statistics, test metrics |

#### Evaluation protocol
1. **Model selection and tuning** use only the training and validation splits (80% of the data), with **grouped 4-fold cross-validation**: every fold keeps whole session groups together. Notebook 01 showed that one validation split is not enough, because its score moves by up to 0.04 depending on which large groups it receives.
2. Every candidate model gets the **same tuning budget**, and class balancing is one of the tuned settings, so the comparison is fair.
3. Models and settings are selected by **mean macro F1** over the folds, not by test scores.
4. The chosen configuration is retrained on the **training split only**. The validation split gives a check on unseen sessions, and the **test** split gives the final metrics. It was scored **twice** during development: 0.907 macro F1 when this configuration was trained on train + validation, then 0.979 after the change to the training split only (see Section 6).
5. Everything learned from data for the final detector (category codes, benign reference values, model) is fitted on the **training split only**, as the brief requires. During cross-validation the codes are learned from each fold's training rows.

**Temporal leakage:** the dataset has no timestamps, so a time-based split is not possible. This is stated as a limitation.
""")

code("""
# Core libraries
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import os
import json
import time
import pickle
import platform
import warnings
from datetime import datetime, timezone

# Models and metrics
import sklearn
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.model_selection import StratifiedGroupKFold, ParameterSampler
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             classification_report, confusion_matrix)

warnings.filterwarnings("ignore", category=RuntimeWarning, module="threadpoolctl")
warnings.filterwarnings("ignore", message="IProgress not found")    # SHAP progress-bar notice
import shap

# Output folders
MODEL_DIR = "models/"
RESULTS = "results/"
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(RESULTS, exist_ok=True)

SEED = 42
""")

# ---------------------------------------------------------------------------
md("## 1. Load the prepared data")

code("""
df = pd.read_csv("../data/processed/cleaned_dataset.csv")

with open("../data/processed/features.json") as f:
    info = json.load(f)

features = info["model_features"]       # 25 model inputs
text_features = info["text_features"]   # service, conn_state, history
classes = info["classes"]               # benign, dos, probe, bruteforce

print(df.shape)
print(len(features), "features:", features)
""")

code("""
# Rows per class in each part of the split
counts = pd.crosstab(df["attack_category"], df["split"]).loc[classes, ["train", "val", "test"]]
counts.loc["total"] = counts.sum()
counts
""")

# ---------------------------------------------------------------------------
md("""
## 2. Encode the text features

Tree models need numbers, so `service`, `conn_state` and `history` are turned into integer codes.
- The codes are always learned from the rows the model is **trained on** (in cross-validation: the training folds only).
- `history` has hundreds of rare values, so only its 20 most common values get their own code.
- Values never seen in training (or rare `history` values) get the code **-1** ("other").

Tree models split on thresholds and are not affected by feature scale, so no scaling is needed.
""")

code("""
TOP_K = {"service": None, "conn_state": None, "history": 20}    # None = keep every value seen in training

def fit_encoders(d):
    \"\"\"Learn integer codes for the text features from the given (training) rows.\"\"\"
    enc = {}
    for c in text_features:
        values = d[c].value_counts().index
        if TOP_K[c] is not None:
            values = values[:TOP_K[c]]
        enc[c] = {v: i for i, v in enumerate(values)}
    return enc

def encode(d, enc):
    \"\"\"Return the model inputs for a data frame, using the given codes.\"\"\"
    X = d[features].copy()
    for c in text_features:
        X[c] = d[c].map(enc[c]).fillna(-1).astype(int)    # unseen or rare -> -1
    return X

# Development data (train + validation) for model selection; test is set aside
dev = df[df["split"] != "test"].reset_index(drop=True)
test = df[df["split"] == "test"].reset_index(drop=True)
y_dev = dev["attack_category"]
print("Development rows:", len(dev), "| test rows:", len(test))
""")

# ---------------------------------------------------------------------------
md("""
## 3. Cross-validation folds

The development data is divided into 4 folds with `StratifiedGroupKFold` on the same session groups as notebook 01. Each fold is used once for scoring while the other three are used for training. Because DoS has only a few dozen session groups, the folds do not get identical sub-type mixes; averaging over 4 folds makes the comparison much less dependent on one lucky or unlucky split.
""")

code("""
cv = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED)
folds = list(cv.split(dev, y_dev, dev["group_id"]))

# Check: no session group in two folds, and the class mix of each scoring fold
fold_of = np.empty(len(dev), dtype=int)
for i, (_, va) in enumerate(folds):
    fold_of[va] = i
print("Groups in more than one fold:", dev.assign(fold=fold_of).groupby("group_id")["fold"].nunique().gt(1).sum())

fold_mix = pd.crosstab(dev["attack_category"], fold_of).loc[classes]
fold_mix.columns = [f"fold {i}" for i in fold_mix.columns]
fold_mix
""")

code("""
# Sub-type mix of each scoring fold (share of the fold)
pd.crosstab(dev["attack_type"], fold_of, normalize="columns").round(3).rename(columns=lambda i: f"fold {i}")
""")

# ---------------------------------------------------------------------------
md("""
## 4. Model selection and tuning with one fair search

#### Candidate models
Three lightweight tree-based models are compared. Tree models suit this data: the features are skewed counts and category codes, and they need no scaling. All three are supported by SHAP's exact `TreeExplainer`, which the agent's *explain prediction* tool needs.

| Model | Why it is a candidate | Settings searched |
|---|---|---|
| Decision Tree | Smallest and simplest; a lower bound | depth, minimum leaf size |
| Random Forest | Robust, few settings to tune | depth, minimum leaf size, features per split (100 trees) |
| Histogram Gradient Boosting (HGB) | Often the most accurate tree model on tabular data, and very compact | learning rate, leaves per tree, minimum leaf size, L2 penalty (early stopping, up to 300 rounds) |

#### Same budget for every model
For each model, **5 settings are drawn at random** from its search space. Each setting is then tried **with and without balanced class weights** (`class_weight="balanced"`: every class gets equal total weight). That gives 10 configurations per model, 30 in total, each scored on all 4 folds. Trying every setting both ways means the effect of balancing is measured on equal terms instead of being decided once with default settings.

Oversampling methods such as SMOTE are **not** used: they create synthetic flows by blending real ones, which gives meaningless values for ports, connection states and 0/1 flags, and the agent could not cite a synthetic flow as evidence.

#### Selection rule
1. Rank configurations by **mean macro F1** over the 4 folds.
2. Keep every configuration within **one standard error** of the best one (the folds cannot tell them apart).
3. Among those, choose the **smallest model**, because the project is about energy-efficient investigation.
""")

code("""
N_SETTINGS = 5

search_space = {
    "Decision Tree": (
        lambda **p: DecisionTreeClassifier(random_state=SEED, **p),
        {"max_depth": [8, 12, 16, 24, None], "min_samples_leaf": [1, 5, 20, 100]}),
    "Random Forest": (
        lambda **p: RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=SEED, **p),
        {"max_depth": [12, 20, None], "min_samples_leaf": [1, 2, 10, 50], "max_features": ["sqrt", 0.5]}),
    "HGB": (
        lambda **p: HistGradientBoostingClassifier(max_iter=300, early_stopping=True, validation_fraction=0.1,
                                                   random_state=SEED, **p),
        {"learning_rate": [0.05, 0.1, 0.2], "max_leaf_nodes": [15, 31, 63],
         "min_samples_leaf": [20, 100], "l2_regularization": [0.0, 1.0]}),
}

configs = []
for name, (make, space) in search_space.items():
    for params in ParameterSampler(space, n_iter=N_SETTINGS, random_state=SEED):
        for weights in [None, "balanced"]:
            configs.append({"model": name, "params": params, "class_weight": weights})
print(len(configs), "configurations x", len(folds), "folds =", len(configs) * len(folds), "fits")
""")

code("""
def model_size_mb(model):
    \"\"\"Size of the model when saved to disk, in MB.\"\"\"
    return len(pickle.dumps(model)) / 1e6

# Encode each fold once (codes learned from that fold's training rows only)
fold_data = []
for tr, va in folds:
    enc = fit_encoders(dev.iloc[tr])
    fold_data.append((encode(dev.iloc[tr], enc), y_dev.iloc[tr], encode(dev.iloc[va], enc), y_dev.iloc[va]))

rows = []
start = time.perf_counter()
for i, cfg in enumerate(configs):
    make = search_space[cfg["model"]][0]
    scores, per_class, secs, sizes = [], [], [], []
    for X_tr, y_tr, X_va, y_va in fold_data:
        m = make(class_weight=cfg["class_weight"], **cfg["params"])
        t = time.perf_counter()
        m.fit(X_tr, y_tr)
        secs.append(time.perf_counter() - t)
        pred = m.predict(X_va)
        scores.append(f1_score(y_va, pred, average="macro"))
        per_class.append(f1_score(y_va, pred, average=None, labels=classes))
        sizes.append(model_size_mb(m))
    rows.append({"model": cfg["model"], "class_weight": cfg["class_weight"] or "none",
                 "params": json.dumps(cfg["params"]),
                 "macro_f1": np.mean(scores), "std": np.std(scores), "min_fold": np.min(scores),
                 **{f"f1_{k}": v for k, v in zip(classes, np.mean(per_class, axis=0))},
                 "train_s": np.mean(secs), "size_mb": np.mean(sizes)})
    print(f"{i + 1:2d}/{len(configs)}  {cfg['model']:<14} {cfg['class_weight'] or 'none':<9} "
          f"macro F1 {np.mean(scores):.3f} ± {np.std(scores):.3f}")
print(f"Search time: {(time.perf_counter() - start) / 60:.1f} min")

search = pd.DataFrame(rows).sort_values("macro_f1", ascending=False).reset_index(drop=True)
search.round(3)
""")

code("""
# Best configuration of each model, with and without balanced class weights
best_each = search.loc[search.groupby(["model", "class_weight"])["macro_f1"].idxmax()]
best_each.set_index(["model", "class_weight"])[["macro_f1", "std", "min_fold"] + [f"f1_{c}" for c in classes]
                                              + ["train_s", "size_mb"]].round(3)
""")

code("""
# Does balancing help? Paired comparison: same setting, with and without balanced weights
paired = search.pivot_table(index=["model", "params"], columns="class_weight", values="macro_f1")
paired["gain_from_balanced"] = paired["balanced"] - paired["none"]
paired.round(3).sort_values("gain_from_balanced")
""")

code("""
# Spread of fold scores for every configuration, by model and class weights
plt.figure(figsize=(9, 4))
sns.stripplot(data=search, x="model", y="macro_f1", hue="class_weight", dodge=True, size=7)
plt.title("Mean Macro F1 over 4 Grouped Folds (each point = one configuration)")
plt.ylabel("Macro F1")
plt.xlabel("")
plt.savefig(RESULTS + "model_search.png", bbox_inches="tight")
plt.show()
""")

code("""
# Selection rule: within one standard error of the best, take the smallest model
best = search.iloc[0]
threshold = best["macro_f1"] - best["std"] / np.sqrt(len(folds))
close = search[search["macro_f1"] >= threshold]
chosen = close.sort_values("size_mb").iloc[0]

print(f"Best: {best['model']} ({best['class_weight']}) {best['params']}  macro F1 {best['macro_f1']:.4f} ± {best['std']:.4f}")
print(f"Threshold (best - 1 SE): {threshold:.4f}  ->  {len(close)} configurations qualify")
print(f"Chosen: {chosen['model']} ({chosen['class_weight']}) {chosen['params']}")
print(f"        macro F1 {chosen['macro_f1']:.4f}, size {chosen['size_mb']:.2f} MB")
close[["model", "class_weight", "params", "macro_f1", "std", "size_mb"]].round(4)
""")

md("""
**Observation:**
- **The fold-to-fold spread is large** (standard deviation about 0.06–0.12 for every configuration; the weakest fold scores about 0.74). The folds differ in sub-type mix: fold 3 has no SYN flood but 30% Slowloris, folds 0–1 are 43–48% SYN flood. With only 47 DoS session groups, this spread is part of the problem, not noise to be tuned away.
- **The Decision Tree is the best model family** (best 0.903), ahead of HGB (0.887) and Random Forest (0.839). After label cleaning the classes are separated by a few clear rules (service, port, whether the server replied), and the deeper ensembles fit the training sessions too closely.
- **HGB is the most stable** (std 0.061, weakest fold 0.838), but its mean is lower and it is ten times larger than the tree.
- **Balanced class weights do not help.** In the paired comparison they lowered macro F1 by 0.017–0.029 in 6 of 15 settings and changed it by less than 0.01 in 8. They clearly helped only once, for an HGB setting whose unweighted run was unstable (0.672). This confirms the first version's finding, now on a fair basis.
- 11 configurations are within one standard error of the best, so the folds cannot separate them. The rule picks the smallest: **Decision Tree, depth 8, minimum 5 flows per leaf, balanced weights** (0.897 ± 0.101, 0.015 MB). The unweighted version of the same tree scores 0.900; the difference is far below the fold spread.
""")

# ---------------------------------------------------------------------------
md("""
## 5. Train the final model

The chosen configuration is retrained on the **training split only** (60% of the data), with category codes learned from the same rows, so that all preprocessing and the benign reference come from training data, as the brief requires. Cross-validation used train + validation only to *choose* the configuration. The validation split is then scored as a check on unseen sessions. The test split is not used in this step.
""")

code("""
train = df[df["split"] == "train"].reset_index(drop=True)
val = df[df["split"] == "val"].reset_index(drop=True)

encoders = fit_encoders(train)
X_train, y_train = encode(train, encoders), train["attack_category"]
X_val, y_val = encode(val, encoders), val["attack_category"]
X_test, y_test = encode(test, encoders), test["attack_category"]

best_params = json.loads(chosen["params"])
class_weight = None if chosen["class_weight"] == "none" else chosen["class_weight"]
model = search_space[chosen["model"]][0](class_weight=class_weight, **best_params)

t = time.perf_counter()
model.fit(X_train, y_train)
train_seconds = time.perf_counter() - t

print(f"Model:         {type(model).__name__}  class_weight={class_weight}  {best_params}")
print(f"Training time: {train_seconds:.1f} s")
if hasattr(model, "n_iter_"):
    print(f"Rounds used:   {model.n_iter_} (x {len(model.classes_)} classes)")
print(f"Model size:    {model_size_mb(model):.2f} MB")
print({c: len(m) for c, m in encoders.items()})
""")

code("""
# Check on the validation split (unseen session groups; not used to fit anything in the final model)
val_pred = model.predict(X_val)
print("Validation macro F1:", round(f1_score(y_val, val_pred, average="macro"), 4))
dict(zip(classes, f1_score(y_val, val_pred, average=None, labels=classes).round(3)))
""")

# ---------------------------------------------------------------------------
md("""
## 5b. Validation errors by attack sub-type

Which kinds of traffic does the final model confuse? The question is answered here on the **validation split**, so that the weaknesses passed on to the agent in Part 2 do not have to rely on test results.
""")

code("""
# Predicted class for every sub-type (validation split)
val_errors = pd.crosstab(val["attack_type"], val_pred).reindex(columns=classes, fill_value=0)
true_class = val.groupby("attack_type")["attack_category"].first()
flows = val_errors.sum(axis=1)
correct = pd.Series({t: val_errors.loc[t, true_class[t]] for t in val_errors.index})
wrong = val_errors.apply(lambda r: r.drop(true_class[r.name]), axis=1).reindex(columns=classes)

val_errors.insert(0, "true_class", true_class)
val_errors["recall"] = (correct / flows).round(3)
val_errors["most_common_error"] = wrong.idxmax(axis=1).where(correct < flows, "-")
val_errors.to_csv(RESULTS + "validation_errors_by_subtype.csv")
val_errors.sort_values("recall")
""")

md("""
**Observation:**
- **Slowloris** is the weakest large sub-type (recall 0.888): 110 of 1,908 flows are predicted as benign and 101 as BruteForce.
- **OS fingerprinting** (recall 0.972) is confused with DoS (239 of 11,575 flows) more often than with benign (85).
- **Benign** flows that are flagged are mostly called Probe (359 of 394).
- ICMP flood has only 3 flows here, so its recall says little.
- **Link to the agent:** the Part 2 prompt says that Slowloris is sometimes predicted as BruteForce and OS fingerprinting as benign. Both errors occur here, but the prompt names neither Slowloris as benign nor OS fingerprinting as DoS, which are the more frequent errors on validation. The two errors it names are the most common ones in the **test** table (Section 6). This table was added after the agent had been evaluated; the prompt was not changed.
""")

# ---------------------------------------------------------------------------
md("""
## 6. Test-set evaluation

This is the second time this configuration was scored on the test split. The first run, trained on train + validation, scored 0.907 macro F1. The final training data was therefore fixed after one test score had been seen, so 0.979 is not a fully untouched estimate.
""")

code("""
pred = model.predict(X_test)

metrics = {
    "accuracy": accuracy_score(y_test, pred),
    "precision_macro": precision_score(y_test, pred, average="macro"),
    "recall_macro": recall_score(y_test, pred, average="macro"),
    "f1_macro": f1_score(y_test, pred, average="macro"),
    "f1_weighted": f1_score(y_test, pred, average="weighted"),
    # False-positive rate: share of benign flows flagged as any attack
    "false_positive_rate": float(((y_test == "benign") & (pred != "benign")).sum() / (y_test == "benign").sum()),
    # False-negative rate: share of attack flows let through as benign
    "false_negative_rate": float(((y_test != "benign") & (pred == "benign")).sum() / (y_test != "benign").sum()),
}
pd.Series(metrics).round(4).to_frame("test")
""")

code("""
# Precision, recall and F1 for each class
report = pd.DataFrame(classification_report(y_test, pred, labels=classes, output_dict=True)).T
report.loc[classes, ["precision", "recall", "f1-score", "support"]].round(3)
""")

code("""
# 12. CONFUSION MATRIX (counts and share of each true class)
cm = confusion_matrix(y_test, pred, labels=classes)
cm_share = cm / cm.sum(axis=1, keepdims=True)

fig, axes = plt.subplots(1, 2, figsize=(14, 5))
sns.heatmap(cm, annot=True, fmt=",d", cmap="Blues", xticklabels=classes, yticklabels=classes, cbar=False, ax=axes[0])
axes[0].set_title("Confusion Matrix (counts)")
sns.heatmap(cm_share, annot=True, fmt=".1%", cmap="Blues", xticklabels=classes, yticklabels=classes,
            vmin=0, vmax=1, cbar=False, ax=axes[1])
axes[1].set_title("Confusion Matrix (share of each true class)")
for ax in axes:
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
plt.tight_layout()
plt.savefig(RESULTS + "confusion_matrix.png", bbox_inches="tight")
plt.show()
""")

code("""
# Recall per attack sub-type: which kinds of attack are missed?
sub_eval = pd.DataFrame({"attack_type": test["attack_type"], "true": y_test, "pred": pred})
by_type = sub_eval.groupby("attack_type").apply(lambda g: pd.Series({
    "class": g["true"].iloc[0],
    "flows": len(g),
    "recall": (g["true"] == g["pred"]).mean(),
    "most_common_error": g.loc[g["true"] != g["pred"], "pred"].mode().iloc[0] if (g["true"] != g["pred"]).any() else "-",
}), include_groups=False)
by_type.sort_values("recall").round(3)
""")

md("""
**Observation:**
- **Test macro F1 is 0.979 and accuracy 0.991**, close to the validation check (0.982). Every class scores above 0.95 F1.
- **False-positive rate 2.15%:** 376 of 17,473 benign flows are flagged as an attack, mostly as Probe. **False-negative rate 0.29%:** very few attack flows are let through as benign.
- SYN, TCP-ACK, UDP flood and FTP brute force are detected almost perfectly (99.9–100%). The weakest sub-types are Slowloris (89.5%, errors go to BruteForce) and OS fingerprinting (96.4%, errors go to benign).
- **The result is sensitive to the training data.** The cross-validation estimate is lower (0.897 ± 0.101), and an earlier run of this notebook that trained the same configuration on train + validation scored 0.907 on this same test set. The whole difference came from one UDP-flood recording (15,518 flows, port 22, 63 packets per flow): that tree predicted all of them as Probe, while this one detects 99.9%. A depth-8 tree draws different boundaries when a few recordings are added or removed. The switch to training on the training split only was made to follow the brief ("training data only"), not because of that test score.
- **What to report:** 0.979 is the official test result, with the cross-validation mean (0.897) as the more conservative estimate of performance on unseen recordings.
""")

# ---------------------------------------------------------------------------
md("""
## 6b. Comparison with the first version (before label cleaning)

The first version of this notebook trained on the data **before** the background flows were removed (notebook 01, Section 6.5), and chose the model on a single validation split. Its files are kept in `results/v1_uncleaned/`.

The two test sets are **not identical**: the old one still contained background flows labelled as attacks, which no flow-level model can classify correctly. The comparison therefore shows the combined effect of cleaner labels and fairer model selection, not a like-for-like gain.
""")

code("""
with open(RESULTS + "v1_uncleaned/model_card.json") as f:
    v1 = json.load(f)

v1_test_rows = int(pd.read_csv(RESULTS + "v1_uncleaned/confusion_matrix.csv", index_col=0).to_numpy().sum())
v2_per_class = report.loc[classes, "f1-score"]
compare = pd.DataFrame({
    "v1: uncleaned labels, single validation split": {
        "model": v1["algorithm"], "test rows": v1_test_rows,
        "accuracy": v1["test_metrics"]["accuracy"], "macro F1": v1["test_metrics"]["f1_macro"],
        **{f"F1 {c}": v1["test_per_class"][c]["f1-score"] for c in classes}},
    "v2: cleaned labels, grouped 4-fold CV": {
        "model": type(model).__name__, "test rows": len(test),
        "accuracy": metrics["accuracy"], "macro F1": metrics["f1_macro"],
        **{f"F1 {c}": v2_per_class[c] for c in classes}},
})
compare
""")

md("""
**Observation:**
- Macro F1 rises from 0.642 to 0.979, and every class improves (BruteForce 0.68 → 0.95, benign 0.77 → 0.98, DoS 0.57 → 1.00).
- **Most of the gain comes from the label cleaning, not from the model choice.** The old test set still contained background flows labelled as attacks (16.5% of all unique flows were removed as background in notebook 01), which no flow-level model can classify correctly, and the old training set taught the model that DNS and TLS traffic can be BruteForce.
- The model also became much smaller (0.41 MB HGB → 0.02 MB tree).
- The two scores are not directly comparable, because the test sets differ. Both are reported in the write-up, with the cleaning stated as a deliberate choice.
""")

# ---------------------------------------------------------------------------
md("""
## 7. Efficiency of the detector

The agent calls the detector once per investigation, so the time for a **single** prediction matters more than batch speed.
""")

code("""
def single_prediction_ms(model, X, repeats=200):
    \"\"\"Median time to score one flow, as the agent's detector tool does.\"\"\"
    if "n_jobs" in model.get_params():
        model.set_params(n_jobs=1)                 # one flow: parallel threads only add overhead
    one = X.iloc[[0]]
    model.predict_proba(one)                       # warm-up call
    times = []
    for _ in range(repeats):
        t = time.perf_counter()
        model.predict_proba(one)
        times.append(time.perf_counter() - t)
    return np.median(times) * 1000

t = time.perf_counter()
model.predict(X_test)
batch_s = time.perf_counter() - t

efficiency = {
    "train_seconds": round(train_seconds, 1),
    "model_size_mb": round(model_size_mb(model), 2),
    "single_prediction_ms_median": round(single_prediction_ms(model, X_test), 2),
    "batch_microseconds_per_flow": round(batch_s / len(X_test) * 1e6, 2),
}
pd.Series(efficiency).to_frame("value")
""")

# ---------------------------------------------------------------------------
md("""
## 8. Which features does the model use?

SHAP (`TreeExplainer`) gives each feature's contribution to a single prediction. It is computed here for 400 test flows (100 per class); the agent's *explain prediction* tool uses the same method for one flow at a time. For gradient boosting, contributions are in the model's raw score (log-odds) for each class; for a single tree or a forest they are in predicted probability.
""")

code("""
shap_sample = X_test.groupby(y_test).sample(n=100, random_state=SEED)
explainer = shap.TreeExplainer(model)
sv = explainer.shap_values(shap_sample)            # shape: flows x features x classes

# Sanity check: base value + SHAP contributions must equal the model's raw score
raw = model.decision_function(shap_sample) if hasattr(model, "decision_function") else model.predict_proba(shap_sample)
print("Largest difference between SHAP sum and raw score:", float(np.abs(sv.sum(axis=1) + explainer.expected_value - raw).max()))

# Mean |SHAP| per feature for each class
mean_abs = pd.DataFrame(np.abs(sv).mean(axis=0), index=features, columns=model.classes_)[classes]
mean_abs["overall"] = mean_abs.mean(axis=1)
mean_abs.sort_values("overall", ascending=False).round(3)
""")

code("""
# 13. GLOBAL FEATURE IMPORTANCE (mean |SHAP| over all classes)
plt.figure(figsize=(7,7))
mean_abs["overall"].sort_values().plot(kind="barh")
plt.title("Feature Importance (mean |SHAP|, 400 test flows)")
plt.xlabel("Mean |SHAP value|")
plt.savefig(RESULTS + "feature_importance.png", bbox_inches="tight")
plt.show()
""")

md("""
**Observation:**
- SHAP contributions add up exactly to the model's predicted probabilities (difference about 1e-12), so the explanations are faithful to the model. For this tree the output scale is **probability**, not log-odds.
- The tree relies mainly on `dst_port` and `hist_resp_data` (did the server send data?), followed by `is_GET_mthd`, `service`, `src_bytes`, `conn_state` and the packet and byte counts. Eight features are never used.
- **`dst_port` is the strongest feature and a shortcut risk.** Every SYN and TCP-ACK flood in this dataset targets port 80, and BruteForce is almost all port 21. A real scan of port 80 could be called DoS, and an attack on an unusual port could be missed. The agent should report the port as context, never as proof, and check it against the behaviour features.
- The engineered features `hist_resp_data` and `hist_orig_fin` are in the top 11, giving the agent readable evidence such as "the server never sent data".
""")

# ---------------------------------------------------------------------------
md("""
## 8b. How much does the detector depend on the port?

Section 8 shows that `dst_port` is the strongest feature. Two checks measure what that means for the scores:
1. **Overlap:** how many validation and test flows are identical to a training flow when the port is ignored?
2. **Ablation:** how well does the same tree work when it is trained without `dst_port`?

Models are scored on the **validation split only**. The test split is used only to count overlapping rows, so this section adds no new test score and changes nothing in the saved detector.
""")

code("""
# Overlap: share of flows whose feature values also occur in a training flow
no_port = [c for c in features if c != "dst_port"]

def row_keys(d, cols):
    \"\"\"One hash per row, built from the given feature values.\"\"\"
    return pd.util.hash_pandas_object(d[cols].astype(str), index=False)

overlap = {}
for name, cols in {"all 25 features": features, "ignoring dst_port": no_port}.items():
    train_keys = set(row_keys(train, cols))
    for part, d in {"val": val, "test": test}.items():
        overlap[f"{part}, {name}"] = row_keys(d, cols).isin(train_keys).groupby(d["attack_category"]).mean()
overlap = pd.DataFrame(overlap).loc[classes].round(3)
overlap.to_csv(RESULTS + "port_overlap.csv")
overlap
""")

code("""
# Ablation: same settings and training rows, without dst_port (validation split only)
tree_no_port = search_space[chosen["model"]][0](class_weight=class_weight, **best_params)
tree_no_port.fit(X_train[no_port], y_train)
pred_no_port = tree_no_port.predict(X_val[no_port])

# Validation flows without an identical training flow (port ignored)
new_rows = ~row_keys(val, no_port).isin(set(row_keys(train, no_port)))

def val_scores(p, rows):
    f1 = f1_score(y_val[rows], p[rows], average=None, labels=classes)
    return {"flows": int(rows.sum()), "macro F1": f1.mean(), **{f"F1 {c}": v for c, v in zip(classes, f1)}}

every_row = pd.Series(True, index=val.index)
ablation = pd.DataFrame({
    "with dst_port, all validation flows": val_scores(val_pred, every_row),
    "without dst_port, all validation flows": val_scores(pred_no_port, every_row),
    "with dst_port, flows not seen in training": val_scores(val_pred, new_rows),
    "without dst_port, flows not seen in training": val_scores(pred_no_port, new_rows),
}).T
ablation["flows"] = ablation["flows"].astype(int)
ablation.to_csv(RESULTS + "port_ablation.csv")
ablation.round(3)
""")

code("""
# Where does the tree without the port go wrong? True sub-type against predicted class (validation)
pd.crosstab(val["attack_type"], pred_no_port, rownames=["true sub-type"], colnames=["predicted without dst_port"])
""")

md("""
**Observation:**
- **Most probe flows have a twin in training.** Ignoring the port, 93.4% of validation and 92.8% of test probe flows are identical to a training flow. With the port included, the share is only 0.4%. The session key of notebook 01 contains the destination port, so every scanned port becomes its own group, and one scan is spread over train, validation and test. The grouped split therefore does not fully separate scans. DoS is affected as well (70.9% of validation, 17.1% of test).
- **The port separates floods from scans.** Without it, validation macro F1 falls from 0.982 to 0.659 (DoS 0.997 to 0.332, probe 0.987 to 0.482). The main cause is that 56,382 of 56,491 SYN-flood flows are then predicted as probe. The remaining features hardly differ between one SYN-flood flow and one scan flow (notebook 01, Section 14).
- **On the 44,831 validation flows without a twin in training,** the detector scores 0.959. Probe falls from 0.987 to 0.887. This subset also has a different mix of sub-types, so the drop cannot be attributed to the overlap alone.
- **Decision:** the port stays in the model, because a single flow gives little else to tell a flood from a scan. The high scores hold for this testbed, where the SYN and TCP-ACK floods target port 80. They are not evidence that the detector would recognise floods on other ports.
- The tree without the port uses the same settings and was not tuned again, so 0.659 is not the best score possible without the port.
""")

# ---------------------------------------------------------------------------
md("""
## 9. Benign reference statistics (training split only)

The agent's *inspect traffic* tool compares a suspicious flow with normal traffic, for example "this flow sent 0 bytes back, while normal flows usually receive 120 to 45,000 bytes". These reference values are computed from **benign flows in the training split only**, so no validation or test information leaks into the agent.
""")

code("""
benign_train = train[train["attack_category"] == "benign"]
numeric_features = [c for c in features if c not in text_features]

# Numeric features: percentiles of normal traffic
ref_numeric = benign_train[numeric_features].describe(percentiles=[.05, .25, .5, .75, .95]).T
ref_numeric = ref_numeric[["mean", "5%", "25%", "50%", "75%", "95%"]]

# Text features: the most common values in normal traffic and their shares
ref_text = {c: benign_train[c].value_counts(normalize=True).head(5).round(4).to_dict() for c in text_features}

print("Benign training flows used:", len(benign_train))
ref_numeric.round(2)
""")

# ---------------------------------------------------------------------------
md("""
## 9b. Held-out records, predictions and class scores for the agent

The brief asks to retain predictions and class scores for the agent tools. Every test flow gets a random, neutral record ID (for example `rec-3f9a1c`), and the rows are shuffled so that neither the ID nor the row order reveals the class. Three files are written to `data/processed/agent/`:

| File | Contents | Seen by the agent |
|---|---|---|
| `records.csv` | Record ID and the 25 model features (the raw values the *inspect traffic* tool reads) | Yes |
| `predictions.csv` | Record ID, predicted class and the four class scores | Yes (through the detector tool) |
| `labels.csv` | Record ID, true class and attack sub-type | **No**: only the Part 4 evaluation reads it |

The label columns, `group_id` and `split` are not in the agent files.
""")

code("""
AGENT_DIR = "../data/processed/agent/"
os.makedirs(AGENT_DIR, exist_ok=True)

# Random, unique IDs that say nothing about the class; shuffle the row order too
rng = np.random.default_rng(SEED)
ids = pd.Series(rng.choice(16 ** 6, size=len(test), replace=False)).map(lambda x: f"rec-{x:06x}")
order = rng.permutation(len(test))

scores = model.predict_proba(X_test)
records = test[features].assign(record_id=ids.values).iloc[order]
predictions = pd.DataFrame(scores, columns=[f"score_{c}" for c in model.classes_]).round(4)
predictions.insert(0, "predicted_class", pred)
predictions.insert(0, "record_id", ids.values)
predictions = predictions.iloc[order]
labels = pd.DataFrame({"record_id": ids.values, "attack_category": y_test.values,
                       "attack_type": test["attack_type"].values}).iloc[order]

records[["record_id"] + features].to_csv(AGENT_DIR + "records.csv", index=False)
predictions.to_csv(AGENT_DIR + "predictions.csv", index=False)
labels.to_csv(AGENT_DIR + "labels.csv", index=False)

# Check: no label-related column in the files the agent can read
leak = {"attack_category", "attack_type", "group_id", "split", "traffic_type"}
print("Label columns in agent files:", leak & (set(records.columns) | set(predictions.columns)))
print("Records:", len(records), "| unique IDs:", records["record_id"].nunique())
predictions.head()
""")

# ---------------------------------------------------------------------------
md("""
## 10. Save the detector

Everything the agent needs to run the detector is saved in `models/`, with a model card that records how the model was built.
""")

code("""
MODEL_ID = {"HGB": "hgb", "Random Forest": "rf", "Decision Tree": "dt"}[chosen["model"]] + "-netslab5g-v2"

# Model and the training-split category codes
joblib.dump(model, MODEL_DIR + "detector.joblib")
with open(MODEL_DIR + "encoders.json", "w") as f:
    json.dump({"top_k": TOP_K, "unseen_code": -1, "codes": encoders}, f, indent=2)

# Benign reference for the inspect-traffic tool
with open(MODEL_DIR + "benign_reference.json", "w") as f:
    json.dump({"source": "benign flows, training split only", "flows": len(benign_train),
               "numeric": ref_numeric.round(4).to_dict(orient="index"), "text": ref_text}, f, indent=2)

# Model card: identity, data, settings, results
card = {
    "model_id": MODEL_ID,
    "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "algorithm": type(model).__name__,
    "parameters": {k: (v if isinstance(v, (int, float, str, bool, type(None))) else str(v))
                   for k, v in model.get_params().items()},
    "rounds_used": int(model.n_iter_) if hasattr(model, "n_iter_") else None,
    "dataset": "NetsLab-5GORAN-IDD v4, Network_Dataset.csv (Zeek flows)",
    "label_cleaning": "attack flows not involving the attack target 192.168.0.10 removed (notebook 01, Section 6.5)",
    "split": "session-grouped 60/20/20 (StratifiedGroupKFold on src_ip, dst_ip, dst_port, ip_proto); final model trained on the training split only; validation used as a check",
    "selection": "30 configurations (DT/RF/HGB x 5 settings x class weights none/balanced), grouped 4-fold CV on train + val, "
                 "mean macro F1, smallest model within 1 SE of the best (see results/model_search.csv)",
    "cv_macro_f1": {"mean": round(float(chosen["macro_f1"]), 4), "std": round(float(chosen["std"]), 4)},
    "class_weight": chosen["class_weight"],
    "training_rows": len(train),
    "validation_macro_f1": round(f1_score(y_val, val_pred, average="macro"), 4),
    "features": features,
    "classes": list(model.classes_),
    "test_metrics": {k: round(v, 4) for k, v in metrics.items()},
    "test_per_class": report.loc[classes, ["precision", "recall", "f1-score"]].round(4).to_dict(orient="index"),
    "efficiency": efficiency,
    "environment": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                    "shap": shap.__version__},
}
with open(MODEL_DIR + "model_card.json", "w") as f:
    json.dump(card, f, indent=2)

# Tables for the report
search.to_csv(RESULTS + "model_search.csv", index=False)
best_each.to_csv(RESULTS + "model_comparison.csv", index=False)
compare.to_csv(RESULTS + "v1_v2_comparison.csv")
pd.DataFrame(cm, index=classes, columns=classes).to_csv(RESULTS + "confusion_matrix.csv")
by_type.to_csv(RESULTS + "recall_by_subtype.csv")

for name in sorted(os.listdir(MODEL_DIR)):
    print(f"models/{name}: {os.path.getsize(MODEL_DIR + name) / 1e6:.2f} MB")
""")

# ---------------------------------------------------------------------------
md("""
## 11. Summary

| Item | Result |
|---|---|
| Data | Cleaned labels (background flows removed, notebook 01 Section 6.5), session-grouped 60 / 20 / 20 split |
| Selection | 30 configurations (Decision Tree / Random Forest / HGB × 5 settings × with/without balanced weights), grouped 4-fold CV on train + validation, smallest model within 1 SE of the best |
| Model | Decision Tree, depth 8, at least 5 flows per leaf, balanced class weights; trained on the training split only |
| Size and speed | 0.02 MB; trains in 1.8 s; 0.48 ms to score one flow |
| Cross-validation | Macro F1 0.897 ± 0.101 (weakest fold about 0.74) |
| Validation check | Macro F1 0.982 |
| Test (second scoring; the first, trained on train + validation, gave 0.907) | Accuracy 0.991, macro precision 0.970, macro recall 0.990, **macro F1 0.979** |
| Test per class (F1) | benign 0.980, dos 0.997, probe 0.986, bruteforce 0.954 |
| Test error rates | False-positive rate 2.15% (benign flagged as attack); false-negative rate 0.29% |
| First version (uncleaned) | Macro F1 0.642, HGB 0.41 MB (`results/v1_uncleaned/`) |
| Main limitations | Results depend strongly on which recordings are in training (CV spread ±0.10; the same configuration trained on train + validation missed a whole UDP-flood recording); `dst_port` is the strongest feature and partly a shortcut (without it, validation macro F1 falls from 0.982 to 0.659, Section 8b); 92.8% of probe test flows equal a training flow once the port is ignored; Slowloris is the weakest sub-type (89.5%) |

**Saved for the agent (`models/`):** `detector.joblib` (model), `encoders.json` (training-split category codes), `benign_reference.json` (benign statistics from the training split, for the *inspect traffic* tool) and `model_card.json` (settings, data, selection, metrics, environment).

**Held-out records (`data/processed/agent/`):** `records.csv` and `predictions.csv` (neutral record IDs, features, predicted class and class scores, no labels) for the agent; `labels.csv` for the Part 4 evaluation only.

**Tables and figures for the report (`results/`):** full model search, best result per model, v1/v2 comparison, confusion matrix, recall by sub-type, and feature importance.

**What this means for the agent:** a prediction that rests mainly on `dst_port` should be checked against the behaviour features (server reply, connection state, packet counts), and a *probe* prediction for a long, unanswered flow with many packets could be a flood rather than a scan. The agent should state these alternative explanations instead of trusting the label alone.
""")

nb = nbf.v4.new_notebook()
nb.cells = cells
nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
nbf.write(nb, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "02_detector_training.ipynb"))
