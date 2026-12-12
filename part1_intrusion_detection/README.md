# Part 1: Intrusion Detection Model

Train a lightweight detector that classifies network flows as benign or one of three attacks. The agent calls it through the *run intrusion detector* tool.

| Notebook | Purpose | Status |
|---|---|---|
| [01_data_preparation.ipynb](01_data_preparation.ipynb) | Class selection, data quality, duplicates, label cleaning (background flows), EDA, sub-types, sessions, feature engineering, grouped split | Done |
| [02_detector_training.ipynb](02_detector_training.ipynb) | Encoding, one grouped-CV search across models and class weights, test evaluation, comparison with v1, SHAP check, benign reference | Done |

**Data:** reads `data/raw/Network_Dataset.csv` and writes `data/processed/cleaned_dataset.csv` and `features.json`. See [data/README.md](../data/README.md).

**Rebuilding the notebooks:** the notebooks are generated from the scripts in [scripts/](scripts/). Running a build script **overwrites the notebook with an empty (unexecuted) version**, so execute it afterwards. Run from this folder:
```
python scripts/build_01_data_preparation.py      # writes 01_data_preparation.ipynb (no outputs)
python scripts/run_notebook.py 01_data_preparation.ipynb
python scripts/build_02_detector_training.py
python scripts/run_notebook.py 02_detector_training.ipynb   # about 9 minutes (120 CV fits)
```

**Outputs used by the agent (`models/`):** `detector.joblib`, `encoders.json`, `benign_reference.json`, `model_card.json`. Tables and figures for the report are in `results/`.

#### Detector
Decision Tree (scikit-learn; depth 8, at least 5 flows per leaf, balanced class weights), 0.015 MB, 0.47 ms per flow.

**How it was chosen:** Decision Tree, Random Forest and Histogram Gradient Boosting each got the same budget: 5 random settings, each tried with and without balanced class weights (30 configurations). All were scored with grouped 4-fold cross-validation on train + validation. The smallest model within one standard error of the best mean macro F1 was chosen. The test split was not used for any choice.

| | Macro F1 |
|---|---|
| Cross-validation (chosen model) | 0.897 ± 0.101 |
| Best per model (CV) | Decision Tree 0.903 · HGB 0.887 · Random Forest 0.839 |

| Test split (used once) | Accuracy | Macro precision | Macro recall | Macro F1 |
|---|---|---|---|---|
| v2 (cleaned labels) | 0.876 | 0.888 | 0.947 | **0.907** |
| v1 (uncleaned labels, single validation split, HGB) | 0.590 | 0.734 | 0.700 | 0.642 |

Per-class F1 (v2): benign 0.985, dos 0.891, probe 0.791, bruteforce 0.959. The v1 files are kept in `results/v1_uncleaned/`. The two test sets differ, because v1 still contained background flows labelled as attacks.

#### Requirements from the brief
- [x] Record the dataset version, files used and any sampling
- [x] Benign traffic plus at least three attack classes (dos, probe, bruteforce)
- [x] Analyse the class distribution and the available features
- [x] Handle missing values (`-` kept as a category)
- [x] Encode categorical features (training-split codes) and handle class imbalance (balanced weights tuned as an option; they did not improve macro F1)
- [x] Fit preprocessing and the benign reference statistics on training rows only (per CV fold during selection; train + validation for the final model; never test)
- [x] Split so that duplicate, session and temporal leakage is limited (de-duplication + session-grouped split; no timestamps, so temporal leakage is noted as a limitation)
- [x] One lightweight model (Decision Tree, selected against Random Forest and Histogram Gradient Boosting)
- [x] Report accuracy, precision, recall, macro F1, per-class F1 and a confusion matrix

#### Key findings
- **Label cleaning matters most.** 15–64% of each attack class was background traffic (DNS, TLS, unrecognised) that never touched the attack target 192.168.0.10, but was labelled by capture. Removing it (notebook 01, Section 6.5) is the main reason macro F1 rose from 0.64 to 0.91. IP addresses are used only for this label correction, never as features.
- **A random split is meaningless here:** 0.999 macro F1 on validation, against 0.694 with the session-grouped split (notebook 01, Section 17).
- **Results depend strongly on the split.** DoS has only 47 session groups, and the CV folds range from about 0.74 to 1.0 macro F1.
- **Limitations:** the test UDP flood (port 22, 63 packets per flow, half the training rate) is predicted entirely as Probe. All SYN and TCP-ACK floods target port 80, so `dst_port` acts partly as a shortcut. See notebook 02, Sections 6 and 8.
