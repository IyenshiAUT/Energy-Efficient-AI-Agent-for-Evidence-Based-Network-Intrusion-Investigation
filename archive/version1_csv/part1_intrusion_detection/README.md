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
Decision Tree (scikit-learn; depth 8, at least 5 flows per leaf, balanced class weights), trained on the training split only. 0.02 MB, 0.48 ms per flow.

**How it was chosen:** Decision Tree, Random Forest and Histogram Gradient Boosting each got the same budget: 5 random settings, each tried with and without balanced class weights (30 configurations). All were scored with grouped 4-fold cross-validation on train + validation. The smallest model within one standard error of the best mean macro F1 was chosen. The test split was not used for any choice.

| | Macro F1 |
|---|---|
| Cross-validation (chosen model) | 0.897 ± 0.101 |
| Validation check (final model) | 0.982 |
| Best per model (CV) | Decision Tree 0.903 · HGB 0.887 · Random Forest 0.839 |

| Test split (scored twice, see note) | Accuracy | Macro precision | Macro recall | Macro F1 | False-positive rate |
|---|---|---|---|---|---|
| v2 (cleaned labels) | 0.991 | 0.970 | 0.990 | **0.979** | 2.15% |
| v1 (uncleaned labels, single validation split, HGB) | 0.590 | 0.734 | 0.700 | 0.642 | |

**Note on the test split:** models and settings were chosen by cross-validation, not by test scores. The final configuration was scored on the test split twice: 0.907 when trained on train + validation, then 0.979 after the change to the training split only, which was made to follow the brief. Because the first score was already known, 0.979 is not a fully untouched estimate; read it together with the cross-validation mean of 0.897 ± 0.101.

Per-class F1 (v2): benign 0.980, dos 0.997, probe 0.986, bruteforce 0.954 (FTP only, see Key findings). False-negative rate (attacks let through as benign): 0.29%.

**Held-out records for the agent (`data/processed/agent/`):** `records.csv` (neutral record IDs and features) and `predictions.csv` (predicted class and four class scores), with no label columns and shuffled rows. `labels.csv` holds the true classes for the Part 4 evaluation only. The v1 files are kept in `results/v1_uncleaned/`. The two test sets differ, because v1 still contained background flows labelled as attacks.

#### Requirements from the brief
- [x] Record the dataset version, files used and any sampling
- [x] Benign traffic plus at least three attack classes (dos, probe, bruteforce)
- [x] Analyse the class distribution and the available features
- [x] Handle missing values (`-` kept as a category)
- [x] Encode categorical features (training-split codes) and handle class imbalance (balanced weights tuned as an option; they did not improve macro F1)
- [x] Fit preprocessing and the benign reference statistics on the training split only (per CV fold during selection)
- [x] Split so that duplicate, session and temporal leakage is limited (de-duplication + session-grouped split; no timestamps, so temporal leakage is noted as a limitation)
- [x] One lightweight model (Decision Tree, selected against Random Forest and Histogram Gradient Boosting)
- [x] Report accuracy, precision, recall, macro F1, per-class F1, false-positive rate and a confusion matrix
- [x] Retain predictions and class scores for the agent tools, without labels

#### Key findings
- **Label cleaning matters most.** 15–64% of each attack class was background traffic (DNS, TLS, unrecognised) that never touched the attack target 192.168.0.10, but was labelled by capture. Removing it (notebook 01, Section 6.5) is the main reason macro F1 rose from 0.64 to 0.98. IP addresses are used only for this label correction, never as features.
- **A random split is meaningless here:** 0.999 macro F1 on validation, against 0.694 with the session-grouped split (notebook 01, Section 17).
- **Results depend strongly on which recordings are in training.** DoS has only 47 session groups; the CV folds range from about 0.74 to 1.0 macro F1. The same tree trained on train + validation scored 0.907 on the same test set, because it missed one whole UDP-flood recording (15,518 flows). Report 0.979 with the CV mean 0.897 as the conservative estimate.
- **The detector depends on the port.** Trained without `dst_port`, the same tree falls from 0.982 to 0.659 macro F1 on validation (DoS 0.997 to 0.332, probe 0.987 to 0.482), because a single SYN-flood flow and a single scan flow look almost the same (notebook 02, Section 8b).
- **The split does not fully separate scans.** Every scanned port forms its own session group, so one scan is spread over train, validation and test. Ignoring the port, 92.8% of probe test flows are identical to a training flow.
- **SSH brute force is never tested.** All 1,826 SSH flows (5 session groups) fell into the training split, because session groups are never divided. The BruteForce test result (F1 0.954, recall 1.0) therefore covers FTP only, and its 2,411 FTP flows all come from a single session group. It does not show how well the detector recognises SSH password guessing or other FTP attacks.
- **Limitations:** `dst_port` is the strongest feature and partly a shortcut (all SYN and TCP-ACK floods target port 80, BruteForce port 21). Slowloris is the weakest sub-type (89.5%). See notebook 02, Sections 6 and 8.
