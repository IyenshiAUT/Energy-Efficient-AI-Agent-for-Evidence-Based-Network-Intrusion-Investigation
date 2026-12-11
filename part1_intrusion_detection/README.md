# Part 1: Intrusion Detection Model

Train a lightweight detector that classifies network flows as benign or one of three attacks. The agent calls it through the *run intrusion detector* tool.

| Notebook | Purpose | Status |
|---|---|---|
| [01_data_preparation.ipynb](01_data_preparation.ipynb) | Class selection, data quality, duplicates, EDA, cleaned dataset | Done |
| `02_detector_training.ipynb` | Train / validation / test split, preprocessing, model training | To do |
| `03_detector_evaluation.ipynb` | Accuracy, precision, recall, macro F1, per-class F1, confusion matrix | To do |

**Data:** reads `data/raw/Network_Dataset.csv` and writes `data/processed/cleaned_dataset.csv`. See [data/README.md](../data/README.md).

#### Requirements from the brief
- [x] Record the dataset version, files used and any sampling
- [x] Benign traffic plus at least three attack classes (dos, probe, bruteforce)
- [x] Analyse the class distribution and the available features
- [ ] Handle missing values, categorical features and class imbalance
- [ ] Fit preprocessing and the benign reference statistics on the training split only
- [ ] Split so that duplicate, session and temporal leakage is limited
- [ ] One lightweight model (e.g. Random Forest)
- [ ] Report accuracy, precision, recall, macro F1, per-class F1 and a confusion matrix
