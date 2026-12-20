# Intrusion detector

The agent's central tool is a small classifier that labels one network flow as **benign**, **dos**, **probe** or **bruteforce**. This folder builds it from the raw packet captures of [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) v4, chooses its design on training and validation data, and tests it once on recordings it has never seen.

## Why the flows are rebuilt from packets

The dataset also ships a ready-made flow table, and a first version of this project used it ([archive](../archive/README.md)). That table has no timestamps, and the same connection can appear several times under different addresses, so copies of one connection end up in both training and test. Rebuilding the flows from the captures avoids this and makes it possible to keep time order.

[make_flows.py](make_flows.py) keeps one copy of each packet (the captures contain duplicates) and groups packets into flows. [features.py](features.py) labels each flow from its recording and computes its features.

## Data and split

The 33 recordings (6 benign, 15 DoS, 7 probe, 5 brute force) are listed in [recordings.csv](recordings.csv). Each recording is assigned as a whole to training, validation or test, so no connection is shared between parts and no two recordings in different parts overlap in time.

| Part | Recordings used | Benign | DoS | Probe | Brute force |
|---|---|---|---|---|---|
| Training | 11 | 31,838 | 112,027 | 63,469 | 863 |
| Validation | 11 | 21,184 | 2,669,324 | 205,817 | 2,072 |
| Test | 9 | 15,671 | 215,121 | 1,009,237 | 74 |

Two benign recordings had too few usable flows. The classes are very unbalanced, so recordings are weighted equally within each class when scoring; otherwise one large flood would decide the result.

## Features

Each flow has 35 features:

- **21 flow features:** duration, packets and bytes in each direction, packet rate, bytes per packet, flags such as no reply, refused or closed normally.
- **The destination port.**
- **13 history features:** for the same client, the time since its previous flow, how bursty its traffic is, and the number of attempts, distinct ports, share of repeated ports and share of refused attempts in the previous 1, 10 and 60 seconds. They use only earlier flows.

The idea behind the history features: one flow of a port scan and one flow of a SYN flood can look the same, but a scan touches many ports and a flood hits one port again and again. Protocol and port are used as plain numbers, which tree models handle without encoding or scaling. No values were missing. Addresses, source port, recording name and absolute time are excluded, since they could identify a recording.

## Choosing the model

[select_model.py](select_model.py) compared 128 combinations of feature set, model type (decision tree, random forest, gradient boosting), settings and class balancing (class weights or undersampling). Each combination was fitted on the training part and scored on validation, and also the other way round; the selection score is the mean macro F1 of both directions. Fitting used at most 20,000 flows per class and recording.

The smallest model within 0.02 of the best score was chosen: a **decision tree of depth 6 with history features and class weights** (`time`, 7 KB). Two models are kept for comparison: the best model without history (`notime`, gradient boosting) and the same tree without history (`notime_tree`). The final models were fitted on the training part only, which is also the source of the benign reference used by the agent.

## Test results

[final_test.py](final_test.py) scores every test flow, without sampling.

| Model | Selection macro F1 | Test macro F1 (95% interval) | Accuracy | Precision | False-positive rate | Size |
|---|---|---|---|---|---|---|
| **`time`**: tree with history (used by the agent) | 0.875 | **0.807** (0.773 to 0.836) | 0.806 | 0.857 | 0.082 | 7 KB |
| `notime`: boosting without history | 0.760 | 0.850 (0.787 to 0.861) | 0.856 | 0.889 | 0.087 | 346 KB |
| `notime_tree`: same tree without history | not part of the selection | 0.758 (0.744 to 0.805) | 0.790 | 0.842 | 0.089 | 7 KB |

Because recordings and classes are weighted equally, accuracy equals recall. Per-class scores are in [test_per_class.csv](results/test_per_class.csv) and per-recording scores in [test_by_recording.csv](results/test_by_recording.csv).

![Confusion matrices](results/figures/11_confusion_matrix.png)

What the test shows:

1. **History features help a lot on floods.** The tree with history recognises 83% of DoS, against 54% for boosting and 28% for the same tree without history.
2. **They fail on an attack type missing from training.** No UDP scan is in the training part, and the tree with history calls 99.8% of it benign. The models without history recognise it.
3. **So the overall gain is not confirmed.** Against the same tree the gain is +0.049, but the interval includes zero; against boosting the tree is 0.042 lower.

Switching to the boosting model now would mean choosing a model on the test data, so the original choice is kept.

## The test part was scored twice

The first fit used training and validation data together (test macro F1 0.828 for `time`). The models were then refitted on training data only, so that preprocessing and the benign reference come from training data alone, under rules written down before that run ([PROTOCOL.md](../PROTOCOL.md), change 9). The second, lower score is the one reported. The first result is kept in [results/first_test/](results/first_test/); in it the UDP scan was called DoS, which shows how much an unseen attack depends on the training recordings.

## Limits

- The test part has been scored twice, so it is no longer untouched.
- One testbed only; the test part contains no ICMP flood, no FTP brute force and only 74 brute-force flows.
- Small recordings count as much as large ones. One benign recording with 6 flows causes most of the false-positive rate; counted per flow it is 0.011.
- Scan flows look alike in every recording, so scans are easier to recognise than the split suggests.

## Files

| File | Purpose |
|---|---|
| [download.py](download.py) | Downloads the captures and records their checksums |
| [make_flows.py](make_flows.py), [features.py](features.py) | Packets to flows; labels and features |
| [scoring.py](scoring.py) | Label rules, weighting, metrics and bootstrap intervals |
| [select_model.py](select_model.py), [validation_errors.py](validation_errors.py) | Model selection; class table and validation errors |
| [final_test.py](final_test.py) | Final fit on training data and the test |
| [01_data_and_features.ipynb](01_data_and_features.ipynb), [02_model_selection_and_test.ipynb](02_model_selection_and_test.ipynb) | Data exploration, selection and test, with outputs |
| `models/` | The three detectors, each with a card listing its features and the benign reference |
| `results/` | All tables and figures; predictions and class scores of every test flow are written to `data/predictions/` (not in git) |
