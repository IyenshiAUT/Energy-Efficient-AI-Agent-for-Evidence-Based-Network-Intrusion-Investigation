# Part 1: Intrusion Detection Model

A small detector that labels a network flow as benign, dos, probe or bruteforce. It is trained on flows rebuilt from the packet captures of [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) v4.

## Files, in order
| File | What it does |
|---|---|
| [recordings.csv](recordings.csv) | The 33 recordings with their part, label and tool |
| [download.py](download.py) | Downloads the captures and records their checksums |
| [make_flows.py](make_flows.py) | Keeps one copy of each packet and groups packets into flows |
| [features.py](features.py) | Labels, flow features and history features |
| [scoring.py](scoring.py) | Label rules, weights, metric and confidence intervals |
| [01_data_and_features.ipynb](01_data_and_features.ipynb) | Data exploration and feature engineering, training part only |
| [select_model.py](select_model.py) | Compares 128 combinations on validation |
| [validation_errors.py](validation_errors.py) | Class table, and errors of the chosen setups on validation |
| [final_test.py](final_test.py) | Fits on the training part and scores the test part |
| [02_model_selection_and_test.ipynb](02_model_selection_and_test.ipynb) | Shows the selection and the test result |

`models/` holds the detectors, with a card that lists features and the benign reference. `results/` holds all tables and figures. The prediction and class scores of every test flow go to `data/predictions/` (not in git).

## Data and split
Whole recordings stay in one part. No connection is in two parts, and no two recordings overlap in time. The split is by recording, not by date.

| Part | Recordings used | Benign | DoS | Probe | Brute force |
|---|---|---|---|---|---|
| Train | 11 | 31,838 | 112,027 | 63,469 | 863 |
| Validation | 11 | 21,184 | 2,669,324 | 205,817 | 2,072 |
| Test | 9 | 15,671 | 215,121 | 1,009,237 | 74 |

Two of the 33 recordings, `benign_3` and `benign_2`, have too few usable flows and add nothing.

| Question | Handling |
|---|---|
| Missing values | None found |
| Categorical fields | Protocol and port are used as numbers; trees need no encoding or scaling |
| Class imbalance | Class weights and equal class sizes were compared on validation |
| Sampling | At most 20,000 flows per class and recording when fitting with weights and when scoring validation. The test uses all flows |
| Benign reference | Benign training flows only (31,838) |

## Result
The smallest model within 0.02 of the best validation score was chosen. The agent uses `time`.

| Setup | Model | Validation macro F1 | Test macro F1 (95% interval) | Accuracy | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| **`time`**, with history | Decision Tree, depth 6, 7 KB | 0.875 | **0.807** (0.773 to 0.836) | 0.806 | 0.857 | 0.806 | 0.082 |
| `notime`, best without history | Gradient boosting, 346 KB | 0.760 | 0.850 (0.787 to 0.861) | 0.856 | 0.889 | 0.856 | 0.087 |
| `notime_tree`, same tree without history | Decision Tree, depth 6, 7 KB | not selected on | 0.758 (0.744 to 0.805) | 0.790 | 0.842 | 0.790 | 0.089 |

Recordings count equally within a class, and classes count equally, so accuracy equals recall. Counts per flow are in [test_scores.csv](results/test_scores.csv). `time` takes about 0.6 ms per flow.

![Confusion matrices](results/figures/11_confusion_matrix.png)

1. **The gain from history is not confirmed on the test:** +0.049 against the same tree (interval -0.018 to 0.076) and -0.042 against the best setup without history (-0.060 to 0.024).
2. **History finds more floods:** 83% of DoS, against 54% and 28% without it.
3. **The chosen detector misses the UDP port scan.** No UDP scan is in the training part, and 99.8% of it is called benign. The setups without history recognise it.

**Why not switch to `notime`?** It scores higher here, but choosing it now would mean choosing on the test part.

## The test part was scored twice
The first fit used training + validation (macro F1 0.828, 0.832 and 0.820, in the order of the table). The exercise asks for training data only, so the models were fitted and scored again, under rules written down first ([PROTOCOL.md](../PROTOCOL.md), change 9). The second scoring is the main result, although it is lower for `time`.

In the first fit the UDP scan was called DoS by `time` and benign by the others, the opposite of now. So the result for an unseen attack depends strongly on the training recordings. The first result is in [results/first_test/](results/first_test/); `python part1_intrusion_detection/final_test.py --first` repeats it.

## Limits
- The test part is no longer untouched.
- One testbed. The test part has no ICMP flood, no FTP brute force and one brute-force recording (SSH, 74 flows).
- `ddos_ack_nping` has 12 attack flows and `benign_5` has 6 flows, but each counts as much as a large recording. `benign_5` causes most of the false-positive rate; counted per flow it is 0.011.
- Scan flows look alike in every recording, so the test on scans is easier than the split suggests.
