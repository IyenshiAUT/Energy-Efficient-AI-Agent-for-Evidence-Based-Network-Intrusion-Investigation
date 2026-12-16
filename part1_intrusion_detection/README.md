# Part 1: Intrusion Detection Model

A small detector that labels a network flow as benign, dos, probe or bruteforce. It is trained on flows rebuilt from packet captures.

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
| [final_test.py](final_test.py) | Scores the chosen setups on the test part, once |
| [02_model_selection_and_test.ipynb](02_model_selection_and_test.ipynb) | Shows the selection and the test result |
| [label_check.py](label_check.py) | Scores again without nine wrongly labelled pings |

## Split
Whole recordings stay in one part, because flows of one attack are nearly identical.

| Part | Recordings | Use |
|---|---|---|
| Train | 12 | exploration, feature engineering, fitting |
| Validation | 11 | choosing features, class balancing, model and settings |
| Test | 10 | one final score, then the agent cases |

## Result
The smallest model within 0.02 of the best validation score was chosen. Scores are macro F1, with recordings weighted equally within a class. Validation is the mean of "fit on train, score on validation" and the reverse.

| Setup | Model | Validation | Test (95% interval) |
|---|---|---|---|
| `time`, with history (used by the agent) | Decision Tree, depth 6, about 10 KB | 0.875 | 0.828 (0.800 to 0.845) |
| `notime`, best without history | Gradient boosting | 0.760 | 0.832 (0.816 to 0.840) |
| `notime_tree`, same tree without history | Decision Tree, depth 6 | not selected on | 0.820 (0.795 to 0.836) |

- **The gain from history was not confirmed:** -0.004 against the best setup without it (95% interval -0.034 to 0.020).
- **Unseen attack type:** no UDP port scan was in the training data. Without history the detector calls 99% of it benign. With history it calls nearly all of it DoS, which is the wrong class but still an alert. This was noticed after the test, so it is an idea to test next.
- **Label error:** nine pings in DoS recordings had been labelled as attacks. Without them the scores are 0.825, 0.840 and 0.817, in the order of the table (saved models), and no conclusion changes.

## Limits
- **The final models and the benign reference use training + validation data.** The exercise asks for training data only; this is the next fix.
- One testbed. The test part has no ICMP flood, no FTP brute force and one brute-force recording (SSH, 74 flows).
- `ddos_ack_nping` has only 14 attack flows but counts as much as the larger floods.
- Some attack tools appear in both the development and the test recordings.
