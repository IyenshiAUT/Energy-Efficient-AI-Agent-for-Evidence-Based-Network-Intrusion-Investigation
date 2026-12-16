# Part 4: Quality and Efficiency

The agent on 30 fixed test cases in three settings, one run each. **These runs used the first version of the detector** (fitted on training + validation, `models/first_fit/` in Part 1); they will be repeated with the current one. Every run uses the same cases, computer and limits.

## Files
| File | What it does |
|---|---|
| [cases.txt](cases.txt), [dev_cases.txt](dev_cases.txt) | Test and development cases. The labels are in separate files that the agent never reads |
| [measure.py](measure.py) | Runs the agent and records time, tokens, memory and energy per case |
| [score.py](score.py) | Compares decisions with the labels after the run |
| [compare.py](compare.py) | Paired comparison of the three runs |
| [results/](results/) | Scores per case, metrics, comparison and raw energy data |

**Case selection:** three flows from each attack recording and one benign flow from each recording, drawn at random with a fixed seed (fewer if a recording has too few). Four of the 30 are cases the detector gets wrong.

## Results
| | Without history | With history | With history, lean |
|---|---|---|---|
| Correct decisions, agent | 24 | 25 | 27 |
| Correct decisions, detector alone | 26 | 26 | 26 |
| Macro F1, agent | 0.840 | 0.843 | 0.889 |
| Undecided (counted as wrong) | 3 | 0 | 0 |
| False alarms (9 benign cases) | 0 | 1 | 0 |
| Attacks called benign (21 attack cases) | 3 | 1 | 0 |
| All required tools completed | 30 | 30 | 30 |
| Valid investigations | 27 | 27 | 17 |
| Cited evidence IDs that exist | 563 of 570 | 524 of 531 | 514 of 566 |
| Unsupported claims (automatic check) | 9 of 237 | 3 of 232 | 8 of 224 |
| Energy per investigation | 2.73 Wh | 2.84 Wh | 2.36 Wh |
| Time per investigation | 50.1 s | 51.9 s | 43.7 s |

![Comparison of the three runs](results/comparison.png)

1. **Lean saves energy but weakens the evidence.** Without the closing summary the agent uses 17% less energy (95% interval 12% to 22%), but valid investigations fall from 27 to 17 (p = 0.013).
2. **Accuracy differences are too small to count:** 24 against 25 with history (p = 1.0), and 25 against 27 in the lean setting (p = 0.5).
3. **The agent is not more accurate than its detector.** Its value is the explanation and the evidence trail.
4. **Confidence is not informative.** With history the agent always answered "high", also in its five wrong decisions.

**Valid** means that all required tools succeeded and every cited evidence ID exists. The lean setting often cites a bare feature name instead of an ID.

**One case has a wrong label:** `rec-08deb6` is a ping, not a flood. Without it the agent is correct in 23, 25 and 26 of 29 cases, in the order of the table. No conclusion changes.

## Energy measurement
- **GPU energy is measured** with the card's own counter. **CPU and memory energy are modelled** by CodeCarbon, because this computer has no readable CPU power sensor.
- **Included:** the language model, all tools, retrieval, validation and report writing. **Not included:** display, disk, network, power-supply losses and the model download.
- Loading the model and one warm-up case are recorded separately in `results/energy/*_meta.json`.
- Hardware: AMD Ryzen 7 7700, 16 GB RAM, NVIDIA RTX 5060 Ti 16 GB, Windows 11.

## Still to do
- [ ] Repeat the runs with the current detector of [Part 1](../part1_intrusion_detection/README.md), twice per setting
- [ ] Tool-failure experiment
- [ ] Manual audit of representative cases
- [ ] Energy of detector training

All four were done for Version 1, except that its audit still needs a human review: see [its Part 4](../archive/version1_csv/part4_evaluation/README.md).

## Limits
- One run per setting, and the lean run came last, so variation between runs is not measured.
- Cases from one flood are nearly identical, so 30 cases hold less information than they seem to.
- The automatic claim check finds contradictions with the tool results. It does not judge the reasoning.
