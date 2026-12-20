# Evaluation: quality and energy

How good are the agent's decisions, how trustworthy is its evidence, and what does an investigation cost? To answer this, the agent investigated the same 30 held-out test cases in three settings, on the same computer and with the same limits. The normal and lean settings ran twice. The rules for the comparison were written down before the runs ([PROTOCOL.md](../PROTOCOL.md), change 10). The raw runs are in [part2_agent/runs/](../part2_agent/runs/README.md).

- **With history:** the normal agent, with the detector that sees what the client did in the last 60 seconds.
- **Lean:** the same, without the free-text closing summary before the final assessment.
- **Without history:** the normal agent, with the same detector but no history features.

## Files
| File | What it does |
|---|---|
| [cases.txt](cases.txt), [dev_cases.txt](dev_cases.txt) | Test and development cases. The labels are in separate files that the agent never reads |
| [measure.py](measure.py) | Runs the agent and records time, tokens, memory and energy per case |
| [score.py](score.py) | Compares decisions with the labels after the run |
| [compare.py](compare.py) | Paired comparison of the settings |
| [05_results.ipynb](05_results.ipynb) | Shows the results and calculates them again from the scores per case |
| [diagnostic.py](diagnostic.py) | Summary of the tool-failure runs |
| [measure_training.py](measure_training.py) | Energy of training the detector |
| [audit_view.py](audit_view.py), [audit/](audit/) | Manual audit of claims |
| [results/](results/) | Scores per case, metrics, comparison and raw energy data |

**Case selection:** three attack flows from each attack recording and one benign flow from each recording, drawn at random with a fixed seed (fewer if a recording has too few). That gives 9 benign and 21 attack cases. The detector is wrong in 6 of them, so difficult cases are included without choosing them by hand.

## Results
| | Without history | With history | With history, lean |
|---|---|---|---|
| Correct decisions, agent | 20 | 22 | 24 |
| Correct decisions, detector alone | 22 | 24 | 24 |
| Macro F1, agent | 0.732 | 0.827 | 0.818 |
| Undecided (counted as wrong) | 2 | 6 | 0 |
| Coverage (cases with a decision) | 93% | 80% | 100% |
| False alarms (9 benign cases) | 0 | 0 | 0 |
| Attacks called benign (21 attack cases) | 4 | 2 | 6 |
| Wrong with "high" confidence | 6 | 2 | 6 |
| All required tools completed | 30 | 30 | 30 |
| Valid investigations | 28 | 28 | 17 |
| Cited evidence IDs that exist | 484 of 485 | 523 of 529 | 567 of 615 |
| Claims flagged by the automatic check | 2 of 219 | 7 of 231 | 5 of 248 |
| Energy per investigation | 2.58 Wh | 2.87 Wh | 2.47 Wh |
| Time per investigation | 47.6 s | 53.1 s | 46.1 s |
| Input / output tokens | 29,064 / 1,585 | 37,896 / 1,679 | 50,530 / 1,352 |
| Model calls / tool calls | 6.7 / 4.7 | 6.8 / 4.8 | 8.3 / 6.3 |
| Peak GPU memory | 10.9 GB | 10.9 GB | 10.9 GB |
| Peak main memory | about 9 GB | about 9 GB | about 9 GB |

Decisions and validity are from the first run of each setting, energy and time are the mean of its runs. Every run is in [comparison.csv](results/comparison.csv).

![Comparison of the five runs](results/comparison.png)

**Valid** means that all required tools succeeded, every cited evidence ID exists, every key finding cites evidence and at least one retrieved passage is cited. It does not mean that the decision is right.

1. **Lean saves energy but weakens the evidence.** It uses 14% less energy (95% interval 7.5% to 19.9%), but valid investigations fall from 28 to 17 (p = 0.003). All 13 invalid lean investigations cite evidence IDs that do not exist. It saves energy although it makes more tool calls (6.3 against 4.8), because the model writes less text. Across the first runs, energy follows the tokens written (Spearman correlation 0.94) much more than the tokens read (0.28); this was looked at after the runs ([notebook 05](05_results.ipynb)).
2. **The agent is not more accurate than its detector.** In the lean setting it makes exactly as many correct decisions. In the normal setting it makes two fewer, because it counts as wrong when undecided.
3. **The normal agent is more careful.** It left 6 cases undecided and asked for human review. The detector was wrong in 4 of them, all missed attacks. So the normal agent calls 2 attacks benign, against 6 in the lean setting. This pattern was noticed after the runs and rests on few cases, so it needs a new test.
4. **Differences in correct decisions are not significant:** lean against normal p = 0.50, with against without history p = 0.75. History costs 11% more energy (4% to 19%).
5. **Missed attacks:** two of the three UDP scan flows are called benign with high confidence, although one shows 48,587 attempts in 60 seconds. The detector never saw a UDP scan in training, and the agent repeats its mistake.

**Repeated runs:** both runs of a setting gave identical reports in all 30 cases. Temperature is 0, the seed is fixed and the cases ran in the same order. Mean energy differed by less than 0.5%, so the energy measurement is stable. The repeats do not show how much the answers can vary: when the sample case ran again alone, the decision was the same, but one search query and the wording were different.

**Compared with the first runs** ([results/first_fit/](results/first_fit/), detector fitted on training + validation): the trade-off of the lean setting is the same (17% less energy, valid investigations from 27 to 17).

## Tool failure
Eight cases ran again with one tool switched off ([tool_failure.csv](results/tool_failure.csv)). These runs are not part of the results above.

| | All tools | `explain_prediction` fails | `retrieve_knowledge` fails |
|---|---|---|---|
| Cases with a decision | 8 | 0 | 0 |
| Marked incomplete | 0 | 8 | 8 |
| Missing tool named under limitations | – | 8 | 8 |
| Invented evidence from the missing tool | – | 0 | 0 |
| Human review recommended | 0 | 8 | 8 |

The harness tells the model that an incomplete investigation must end as `insufficient_evidence`. The model followed this in all 16 runs, so the harness never had to overrule it.

## Manual audit
Eight investigations (56 claims) were checked by hand: 2 benign, 3 attack and 3 difficult cases, chosen by a fixed rule. Each claim was compared with the evidence it cites.

| Claims | Total | Supported | Partly supported | Unsupported |
|---|---|---|---|---|
| Citing tool measurements | 41 | 33 | 8 | 0 |
| Citing a retrieved passage | 15 | 4 | 9 | 2 |
| All | 56 | 37 | 17 | 2 |

Every cited number was correct; the weak point is retrieved knowledge, which usually matches the topic but does not establish the claim. Details are in [audit/](audit/).

The 7 automatic flags of the normal run were also read: 2 are real errors, 1 cites the wrong explanation, and 4 are false alarms. The check is useful for finding candidates, but its rate is not an error rate.

## Energy measurement
- **GPU energy is measured** with the card's own counter. **CPU and memory energy are modelled** by CodeCarbon, because this computer has no readable CPU power sensor.
- **Included:** the language model, all tools, retrieval, validation and report writing. **Not included:** display, disk, network, power-supply losses and the model download.
- Loading the model and one warm-up case are recorded separately in `results/energy/*_meta.json`.
- Hardware: AMD Ryzen 7 7700, 16 GB RAM, NVIDIA RTX 5060 Ti 16 GB, Windows 11.

**Training the detector** ([detector_training.json](results/energy/detector_training.json), CPU and memory, modelled): one fit takes 0.6 s and 0.008 Wh. Comparing the 128 setups took about 12 minutes and an estimated 9.4 Wh, about as much as three investigations. Turning packets into flows was not measured.

## Limits
- 30 cases, and cases from one flood are nearly identical, so they hold less information than they seem to.
- Both repeats gave the same answers, so variation of the language model is not measured.
- In one case (`rec-3a571b`, normal setting) the last answer passed the context window of 12,288 tokens by 23 tokens, so the model may have lost a little of its earliest input. The report was complete, and the case ended undecided.
- The setting without history ran once, at the end.
- The test recordings had already been used for the first agent runs. Nothing was tuned on them, but they are not untouched.
- The automatic claim check finds contradictions with the tool results. It does not judge the reasoning.
