# Project Guide: Parts 1 to 4 Explained

This guide explains what each part of the project does, step by step, and what each file is for. The README in each part folder has the full technical detail.

**Contents:** [Overview](#overview) · [Part 1: Detector](#part-1-intrusion-detection-model) · [Part 2: Agent](#part-2-the-ai-agent) · [Part 3: Justifications](#part-3-verifiable-justifications) · [Part 4: Evaluation](#part-4-evaluation) · [Weak points](#weak-points-to-disclose) · [Run order](#run-order) · [Terms](#terms)

---

## Overview

The project investigates network traffic and decides whether it is an attack. A small model gives a first label. A local AI agent then checks that label with tools and writes a report in which each finding cites evidence.

```
Raw traffic data
   ↓
Part 1   Train a small detector            → "this flow looks like dos"
   ↓
Part 2   Agent investigates with 4 tools   → decision + cited evidence
   ↓
Part 3   Log, validate and replay          → can every citation be traced?
   ↓
Part 4   Test on 37 unseen cases           → is it right, and how much energy does it use?
```

A **flow** is the summary of one network connection: port, duration, bytes, packets and how it ended. Each flow belongs to one of four classes:

| Class | Meaning |
|---|---|
| `benign` | Normal traffic |
| `dos` | Flooding a server so that it stops responding |
| `probe` | Scanning ports to find weaknesses |
| `bruteforce` | Guessing passwords (SSH or FTP) |

---

## Part 1: Intrusion detection model

**Goal:** train a small, fast model that labels one flow.

### Files

| File or folder | Purpose |
|---|---|
| [01_data_preparation.ipynb](part1_intrusion_detection/01_data_preparation.ipynb) | Cleans, explores and splits the data |
| [02_detector_training.ipynb](part1_intrusion_detection/02_detector_training.ipynb) | Chooses, trains and tests the model |
| [scripts/](part1_intrusion_detection/scripts/) | `build_*.py` files that generate the two notebooks |
| [models/](part1_intrusion_detection/models/) | The trained detector and the files it needs |
| [results/](part1_intrusion_detection/results/) | Score tables and figures; `v1_uncleaned/` holds the first version |

> Running a `build_*.py` script replaces the notebook with an empty one. Execute the notebook again afterwards.

### Steps in notebook 01: data preparation

1. **Load** `Network_Dataset.csv` (1,723,817 flows) and confirm its checksum.
2. **Choose four classes.** DDoS is left out because one DDoS flow looks the same as one DoS flow. Web attacks are left out because most are HTTP floods and the rest are too few.
3. **Check quality.** There are no empty cells. `-` means "no protocol recognised" and is kept, because it is informative.
4. **Remove duplicates.** 205,285 identical flows are removed, leaving 809,946.
5. **Correct the labels.** Everything recorded during an attack was labelled as attack, including normal background traffic. All attacks targeted `192.168.0.10`, so attack-labelled flows that never involve that address are removed.

   | Class | Removed as background |
   |---|---|
   | bruteforce | 64.4% |
   | dos | 17.2% |
   | probe | 15.0% |

   676,183 flows remain.
6. **Explore** how the classes differ. For example, probe flows reach 48,157 different ports and benign flows reach 65.
7. **Add 9 readable features**, such as `handshake_done`. They do not improve accuracy, but they make explanations clearer. The model uses 25 features in total.
8. **Split by session** into 60% train, 20% validation and 20% test. Related flows stay in the same part, so the model cannot score well by remembering them. In a quick test, a random split scored 0.999 and the session split 0.694, so the random score was misleading.
9. **Save** `cleaned_dataset.csv` and `features.json`. IP addresses are not features.

### Steps in notebook 02: training

1. **Convert text features to numbers**, using codes learned from training data only.
2. **Compare three model types:** Decision Tree, Random Forest and Histogram Gradient Boosting. Each gets 10 configurations, scored with 4-fold cross-validation that keeps sessions together.
3. **Choose the smallest model** within one standard error of the best. This is a **Decision Tree of depth 8** (0.02 MB).
4. **Train** it on the training split and check it on validation (macro F1 0.982).
5. **Evaluate** it on the test split (results below).
6. **Explain** the model with SHAP. `dst_port` is the strongest feature.
7. **Save benign reference values**, so that the agent can compare a flow with normal traffic.
8. **Export the test records** under neutral IDs such as `rec-97a126`. The true labels go into a separate file.

### Results

| Measure | Value |
|---|---|
| Test macro F1 | **0.979** |
| Test accuracy | 0.991 |
| Benign flows flagged as attacks | 2.15% |
| Attacks labelled benign | 0.29% |
| Cross-validation macro F1 | 0.897 ± 0.101 |

### What Part 2 receives

| File | Used for |
|---|---|
| `models/detector.joblib` | The trained model |
| `models/encoders.json` | Codes for the text features |
| `models/benign_reference.json` | Values of normal traffic |
| `models/model_card.json` | Model identity, settings and scores |
| `data/processed/features.json` | Feature list with descriptions |
| `data/processed/agent/records.csv` | Flows to investigate, without labels |
| `data/processed/agent/labels.csv` | True classes, used **only by the Part 4 scripts** |

---

## Part 2: The AI agent

**Goal:** investigate one flow with tools, decide, and cite evidence. The agent uses **Qwen3-14B**, an open model that runs locally through Ollama.

### Files

| File or folder | Purpose |
|---|---|
| [run_investigation.py](part2_agent/run_investigation.py) | Investigates one record |
| [run_batch.py](part2_agent/run_batch.py) | Investigates several records |
| [config.yaml](part2_agent/config.yaml) | Model, limits and efficiency options |
| [agent/harness.py](part2_agent/agent/harness.py) | The core: runs the loop, enforces limits, logs every event |
| [agent/tools.py](part2_agent/agent/tools.py) | The four tools |
| [agent/prompts.py](part2_agent/agent/prompts.py) | Instructions to the model and the required answer format |
| [agent/validate.py](part2_agent/agent/validate.py) | Checks that cited evidence exists (Part 3) |
| [agent/factcheck.py](part2_agent/agent/factcheck.py) | Checks that claims agree with the evidence (Part 3) |
| [agent/report.py](part2_agent/agent/report.py) | Writes the readable report |
| [knowledge/](part2_agent/knowledge/) | 386 passages from 10 sources, built by `build_corpus.py` |

### The four tools

| Tool | Question it answers | Evidence ID |
|---|---|---|
| `inspect_traffic` | What happened, and is it normal? | `OBS1.duration` |
| `run_detector` | What does the Part 1 model predict? | `DET2` |
| `explain_prediction` | Which features caused the prediction? | `SHAP3.dst_port` |
| `retrieve_knowledge` | What do security sources say? | `KB5.1` |

The number in an ID is the tool call that produced it, so `SHAP3` came from call 3. No tool reads the true labels.

### Steps of one investigation

The example is the saved case `rec-f22193` in [part3_justifications/sample/](part3_justifications/sample/).

1. **Start.** The harness sends the model its instructions and the record ID.
2. **Inspect (C1).** The flow lasted 0.0001 seconds. The server sent no data and reset the connection.
3. **Detect (C2).** The prediction is `dos`, with a score of 0.9992.
4. **Explain (C3).** The tool warns that 61% of the support comes from `dst_port` alone.
5. **Check the alternative (C4).** The model also asks for an explanation of `probe`.
6. **Search knowledge (C5, C6).** It looks up SYN floods and port scans.
7. **Check completeness.** Each tool must succeed at least once. If one is missing, the harness sends a reminder.
8. **Assess.** The model fills in a fixed JSON form. Its decision is **attack, dos, high severity**.
9. **Check and report.** The validator, fact check and report writer run on the saved files.

The model chooses the tools, their order and their arguments. The harness carries out the calls and enforces the rules.

### Limits and failures

| Situation | What the harness does |
|---|---|
| 12 tool calls, 16 model calls, 80,000 tokens or 300 seconds reached | Stops investigating and asks for the final assessment |
| A tool fails twice | Marks it unavailable |
| The same call is repeated | Points the model to the earlier result |
| A required tool never succeeded | Forces the decision to `insufficient_evidence` |

---

## Part 3: Verifiable justifications

**Goal:** make it possible to trace each citation to a tool call that really ran, and to run those calls again. The logging and checks are in the Part 2 code. This part adds the replay script and a complete example.

### Files

| File or folder | Purpose |
|---|---|
| [rerun.py](part3_justifications/rerun.py) | Runs the tool calls of a saved investigation again |
| [sample/](part3_justifications/sample/) | One complete investigation. Start with [report.md](part3_justifications/sample/report.md) |

### What each investigation saves

| File | Contents |
|---|---|
| `trace.jsonl` | Every event, written as it happens |
| `results/C1.json`, `C2.json`, … | Full result of each tool call |
| `messages.json` | The whole conversation with the model |
| `assessment.json` | The final decision, in machine-readable form |
| `validation.json` | Validator result |
| `factcheck.json` | Fact-check result |
| `report.md` | The readable incident report |

### Steps from claim to proof

1. **Log.** Each tool call is recorded with its arguments, time, status and result file. A SHA-256 fingerprint of the result is stored as well.
2. **Cite.** The assessment refers to evidence IDs, for example `OBS1.duration`.
3. **Validate: does the evidence exist?** The validator checks that:
   - all four tools succeeded
   - the result files match their fingerprints
   - every cited ID exists
   - every key finding has a citation
   - at least one knowledge passage is cited
4. **Fact-check: does the claim agree with the evidence?** Fixed rules look for invented numbers, wrong percentiles, wrong SHAP directions and wrong predicted classes.
5. **Replay.** `rerun.py` repeats the tool calls and compares the results. For the sample, 6 of 6 were identical.

### What the checks cannot show

| Check | Shows | Does not show |
|---|---|---|
| Validator | The citation is real | The claim is true |
| Fact check | Numbers and directions match | A passage really supports the claim |
| Manual audit (Part 4) | The meaning fits the evidence | Results for cases that were not audited |

The sample has an example. It says `dst_port` gives "48.76% of the support". The value 0.4876 is the SHAP contribution, and the true share is 60.6%. The fact check accepts the sentence because the number does appear in the evidence.

---

## Part 4: Evaluation

**Goal:** measure whether the agent is right, whether its evidence is sound, and how much energy it uses.

### Files

| File or folder | Purpose |
|---|---|
| [make_cases.py](part4_evaluation/make_cases.py) | Selects the 37 test cases |
| [cases.txt](part4_evaluation/cases.txt) | Case IDs without labels |
| [cases_with_labels.csv](part4_evaluation/cases_with_labels.csv) | The same cases with true labels, for scoring |
| [measure.py](part4_evaluation/measure.py) | Runs the cases and records time, tokens, memory and energy |
| [score.py](part4_evaluation/score.py) | Compares decisions with the true labels |
| [compare.py](part4_evaluation/compare.py), [plot_comparison.py](part4_evaluation/plot_comparison.py) | Compare the setups and draw the figure |
| [diagnostic.py](part4_evaluation/diagnostic.py) | Summarises the runs in which a tool fails on purpose |
| [measure_training.py](part4_evaluation/measure_training.py) | Measures the energy of training the detector |
| [audit/](part4_evaluation/audit/) | Claim-by-claim review of 10 investigations |
| [results/](part4_evaluation/results/) | All result tables; raw energy data is in `energy/` |

`run_queue.py` and `start_queue.py` only run several batches in a row. They do not affect the results.

### Step 1: select the cases

There are 37 cases: 33 spread over benign traffic and all 9 attack sub-types in the test split, plus 4 that the detector gets wrong. The mix is deliberately not realistic, so the scores do not estimate performance on real traffic.

### Step 2: score the decisions

| Measure | Agent | Detector alone |
|---|---|---|
| Correct | 29 of 37 | 30 of 37 |
| Macro F1 | 0.796 | 0.786 |
| The 4 detector errors corrected | 0 | n/a |

The other 8 agent results were 3 missed attacks, 2 wrong attack classes, 1 false alarm and 2 abstentions (`insufficient_evidence`, counted as wrong).

**The agent is not more accurate than the detector.** What it adds is a traceable explanation and the option to say that the evidence is not enough.

### Step 3: check the justifications

| Measure | Result |
|---|---|
| All four tools completed | 37 of 37 |
| Cited evidence IDs that exist | 604 of 610 |
| Valid runs | 35 of 37 |
| Unsupported claims, automatic check | 5 of 298 (1.7%) |
| **Unsupported claims, audit of 10 runs** | **8 of 68 (11.8%)** |

Numbers were reliable, but retrieved passages were the weak point. The search matches words, not meaning. For example, "probe" returned a passage about Wi-Fi probe requests.

### Step 4: make a tool fail on purpose

Five cases were run twice more, each time with a different tool switched off. The agent answered `insufficient_evidence` all 10 times and did not invent the missing evidence. This shows that it follows the instruction to abstain, not that it would do so by its own judgement.

### Step 5: compare energy use

Several alternatives were first tried on 10 validation cases. **Lean** was chosen: it skips a free-text summary that no later step reads. Qwen3 8B, a smaller model, was also run on the test cases for comparison.

| Mean per case | Baseline (14B) | Lean (14B) | Smaller model (8B) |
|---|---|---|---|
| Energy | 3.04 Wh | 2.35 Wh (−22.5%) | 1.51 Wh (−50.4%) |
| Time | 55.8 s | 43.3 s | 28.8 s |
| Correct (of 37) | 29 | 28 | 25 |
| Abstained | 2 | 3 | 9 |
| **Valid runs (of 37)** | **35** | **25** | **33** |

![Energy, correct decisions and valid runs for the three setups](part4_evaluation/results/comparison.png)

- **Lean saves energy but weakens the evidence.** All 12 of its invalid runs cite evidence IDs that no tool returned.
- **Counting only cases that are both correct and valid**, the lean saving shrinks to about 5%.
- **The 8B model** uses half the energy but leaves 9 cases undecided.
- GPU energy is measured. CPU and RAM energy is modelled by CodeCarbon.

**Conclusion:** keep the baseline when reliable citations matter. The 8B model fits when frequent abstention is acceptable.

---

## Weak points to disclose

**Part 1**
- The score depends on which recordings are used for training. Report 0.897 ± 0.101 next to 0.979.
- The test split was scored more than once during development. An earlier version of the final model, trained on train + validation, scored 0.907 on the same test set.
- `dst_port` is partly a shortcut. Every SYN and TCP-ACK flood in this dataset targets port 80.
- Without `dst_port`, the same tree falls from 0.982 to 0.659 macro F1 on validation. Most SYN floods are then mistaken for scans.
- The session split does not fully separate scans, because each scanned port counts as its own session. Ignoring the port, 92.8% of probe test flows are identical to a training flow.
- SSH brute force is never tested. All 1,826 SSH flows are in the training split, so the `bruteforce` test score (0.954) covers FTP only, from a single session.
- The first version's score (0.642) and the final score (0.979) come from different test sets.

**Part 2**
- The agent's prompt names two detector confusions: Slowloris as `bruteforce` and OS fingerprinting as `benign`. They match the most common errors in the test results, so general information from the test split may have reached the agent. Both also occur on validation, but there Slowloris as `benign` (110 flows against 101) and OS fingerprinting as `dos` (239 against 85) are more frequent.

**Part 3**
- A valid report can still be wrong. Validation shows that citations exist, not that the decision is correct.

**Part 4**
- 37 cases from one lab network are too few to interpret small differences.
- The agent states "high" confidence in 34 of 37 cases, so its confidence says little.
- The audit verdicts were drafted with Claude and have not been confirmed by a person. The exercise does not allow a proprietary model to act as a judge, so a person must review all 68 claims before the audit figures are used.

---

## Run order

Install the packages from the repository root with `pip install -r requirements.txt`. Download `Network_Dataset.csv` into `data/raw/` (see [data/README.md](data/README.md)).

```bash
# Part 1: open both notebooks and run all cells, in this order
#   part1_intrusion_detection/01_data_preparation.ipynb
#   part1_intrusion_detection/02_detector_training.ipynb

# Part 2: investigate one record
ollama pull qwen3:14b
python part2_agent/run_investigation.py rec-f22193

# Part 3: replay the sample investigation
python part3_justifications/rerun.py part3_justifications/sample

# Part 4: measure, then score (each label can be used only once)
python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label my_run
python part4_evaluation/score.py my_run
```

Records starting with `val-` are for development. Records starting with `rec-` are test records.

---

## Terms

| Term | Meaning |
|---|---|
| **Macro F1** | Score from 0 to 1 that averages all classes equally, so small classes count as much as large ones |
| **Cross-validation** | Training and scoring several times on different parts of the data |
| **SHAP** | Method that shows how much each feature raised or lowered a prediction |
| **Harness** | The program around the model that runs tools, sets limits and keeps the log |
| **Evidence ID** | Label that links a claim to one tool result |
| **Trace** | The step-by-step log of an investigation |
| **Abstain** | To answer `insufficient_evidence` instead of guessing |
| **Wh** | Watt-hour, a unit of energy |
