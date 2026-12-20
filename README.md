# Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation

An intrusion detector gives a label and a score. An analyst who has to act on an alert needs more than that: what was actually seen in the traffic, why the model chose its label, what else it could be, and how sure the conclusion is. This project builds a small agent that tries to answer those questions for one network-flow alert at a time, and checks whether its answers can be trusted and what they cost in energy.

The agent runs entirely on one consumer PC. An open language model (Qwen3-14B through Ollama) decides which tools to call; the tools inspect the traffic, run a lightweight intrusion detector, explain its prediction with SHAP and search a local collection of security guidance. Every claim in the final assessment must cite an evidence ID returned by a tool call that actually ran, and every call is recorded so it can be checked and replayed.

**Report:** [part6_report/Report.pdf](part6_report/Report.pdf) · **Demonstration video:** <https://youtu.be/iVVtfCYt19w>

## How it works

```
packet captures ─► flows + features ─► detector (decision tree, 7 KB)
                                            │
alert (record ID) ─► agent (Qwen3-14B, local) ─► tools: inspect traffic · run detector · explain (SHAP) · retrieve knowledge
                                            │
                          trace.jsonl + stored results ─► validation + fact check ─► assessment + incident report
```

1. **Detector** ([part1_intrusion_detection/](part1_intrusion_detection/)). The dataset's ready-made flow table has no timestamps and repeats connections, so flows were rebuilt from the original packet captures of [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) v4. Whole recordings are assigned to training, validation or test, so the test uses only traffic the model never saw. Besides per-flow features, the detector can use *history features*: what the same client did in the previous 1, 10 and 60 seconds.
2. **Agent** ([part2_agent/](part2_agent/)). A harness gives the model four tools and executes the calls it requests. The model chooses the tools, their order and arguments, and any follow-up calls; the harness enforces limits on calls, tokens and time, and handles failures.
3. **Evidence** ([part3_justifications/](part3_justifications/)). Each tool result gets an evidence ID (`OBS1.attempts_60s`, `DET2`, `SHAP3.ports_60s`, `KB4.2`). After the investigation a validator checks that every cited ID exists and every required tool ran, and a fact check compares the claims with the stored results. Any investigation can be replayed.
4. **Evaluation** ([part4_evaluation/](part4_evaluation/)). The agent investigated 30 fixed held-out cases in three configurations, measuring decisions, evidence validity, tokens, time, memory and energy. A tool-failure experiment and a manual audit of 56 claims complete the picture.

## What was found

- **The detector reaches a macro F1 of 0.807 on unseen recordings.** History features made it much better at recognising floods, but it labels a UDP scan, an attack type missing from training, as benign. Overall the gain from history is not confirmed: the best model without history scores 0.850.
- **The agent does not beat its detector.** It decided 22 of 30 cases correctly, against 24 for the detector alone, and never corrected a detector error. Its value lies elsewhere: every decision comes with a checkable evidence record, and it is more cautious. It left 6 cases undecided and asked for human review, and the detector was wrong in 4 of them.
- **The evidence is mostly traceable but not always right.** 98.9% of cited evidence IDs exist and all cited numbers are correct, but retrieved passages often fail to support the claims made with them (only 4 of 15 fully supported in the manual audit).
- **A cheaper configuration saves energy but weakens the evidence.** Dropping the free-text summary before the final assessment saves 14% energy per investigation (about 2.9 Wh to 2.5 Wh), but fully valid investigations fall from 28 to 17 of 30. For evidence-based work the saving is not worth it.
- **Missing evidence is handled correctly.** When a required tool was switched off, the agent named the missing tool, cited nothing from it and gave no verdict in all 16 runs.

## Repository map

| Folder | What is in it |
|---|---|
| [part1_intrusion_detection/](part1_intrusion_detection/) | Packets to flows, features, model selection, test, saved detectors |
| [part2_agent/](part2_agent/) | Agent harness, tools, prompts, configuration, knowledge collection, recorded runs |
| [part3_justifications/](part3_justifications/) | Evidence trace, validation, fact check, replay command, sample investigation |
| [part4_evaluation/](part4_evaluation/) | Test cases, quality and energy measurement, comparisons, manual audit |
| [part5_demo/](part5_demo/) | Demonstration script and the live run shown in the video |
| [part6_report/](part6_report/) | The final report (PDF) |
| [PROTOCOL.md](PROTOCOL.md) | The rules fixed before each experiment, and every later change |
| [data/](data/) | Dataset notes and checksums (the captures themselves are not in git) |
| [archive/](archive/) | Earlier work: a first version on the ready-made CSV, and a pilot |
| [References/](References/), [exercise brief](Code_Exercise_Evidence_Based_Network_Security_Agent.pdf) | Background papers (ReAct, SHAP, faithfulness) and the task description |

The notebooks walk through the work step by step with their outputs saved: [data and features](part1_intrusion_detection/01_data_and_features.ipynb), [model selection and test](part1_intrusion_detection/02_model_selection_and_test.ipynb), [one alert through the agent](part2_agent/03_agent_walkthrough.ipynb), [checking the evidence](part3_justifications/04_evidence_checks.ipynb) and [quality and energy results](part4_evaluation/05_results.ipynb).

## Running it

Requirements: Python with [requirements.txt](requirements.txt), [Ollama](https://ollama.com/) with `qwen3:14b`, and, only for rebuilding the detector, [tshark](https://www.wireshark.org/) and about 56 GB for the captures. Run all commands from this folder.

```bash
pip install -r requirements.txt
ollama pull qwen3:14b

# Investigate one alert, or watch it step by step
python part2_agent/run_investigation.py rec-7906dc
python part5_demo/demo.py rec-7906dc

# Replay the tool calls of the sample investigation and check the results are identical
python part3_justifications/rerun.py part3_justifications/sample

# Evaluate a configuration on the 30 test cases, score it and compare
python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label my_run
python part4_evaluation/score.py my_run
python part4_evaluation/compare.py

# Rebuild the detector from the packet captures
python part1_intrusion_detection/download.py
python part1_intrusion_detection/make_flows.py train val test
python part1_intrusion_detection/select_model.py
python part1_intrusion_detection/final_test.py
python part2_agent/prepare_inputs.py
```

The trained detectors, flow records, test cases, recorded runs and results are in git, so everything except rebuilding the detector works without the captures.

## Why there is an archive

The first version used the dataset's ready-made CSV and reached a macro F1 of 0.979. That file has no timestamps, and the same connection can appear in both training and test, so the score was probably inflated. This led to rebuilding the flows from the packet captures, first in a pilot and then in the study in the main folders. See [archive/README.md](archive/README.md).

## Key references

- Yao et al., *ReAct: Synergizing Reasoning and Acting in Language Models*, ICLR 2023. [arXiv:2210.03629](https://arxiv.org/abs/2210.03629)
- Lundberg and Lee, *A Unified Approach to Interpreting Model Predictions*, NeurIPS 2017. [arXiv:1705.07874](https://arxiv.org/abs/1705.07874)
- Jacovi and Goldberg, *Towards Faithfully Interpretable NLP Systems*, ACL 2020. [arXiv:2004.03685](https://arxiv.org/abs/2004.03685)
- MITRE ATT&CK, [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) and [T1498 Network Denial of Service](https://attack.mitre.org/techniques/T1498/)
- CodeCarbon, [Methodology](https://mlco2.github.io/codecarbon/methodology.html)
