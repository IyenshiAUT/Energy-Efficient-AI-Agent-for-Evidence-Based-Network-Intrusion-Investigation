# Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation

A local LLM agent investigates network alerts. It runs real tools (traffic inspection, an intrusion detector, SHAP explanations, security-knowledge search) and must back every conclusion with evidence that can be traced and checked. The project also measures what an efficiency change saves and what it costs in quality.

The detector is trained on flows rebuilt from the original packet captures of [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) v4. Whole recordings are kept in one part of the data, so the test uses only recordings that were never used to build the model.

## Results so far
1. **Detector:** macro F1 of 0.807 on unseen recordings (95% interval 0.773 to 0.836). This is the second scoring of the test part; [Part 1](part1_intrusion_detection/README.md) explains why.
2. **Recent history did not clearly help overall.** Adding what the client did in the last 1, 10 and 60 seconds raised validation macro F1 from 0.760 to 0.875, but the test did not confirm it (0.807 with history, 0.850 without). It finds more floods but misses an unseen UDP scan.
3. **Agent:** 22 of 30 test alerts decided correctly, against 24 for the detector alone. The agent adds an explanation, an evidence trail and some caution: it left 6 alerts undecided, and the detector was wrong in 4 of them.
4. **Efficiency:** removing the closing summary cut energy per investigation by 14% (95% interval 7.5% to 19.9%), but investigations with fully valid evidence fell from 28 to 17 of 30. The saving is not worth it when the evidence matters.
5. **Tool failure:** when a required tool failed, the agent said so and gave no verdict in all 16 runs.

## Contents
| Path | Contents | Status |
|---|---|---|
| [PROTOCOL.md](PROTOCOL.md) | Split, rules and every later change | Kept up to date |
| [part1_intrusion_detection/](part1_intrusion_detection/) | Packets to flows, features, model selection, test | Done |
| [part2_agent/](part2_agent/) | Agent harness, four tools, knowledge collection | Done |
| [part3_justifications/](part3_justifications/) | Trace, evidence IDs, validation, rerun command, sample report | Done |
| [part4_evaluation/](part4_evaluation/) | Agent quality and energy comparison | Done, except the human review of the audit |
| [part5_demo/](part5_demo/) | Demo video | To do |
| [part6_report/](part6_report/) | Report | To do |
| [data/](data/) | Dataset notes and file checksums; captures and flows are not in git | |
| [archive/](archive/) | Earlier work: Version 1 (ready-made CSV) and the pilot | Finished |
| [References/](References/) | Background papers | |

## Notebooks
The notebooks show the work step by step, with their results saved. The scripts do the long calculations. Notebooks 02 to 05 need only files that are in git.

| Notebook | Shows |
|---|---|
| [01](part1_intrusion_detection/01_data_and_features.ipynb) | Data and feature engineering (needs the flows built from the captures) |
| [02](part1_intrusion_detection/02_model_selection_and_test.ipynb) | Model selection and test |
| [03](part2_agent/03_agent_walkthrough.ipynb) | One alert through the agent and its tools |
| [04](part3_justifications/04_evidence_checks.ipynb) | Whether the evidence of a report can be checked |
| [05](part4_evaluation/05_results.ipynb) | Quality and energy of the agent |

## Open steps
- [ ] Human review of the claim audit ([review sheet](part4_evaluation/audit/audit_review.xlsx))
- [ ] Demo video and report

## Run
Needs Python with [requirements.txt](requirements.txt), [tshark](https://www.wireshark.org/), [Ollama](https://ollama.com/) with `qwen3:14b`, and about 55 GB for the captures. Run everything from this folder.

```bash
pip install -r requirements.txt
ollama pull qwen3:14b

# Part 1
python part1_intrusion_detection/download.py                    # captures from Kaggle
python part1_intrusion_detection/make_flows.py train val test   # packets to flows
python part1_intrusion_detection/select_model.py                # choice on validation
python part1_intrusion_detection/validation_errors.py           # class table, errors on validation
python part1_intrusion_detection/final_test.py                  # test; stops if already scored

# Part 2
python part2_agent/prepare_inputs.py                            # detector cards, records, cases
python part2_agent/run_investigation.py rec-7906dc              # one investigation

# Part 3: repeat the tool calls of the sample investigation
python part3_justifications/rerun.py part3_justifications/sample

# Part 4
python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label my_run
python part4_evaluation/score.py my_run
python part4_evaluation/compare.py                              # comparison of the five runs
python part4_evaluation/measure_training.py                     # energy of detector training
```

The saved models, cases and results are in git, so Parts 2 to 4 work without the captures. The full agent runs are not in git, apart from the sample.

## Why there is an archive
Version 1 used the ready-made CSV of the dataset. It has no timestamps, and copies of one connection could end up in both training and test, so its macro F1 of 0.979 is probably too high. A pilot on the packet captures followed, and then the study in the main folders. See [archive/README.md](archive/README.md).

## Key references
- Yao et al., *ReAct*, ICLR 2023. [arXiv:2210.03629](https://arxiv.org/abs/2210.03629)
- Lundberg and Lee, *A Unified Approach to Interpreting Model Predictions*, 2017. [arXiv:1705.07874](https://arxiv.org/abs/1705.07874)
- Jacovi and Goldberg, *Towards Faithfully Interpretable NLP Systems*, ACL 2020. [arXiv:2004.03685](https://arxiv.org/abs/2004.03685)
- MITRE ATT&CK, [T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- CodeCarbon, [Methodology](https://mlco2.github.io/codecarbon/methodology.html)
