# Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation

A lightweight, locally run LLM agent that investigates network intrusion alerts. It calls real tools (traffic inspection, an intrusion detector, a model explainer, and security-knowledge retrieval) and justifies each conclusion with evidence that can be traced and checked. The project also measures how much an efficiency improvement saves in resources and what it costs in investigation quality.

> **Status:** setup only. The repository currently holds the exercise brief and reference papers. Source code, results and the report have not been added yet. The sections marked *Planned* describe what the finished repository must contain.

**Deadline:** 20 December 2026, 23:59 (Ireland time)

---

## Repository contents

| Path | Description |
|------|-------------|
| [Code_Exercise_Evidence_Based_Network_Security_Agent.pdf](Code_Exercise_Evidence_Based_Network_Security_Agent.pdf) | The full exercise brief: tasks, requirements and assessment criteria |
| [References/1705.07874v2.pdf](References/1705.07874v2.pdf) | Lundberg & Lee (2017), *A Unified Approach to Interpreting Model Predictions* (SHAP) |
| [References/2004.03685v3.pdf](References/2004.03685v3.pdf) | Jacovi & Goldberg (ACL 2020), *Towards Faithfully Interpretable NLP Systems* |
| [References/2210.03629v3.pdf](References/2210.03629v3.pdf) | Yao et al. (ICLR 2023), *ReAct: Synergizing Reasoning and Acting in Language Models* |

---

## Project overview

The work has six parts.

### 1. Intrusion detection model
- **Dataset:** [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd). Record the dataset version, the files used and any sampling.
- **Classes:** benign traffic plus at least three attack classes.
- **Preprocessing:** handle missing values, categorical features and class imbalance. Fit preprocessing and the benign reference statistics on the training split only.
- **Split:** separate train, validation and test sets in a way that limits duplicate, session and temporal leakage.
- **Model:** one lightweight detector, such as a Random Forest or a small neural network.
- **Metrics:** accuracy, precision, recall, macro F1, per-class F1 and a confusion matrix.

### 2. Tool-using agent
An agent harness registers and runs the tools, keeps the investigation state, enforces budgets (tool calls, tokens and wall-clock time) and records every call. The agent chooses which tools to call, in what order and with what arguments, and decides on follow-up calls based on earlier results.

| Tool | Returns |
|------|---------|
| **Inspect traffic** | Record IDs, observed feature values, and comparisons with the benign reference |
| **Run intrusion detector** *(required)* | Predicted class, class scores, and model identifier |
| **Explain prediction** | Target class, features and their values, and each feature's contribution (SHAP or another justified method) |
| **Retrieve security knowledge** | Passages, source titles, URLs or bibliographic records, and passage IDs from a local corpus |

**Constraints:**
- Use only open-weight models with documented licences, run locally. This covers the agent, baselines, embeddings and any judge model.
- Proprietary models (ChatGPT, Claude, Gemini) must not act as the agent, a baseline, a judge or a live backend. They may be used as coding assistants during development.
- The agent must never see test labels, fields derived from labels, or filenames that reveal the true class.

### 3. Verifiable justifications
- Each tool call is logged as it happens: investigation ID, call ID, tool name, arguments, timestamp, status, duration, and the result (or a path to a saved result file).
- Every observation, prediction, explanation and retrieved passage gets an **evidence ID**.
- Traces are exported as JSON or JSONL.
- A **validator** checks that all required tools completed and that every cited evidence ID points to a real result.
- The final assessment gives a decision (benign, attack or insufficient evidence), the suspected class, severity, key findings, citations, alternative explanations, limitations and a recommended response.

### 4. Evaluation
- At least 20 held-out cases covering every selected class, including difficult and misclassified examples.
- Agent decision accuracy, macro F1, false-positive rate, and abstention rate.
- Rate of investigations that completed every required tool, rate of evidence references that resolve, and unsupported-claim rate.
- Manual audits of representative cases.
- A diagnostic experiment that removes evidence or makes a tool fail, reported separately from the standard runs.
- **Efficiency comparison:** a baseline against an improved configuration (for example a quantised model, caching, or less context). Compare latency, tokens, call counts, peak memory and energy per investigation, for example measured with [CodeCarbon](https://mlco2.github.io/codecarbon/methodology.html).

### 5. Demo video
At most 5 minutes, showing a live investigation end to end with the tool calls, evidence, final assessment, validation result and resource comparison.

### 6. Report
At most 6 pages: introduction, scientific background, methodology (with an architecture figure), results, and discussion.

---

## Planned repository layout

*Planned.* This is a suggested structure, not code that exists yet.

```
.
├── README.md
├── requirements.txt         # pinned dependency versions
├── configs/                 # agent, model, budget and prompt configuration
├── data/                    # dataset preparation scripts (raw data is not committed)
├── detector/                # training and evaluation of the intrusion detector
├── agent/
│   ├── harness.py           # tool registry, state, budgets, tracing
│   └── tools/               # inspect_traffic, run_detector, explain, retrieve_knowledge
├── knowledge/               # local security corpus and retrieval index
├── evaluation/              # held-out case set, metrics, audits, efficiency runs
├── outputs/
│   ├── traces/              # JSON/JSONL execution traces
│   ├── reports/             # sample incident report and machine-readable assessment
│   └── energy/              # raw resource and energy logs
├── report/                  # final written report
└── References/              # background papers
```

---

## Submission checklist

- [ ] Main report (at most 6 pages), with links to this repository and the demo video
- [ ] One sample incident report, its machine-readable assessment, and the matching trace with the results it references
- [ ] Source code with pinned dependency versions
- [ ] Model download links and licences, configuration files and prompts
- [ ] Dataset preparation instructions
- [ ] List of knowledge sources
- [ ] Commands to train, evaluate and rerun the sample investigation
- [ ] Baseline and improved-configuration results with raw resource or energy logs

---

## Key references

- Yao et al., *ReAct: Synergizing Reasoning and Acting in Language Models*, ICLR 2023. [arXiv:2210.03629](https://arxiv.org/abs/2210.03629)
- Lundberg & Lee, *A Unified Approach to Interpreting Model Predictions*, NeurIPS 2017. [arXiv:1705.07874](https://arxiv.org/abs/1705.07874)
- Jacovi & Goldberg, *Towards Faithfully Interpretable NLP Systems*, ACL 2020. [arXiv:2004.03685](https://arxiv.org/abs/2004.03685)
- MITRE ATT&CK, [T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- CodeCarbon, [Methodology](https://mlco2.github.io/codecarbon/methodology.html)
