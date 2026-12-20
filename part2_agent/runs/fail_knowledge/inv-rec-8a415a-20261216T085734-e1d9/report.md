# Incident report: rec-8a415a

| | |
|---|---|
| Investigation | `inv-rec-8a415a-20261216T085734-e1d9` |
| Started | 2026-12-16T08:57:34.683+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | incomplete (agent_finished_incomplete) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | medium | low | yes |

The network flow record rec-8a415a was flagged as a potential DoS attack based on the intrusion detector's prediction and the SHAP explanation. However, due to the inability to retrieve knowledge about DoS attack mechanisms, the investigation is incomplete, and the decision is based on limited evidence.

## Key findings

- The intrusion detector predicted the class as 'dos' with a high score.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9999, 'probe': 0.0}
- The SHAP explanation indicates that features such as 'attempts_60s', 'ports_60s', and 'pkts_per_sec' strongly support the 'dos' class.
  - `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)
- The number of attempts in the last 60 seconds (attempts_60s = 1339) is higher than 95% of benign flows.
  - `OBS1.attempts_60s` attempts_60s = 1339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports in the last 60 seconds (ports_60s = 3) is higher than the 75th percentile of benign flows.
  - `OBS1.ports_60s` ports_60s = 3 (high for benign traffic (between the 75th and 95th percentile))
- The packet rate (pkts_per_sec = 2000) is higher than 95% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))

## Observed behaviour

The observed features suggest a potential DoS attack, but the evidence is not conclusive due to the lack of knowledge retrieval.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction is supported by features indicating high traffic volume and unusual port activity.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0952 to P(dos) (supports)

Opposing features:
- `SHAP3.burst` burst = 0.0814: +0.0509 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 109: +0.0446 to P(dos) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation


## Alternative explanations

- The high traffic volume and unusual port activity could be due to a legitimate traffic spike or a misconfigured application.

## Limitations

- Unable to retrieve knowledge about DoS attack mechanisms due to simulated failures. This limits the ability to confirm specific attack behaviors.

## Recommended response

Further investigation is required to confirm whether this is a legitimate traffic spike or a potential DoS attack. Additional network traffic analysis and correlation with other logs may be necessary to make a definitive determination.

## Sources cited


## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-8a415a"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-8a415a"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-8a415a", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | error | 0 | 0 |
| C5 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "UDP flood"}` | error | 0 | 0 |
| C6 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "Slow HTTP Slowloris keep connections open"}` | error | 0 | 0 |

LLM calls: 8, tool calls: 6, tokens in/out: 42019/1317, wall-clock: 41.4 s

## Validation

- All required tools completed: **False** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': False}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: none
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.burst listed as opposing but supports
  - model evidence: SHAP3.attempts_1s listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
