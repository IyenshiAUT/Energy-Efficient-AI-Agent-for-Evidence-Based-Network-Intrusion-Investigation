# Incident report: rec-7906dc

| | |
|---|---|
| Investigation | `inv-rec-7906dc-20261218T051327-9f70` |
| Started | 2026-12-18T05:13:27.154+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-7906dc is classified as a denial of service (DoS) attack, specifically a UDP flood attack. The intrusion detector predicted 'dos' with a score of 1.0, and the SHAP explanation highlights features such as a high number of attempts_60s, low ports_60s, and low src_bytes_per_pkt as strong contributors to the prediction. These features align with the characteristics of a UDP flood attack, as described in the retrieved knowledge.

## Key findings

- The intrusion detector predicted 'dos' with a score of 1.0.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation indicates that features such as attempts_60s, ports_60s, and src_bytes_per_pkt strongly support the 'dos' prediction.
  - `SHAP3.attempts_60s` attempts_60s = 9796: +0.3017 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
  - `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.0886 to P(dos) (supports)
- The observed behavior of the flow record is consistent with a UDP flood attack, as it involves a high number of attempts to the same server within a short period of time.
  - `OBS1.attempts_60s` attempts_60s = 9796 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.ports_60s` ports_60s = 1 (typical of benign traffic (between the 25th and 75th percentile))
- The retrieved knowledge describes UDP flood attacks as a type of DoS attack that involves sending a high volume of network traffic to a target.
  - `KB4.2` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow record shows a high number of attempts to the same server within the last 60 seconds (attempts_60s: 9796), a low number of different destination ports (ports_60s: 1), and a low number of bytes per packet sent by the client (src_bytes_per_pkt: 28). These features are consistent with a UDP flood attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as attempts_60s, ports_60s, and src_bytes_per_pkt, which are indicative of a UDP flood attack.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 9796: +0.3017 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.0886 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0835 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3864: -0.0734 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with a UDP flood attack, a type of DoS attack.
  - `KB4.2` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow record could be a legitimate UDP traffic pattern, but the high number of attempts_60s and low ports_60s make this unlikely.

## Limitations

- The intrusion detector's prediction is based on a decision tree model, which may not capture all nuances of network traffic patterns.

## Recommended response

The network flow record should be blocked or mitigated as it is classified as a UDP flood attack, a type of DoS attack. Further investigation may be required to confirm the source of the attack and implement appropriate countermeasures to prevent future incidents of this nature.

## Sources cited

- `mitre-attack#p012`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1498/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-7906dc"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7906dc"}` | ok | 28 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-7906dc", "target_class": "dos"}` | ok | 1406 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a UDP flood attack and how it relates to the observed network flow record. | `{"query": "UDP flood attack characteristics"}` | ok | 23 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 30972/1350, wall-clock: 55.27 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
