# Incident report: rec-f8ff00

| | |
|---|---|
| Investigation | `inv-rec-f8ff00-20261216T084146-d7c1` |
| Started | 2026-12-16T08:41:46.444+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | high | high | no |

The network flow record rec-f8ff00 was flagged as a 'bruteforce' attack based on the trained intrusion detector's prediction and the SHAP explanation. The destination port (22) is commonly used for SSH, which aligns with the characteristics of brute force attacks as described in the retrieved knowledge.

## Key findings

- The destination port (22) is commonly used for SSH, which is a target for brute force attacks.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The trained intrusion detector predicted the class as 'bruteforce' with a score of 1.0.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP explanation indicates that the feature 'closed_normally' (value=1) had the highest contribution to the prediction of 'bruteforce', followed by 'dst_port' (value=22).
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)

## Observed behaviour

The flow uses TCP (ip_proto=6), has a duration of 24.04 seconds, and involves a significant number of packets and bytes in both directions. The destination port is 22, which is commonly used for SSH. The flow was accepted by the server and closed normally.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The SHAP explanation indicates that the feature 'closed_normally' (value=1) had the highest contribution to the prediction of 'bruteforce', followed by 'dst_port' (value=22).

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 1.7887: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 2495: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 3298: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- SSH (port 22) is a common target for password guessing attacks.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations


## Limitations

- The detector uses dst_port, which may be a shortcut feature. However, the observed behavior (closed_normally=1, dst_port=22) aligns with the characteristics of brute force attacks.

## Recommended response

Investigate the source IP address and monitor for further suspicious activity related to SSH brute force attempts. Consider implementing rate limiting or multi-factor authentication for SSH access to mitigate potential threats.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-f8ff00"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-f8ff00"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-f8ff00", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'bruteforce' class and its characteristics to better understand the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24794/1139, wall-clock: 36.24 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 5; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
