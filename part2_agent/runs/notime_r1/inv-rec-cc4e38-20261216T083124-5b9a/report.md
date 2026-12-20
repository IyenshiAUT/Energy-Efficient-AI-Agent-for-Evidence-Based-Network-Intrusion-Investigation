# Incident report: rec-cc4e38

| | |
|---|---|
| Investigation | `inv-rec-cc4e38-20261216T083124-5b9a` |
| Started | 2026-12-16T08:31:24.970+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | high | high | no |

The network flow record rec-cc4e38 is classified as a brute force attack based on the observed features, the detector's prediction, and the retrieved knowledge.

## Key findings

- The destination port is 22, which is a common port for SSH and is often targeted in brute force attacks.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
- The trained intrusion detector predicted the class as 'bruteforce' with a score of 1.0, indicating a high confidence in this prediction.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP values indicate that the feature 'closed_normally' (value 1) and 'dst_port' (value 22) contributed positively to the prediction of 'bruteforce'.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- The retrieved knowledge supports the prediction of 'bruteforce'. The knowledge from MITRE ATT&CK indicates that adversaries may guess passwords to attempt access to accounts, and that common services targeted in brute force attacks include SSH (port 22).
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow has a duration of 26 seconds, which is high for benign traffic (between the 75th and 95th percentile). The number of packets sent by both the client and the server (31 and 35 respectively) is higher than 95% of benign flows. The payload bytes sent by both the client and the server (1819 and 2298 respectively) are also high for benign traffic.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The model's prediction of 'bruteforce' is supported by the features 'closed_normally', 'dst_port', and 'pkts_per_sec'. The features 'ip_proto', 'src_ip_bytes', and 'dst_ip_bytes' did not contribute to the prediction.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.5302: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 3499: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 4162: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The destination port 22 is a common target for brute force attacks.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- Adversaries may guess passwords to attempt access to accounts, and common services targeted in brute force attacks include SSH (port 22).
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be a legitimate SSH session, but the high number of packets and bytes sent by both the client and the server, along with the destination port 22, are more indicative of a brute force attack.

## Limitations

- The detector's prediction is based on the observed features, and the SHAP values indicate that the feature 'closed_normally' and 'dst_port' contributed positively to the prediction of 'bruteforce'.

## Recommended response

The network flow record rec-cc4e38 is classified as a brute force attack. It is recommended to investigate further and take appropriate measures to mitigate the attack, such as blocking the source IP address and monitoring for further suspicious activity on port 22.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it is benign or an attack. | `{"record_id": "rec-cc4e38"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-cc4e38"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-cc4e38", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'bruteforce' class and its characteristics to validate the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24987/1511, wall-clock: 45.4 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
