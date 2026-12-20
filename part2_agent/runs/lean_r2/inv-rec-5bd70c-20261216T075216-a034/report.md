# Incident report: rec-5bd70c

| | |
|---|---|
| Investigation | `inv-rec-5bd70c-20261216T075216-a034` |
| Started | 2026-12-16T07:52:16.061+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record rec-5bd70c was flagged as a potential brute force attack based on the trained intrusion detector and supporting evidence from the traffic inspection and SHAP explanation. The traffic inspection showed that the flow targeted port 22, which is commonly used for SSH and is a known target for brute force attacks. The SHAP explanation highlighted that the feature 'closed_normally' and 'dst_port' contributed to the prediction of 'bruteforce'. The retrieved knowledge supports that brute force attacks often target SSH on port 22.

## Key findings

- The destination port (22) is commonly used for SSH and is a known target for brute force attacks.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The flow was closed normally, which is a feature that supports the prediction of 'bruteforce' according to the SHAP explanation.
  - `OBS5.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The trained intrusion detector predicted the class 'bruteforce' with a score of 1.0, indicating a high confidence in this prediction.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP explanation showed that the feature 'closed_normally' and 'dst_port' contributed to the prediction of 'bruteforce'.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)

## Observed behaviour

The network flow record rec-5bd70c had a duration of 25.36 seconds, which is high for benign traffic. The client sent 31 packets and the server sent 35 packets, both of which are higher than 95% of benign flows. The flow was closed normally, which is a feature that supports the prediction of 'bruteforce'. The destination port was 22, which is commonly used for SSH and is a known target for brute force attacks.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The SHAP explanation showed that the feature 'closed_normally' and 'dst_port' contributed to the prediction of 'bruteforce'. The feature 'ip_proto', 'src_ip_bytes', and 'dst_ip_bytes' were neutral or opposing to the prediction.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.602: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 3479: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 4162: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The flow was closed normally, which is a feature that supports the prediction of 'bruteforce' according to the SHAP explanation. However, this is also a feature that is typical of benign traffic.

## Security interpretation

- Brute force attacks often target SSH on port 22.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The flow was closed normally, which is a feature that supports the prediction of 'bruteforce'.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)

## Alternative explanations

- The flow could be a legitimate SSH connection that was closed normally. However, the high number of packets sent by the client and server, and the destination port being 22, which is commonly used for SSH and is a known target for brute force attacks, support the prediction of 'bruteforce'.

## Limitations

- The trained intrusion detector may have weaknesses in predicting certain types of attacks, such as slow HTTP attacks or UDP floods. However, the prediction of 'bruteforce' is supported by the traffic inspection and SHAP explanation.

## Recommended response

The network flow record rec-5bd70c should be investigated further to confirm whether it is a brute force attack. This could involve checking the logs for any failed login attempts or other signs of brute force activity. If the flow is confirmed to be a brute force attack, appropriate measures should be taken to mitigate the attack and prevent further attempts.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-5bd70c"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-5bd70c"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-5bd70c", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, specifically related to the features that contributed to the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 1 | 3 |
| C5 | inspect_traffic | Check specific features that contributed to the prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-5bd70c", "features": ["closed_normally", "dst_port", "pkts_per_sec"]}` | ok | 0 | 3 |
| C6 | explain_prediction | Check the contribution of the 'benign' class to understand if there is a conflict in the prediction. | `{"record_id": "rec-5bd70c", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 8, tool calls: 6, tokens in/out: 47456/1346, wall-clock: 45.08 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP3.closed_normally supports, claim says opposes (claim: "The SHAP explanation showed that the feature 'closed_normally' and 'dst_port' contributed ")
  - shap_sign: SHAP3.dst_port supports, claim says opposes (claim: "The SHAP explanation showed that the feature 'closed_normally' and 'dst_port' contributed ")
- Whether each cited passage supports its claim is checked in the manual audit.
