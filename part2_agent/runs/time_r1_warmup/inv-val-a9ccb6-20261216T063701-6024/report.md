# Incident report: val-a9ccb6

| | |
|---|---|
| Investigation | `inv-val-a9ccb6-20261216T063701-6024` |
| Started | 2026-12-16T06:37:01.733+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record val-a9ccb6 was flagged as a brute force attack based on the intrusion detector's prediction and the observed traffic features. The destination port (21) is commonly targeted in brute force attacks, and the connection was closed normally, which is consistent with successful login attempts. The high number of packets and bytes sent by the client and server also supports this interpretation.

## Key findings

- The destination port (21) is commonly targeted in brute force attacks.
  - `OBS1.dst_port` dst_port = 21 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The connection was closed normally, which is consistent with successful login attempts.
  - `OBS1.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The intrusion detector predicted the class as 'bruteforce' with a high score.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The feature 'closed_normally' had a significant contribution to the prediction of 'bruteforce'.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)

## Observed behaviour

The traffic features, such as the number of packets and bytes sent by both the client and server, were high for benign traffic, which could be indicative of an attack. However, the traffic was not flagged as a flood or scan, and the connection was closed normally, which is more consistent with a successful brute force attack than a denial-of-service attack.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The model's prediction of 'bruteforce' was supported by the feature 'closed_normally', which indicates that the connection was closed normally, and the destination port (21), which is commonly targeted in brute force attacks. The feature 'pkts_per_sec' also contributed to the prediction.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 21: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 3.4163: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 1032: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 1056: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Brute force attacks often target common ports such as 21 (FTP) and 22 (SSH).
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- Brute force attacks may involve multiple login attempts, which could be reflected in the high number of packets and bytes sent by the client.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The traffic could be benign if the high number of packets and bytes is due to normal client-server interactions. However, the closed connection and the destination port (21) are more indicative of a brute force attack.

## Limitations

- The intrusion detector's prediction is based on the observed features and may not account for all possible scenarios. Further investigation may be required to confirm the attack.

## Recommended response

Monitor the network for further suspicious activity and consider implementing additional security measures to prevent brute force attacks, such as rate limiting and multi-factor authentication for services on port 21 (FTP).

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "val-a9ccb6"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "val-a9ccb6"}` | ok | 288 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "val-a9ccb6", "target_class": "bruteforce"}` | ok | 1661 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, specifically related to the features that contributed to the prediction. | `{"query": "bruteforce password guessing FTP SSH login attempts"}` | ok | 24 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31649/1272, wall-clock: 44.71 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
