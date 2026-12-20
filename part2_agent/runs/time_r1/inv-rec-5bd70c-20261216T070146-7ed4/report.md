# Incident report: rec-5bd70c

| | |
|---|---|
| Investigation | `inv-rec-5bd70c-20261216T070146-7ed4` |
| Started | 2026-12-16T07:01:46.508+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record rec-5bd70c was flagged as a potential brute force attack based on the intrusion detector's prediction and the observed traffic features. The detector's prediction was supported by features such as the connection being closed normally and the destination port being 22, which is commonly used for SSH. The observed traffic showed a high number of packets and bytes sent by both the client and the server, which is typical of brute force attacks where multiple login attempts are made. The knowledge retrieved supports the interpretation that brute force attacks often target 22

## Key findings

- The destination port is 22, which is commonly used for SSH and is a common target for brute force attacks.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The connection was closed normally, which is a feature that supports the prediction of brute force attacks.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The number of packets and bytes sent by both the client and the server is high, which is typical of brute force attacks.
  - `OBS1.src_pkts` src_pkts = 31 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 35 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 3479 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 4162 (high for benign traffic (between the 75th and 95th percentile))
- The intrusion detector predicted the class as 'bruteforce' with a score of 1.0.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}

## Observed behaviour

The network flow record shows a high number of packets and bytes sent by both the client and the server, with the connection being closed normally. The destination port is 22, which is commonly used for SSH.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The model's prediction of 'bruteforce' is supported by the features 'closed_normally', 'dst_port', and 'pkts_per_sec'. The features 'ip_proto', 'src_ip_bytes', and 'dst_ip_bytes' did not contribute to the prediction.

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

- none reported

## Security interpretation

- Brute force attacks often target common ports such as 22 (SSH).
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- Brute force attacks involve repeated login attempts, which can be identified by high packet and byte counts.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The high number of packets and bytes could be due to legitimate traffic, but the destination port and the closed connection are more indicative of a brute force attack.

## Limitations

- The intrusion detector's prediction is based on the features of the network flow record and may not account for all possible scenarios.

## Recommended response

Monitor the network flow for further suspicious activity and consider implementing additional security measures to prevent brute force attacks, such as rate limiting and multi-factor authentication for SSH services on port 22.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-5bd70c"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-5bd70c"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-5bd70c", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, specifically related to the features that contributed to the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31547/1162, wall-clock: 38.95 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
