# Incident report: rec-5bd70c

| | |
|---|---|
| Investigation | `inv-rec-5bd70c-20261216T084621-d1d2` |
| Started | 2026-12-16T08:46:21.679+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record rec-5bd70c was flagged as a potential brute force attack. The intrusion detector predicted 'bruteforce' with a score of 1.0, and the SHAP explanation highlighted features such as 'closed_normally' and 'dst_port' as significant contributors to this prediction. The destination port 22 is commonly associated with SSH, which is a known target for brute force attacks.

## Key findings

- The flow uses TCP (ip_proto=6) and targets port 22, which is commonly used for SSH and is a known target for brute force attacks.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The intrusion detector predicted the class as 'bruteforce' with a score of 1.0.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP explanation indicates that 'closed_normally' (value=1) and 'dst_port' (value=22) were the most significant features supporting the 'bruteforce' prediction.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- The retrieved knowledge confirms that port 22 is commonly targeted for brute force attacks, such as password guessing against SSH.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow involved a significant number of packets and bytes in both directions, lasted for 25.36 seconds, and was accepted by the server before closing normally. The destination port was 22, which is commonly used for SSH.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The model's prediction of 'bruteforce' was primarily supported by the 'closed_normally' feature and the destination port being 22. Other features had a neutral or minimal impact on the prediction.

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

- Port 22 is commonly targeted for brute force attacks, such as password guessing against SSH.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be part of a legitimate SSH session, but the high number of packets and bytes, combined with the destination port being 22, makes a brute force attack more likely.

## Limitations

- The detector's prediction is based on a single flow and does not consider the broader context of other flows.
- The model may not distinguish between legitimate SSH traffic and brute force attacks with high accuracy in all cases.

## Recommended response

Monitor the source IP address for further suspicious activity and consider implementing rate limiting or multi-factor authentication for SSH to mitigate potential brute force attacks.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-5bd70c"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-5bd70c"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-5bd70c", "target_class": "bruteforce"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the 'bruteforce' class and its characteristics to better understand the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24859/1274, wall-clock: 39.25 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
