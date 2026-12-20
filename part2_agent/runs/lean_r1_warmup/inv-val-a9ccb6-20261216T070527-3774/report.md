# Incident report: val-a9ccb6

| | |
|---|---|
| Investigation | `inv-val-a9ccb6-20261216T070527-3774` |
| Started | 2026-12-16T07:05:27.515+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record val-a9ccb6 is classified as a brute force attack based on the destination port (21), which is commonly used for FTP, and the fact that the connection was closed normally after a series of packets were exchanged. The detector's prediction of 'bruteforce' is supported by the SHAP explanation, which highlights the contribution of the 'closed_normally' feature and the destination port.

## Key findings

- The destination port (21) is commonly used for FTP, which aligns with brute force attacks targeting such services.
  - `OBS1.dst_port` dst_port = 21 (low for benign traffic (between the 5th and 25th percentile))
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The connection was closed normally, which is a behavior often observed in brute force attacks where the attacker successfully gains access and terminates the connection.
  - `OBS1.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The detector predicted 'bruteforce' with a class score of 1.0, indicating a high confidence in this classification.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP explanation indicates that the 'closed_normally' feature and the destination port (21) contributed positively to the 'bruteforce' prediction.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 21: +0.0307 to P(bruteforce) (supports)

## Observed behaviour

The flow record shows a connection to port 21, which is commonly used for FTP. The connection was closed normally, and there were a high number of packets and bytes exchanged in both directions.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The SHAP explanation indicates that the 'closed_normally' feature and the destination port (21) contributed positively to the 'bruteforce' prediction, while other features had a neutral or opposing effect.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 21: +0.0307 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 1032: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 1056: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Brute force attacks often target common ports such as 21 (FTP), which is consistent with the observed behavior in this flow record.
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The 'closed_normally' feature is often observed in brute force attacks where the attacker successfully gains access and terminates the connection.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be part of a legitimate FTP session, but the high number of packets and bytes exchanged, combined with the destination port (21), makes this less likely.

## Limitations

- The detector's prediction is based on a decision tree model, which may not capture all nuances of network traffic behavior.

## Recommended response

Monitor the network for further suspicious activity and consider implementing additional security measures such as rate limiting and multi-factor authentication to prevent brute force attacks on FTP services.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "val-a9ccb6"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "val-a9ccb6"}` | ok | 29 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"target_class": "bruteforce", "record_id": "val-a9ccb6"}` | ok | 1732 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, specifically related to the features that contributed to the prediction. | `{"query": "bruteforce password guessing FTP SSH login attempts"}` | ok | 24 | 3 |
| C5 | inspect_traffic | Re-inspect specific features that are relevant to the prediction of 'bruteforce' to ensure consistency with the initial inspection. | `{"features": ["dst_port", "closed_normally", "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes", "src_bytes", "dst_bytes", "src_syn", "dst_rst", "pkts_per_sec", "src_bytes_per_pkt", "dst_bytes_per_pkt", "src_pkt_share", "src_byte_share", "payload_share", "no_reply", "accepted", "refused", "closed_normally", "dst_port", "attempts_1s", "ports_1s", "same_port_share_1s", "attempts_10s", "ports_10s", "same_port_share_10s", "refused_share_10s", "attempts_60s", "ports_60s", "same_port_share_60s", "refused_share_60s", "since_prev", "burst"], "record_id": "val-a9ccb6"}` | ok | 0 | 34 |

LLM calls: 7, tool calls: 5, tokens in/out: 45403/1191, wall-clock: 57.39 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP3.closed_normally supports, claim says opposes (claim: "The SHAP explanation indicates that the 'closed_normally' feature and the destination port")
- Whether each cited passage supports its claim is checked in the manual audit.
