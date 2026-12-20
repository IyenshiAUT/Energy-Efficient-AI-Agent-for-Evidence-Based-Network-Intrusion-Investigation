# Incident report: rec-be74d2

| | |
|---|---|
| Investigation | `inv-rec-be74d2-20261216T080124-14ff` |
| Started | 2026-12-16T08:01:24.627+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-be74d2 is classified as a DoS attack based on the observed features, the intrusion detector's prediction, and the SHAP explanation. The high packet rate, the refusal of the connection by the server, and the retrieved knowledge about TCP SYN flood attacks support this classification.

## Key findings

- The flow has a very high number of packets and bytes sent by both the client and the server, which is significantly higher than the 95th percentile of benign traffic.
  - `OBS1.src_pkts` src_pkts = 20075 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 20084 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 803000 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 803360 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has a high packet rate (pkts_per_sec), which is also above the 95th percentile of benign traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 1896.7891 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (123) is low for benign traffic, and the server refused the connection (refused = 1), which is rare in benign traffic.
  - `OBS1.dst_port` dst_port = 123 (low for benign traffic (between the 5th and 25th percentile))
  - `OBS1.refused` refused = 1 (3.8% of benign training flows have the value 1)
- The trained intrusion detector predicted the class as 'dos' with a high score of 0.9999, indicating a strong confidence in the prediction.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9999, 'probe': 0.0}
- The SHAP values indicate that the high packet rate (pkts_per_sec), the fact that the connection was not closed normally (closed_normally = 0), and the number of different ports in the last 60 seconds (ports_60s = 2) are the main features supporting the 'dos' prediction.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.3214 to P(dos) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1723 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 2: +0.1680 to P(dos) (supports)
- The retrieved knowledge about TCP SYN flood attacks supports the prediction. These attacks involve sending a large number of SYN packets to overwhelm the server's resources, which is consistent with the observed high packet rate and the refusal of the connection by the server.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a very high number of packets and bytes sent by both the client and the server, a high packet rate, and the server refused the connection.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The high packet rate, the fact that the connection was not closed normally, and the number of different ports in the last 60 seconds are the main features supporting the 'dos' prediction. The IP protocol and the number of attempts in the last 60 seconds are features that oppose the 'dos' prediction.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.3214 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1723 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 2: +0.1680 to P(dos) (supports)
- `SHAP3.src_pkts` src_pkts = 20075: +0.0848 to P(dos) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: -0.0740 to P(dos) (opposes)
- `SHAP3.attempts_60s` attempts_60s = 2: -0.0457 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with a TCP SYN flood attack, where the attacker sends a large number of SYN packets to overwhelm the server's resources.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic spike, but the high packet rate and the refusal of the connection by the server make this unlikely.

## Limitations

- The intrusion detector's prediction is based on the observed features and may not account for all possible scenarios.
- The retrieved knowledge about TCP SYN flood attacks is general and may not apply to this specific flow.

## Recommended response

The network flow record rec-be74d2 is classified as a DoS attack. It is recommended to investigate further and take appropriate measures to mitigate the attack, such as blocking the source IP address or implementing rate limiting on the server side.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-be74d2"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-be74d2"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-be74d2", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31388/1607, wall-clock: 50.26 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
