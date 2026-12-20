# Incident report: rec-be74d2

| | |
|---|---|
| Investigation | `inv-rec-be74d2-20261216T082956-ed07` |
| Started | 2026-12-16T08:29:56.889+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-be74d2 is classified as a DoS attack based on the observed features, the detector's prediction, and the SHAP analysis. The flow has a high number of packets and bytes sent by both the client and the server, and the server sent a large number of RST packets. The detector predicted the class as 'dos' with a high score, and the SHAP analysis shows that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class prediction. The retrieved knowledge supports the interpretation that high packet rates and RST packets are common

## Key findings

- The flow has a high number of packets and bytes sent by both the client and the server, which is significantly higher than the 95th percentile of benign traffic.
  - `OBS1.src_pkts` src_pkts = 20075 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 20084 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 803000 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 803360 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent a large number of RST packets (20084), which is also higher than the 95th percentile of benign traffic.
  - `OBS1.dst_rst` dst_rst = 20084 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'dos' with a high score of 0.9991.
  - `DET2` predicted dos, scores {'benign': 0.0007, 'bruteforce': 0.0, 'dos': 0.9991, 'probe': 0.0002}
- The SHAP analysis shows that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class prediction.
  - `SHAP3.dst_rst` dst_rst = 20084: +0.1728 to P(dos) (supports)
  - `SHAP3.src_ip_bytes` src_ip_bytes = 803000: +0.1642 to P(dos) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1915 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.0239 to P(dos) (supports)
- The retrieved knowledge supports the interpretation that high packet rates and RST packets are indicative of DoS attacks.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [mitre-attack#p020] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.3` [rfc4987#p023] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a high number of packets and bytes sent by both the client and the server, and the server sent a large number of RST packets. The duration of the flow is also higher than the 75th percentile of benign traffic, indicating a long-lasting connection.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP analysis shows that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class prediction.

Supporting features:
- `SHAP3.dst_rst` dst_rst = 20084: +0.1728 to P(dos) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 803000: +0.1642 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1915 to P(dos) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.0239 to P(dos) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 123: -0.0122 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- High packet rates and RST packets are indicative of DoS attacks.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [mitre-attack#p020] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.3` [rfc4987#p023] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic with high packet rates and RST packets, but the evidence strongly supports the DoS attack classification.

## Limitations

- The detector uses dst_port, which may not be the most reliable feature for this classification. However, the other features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class prediction.

## Recommended response

The network flow record rec-be74d2 is classified as a DoS attack. It is recommended to investigate further and take appropriate measures to mitigate the potential impact of the attack on the network and systems involved.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `mitre-attack#p020`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1499/001
- `rfc4987#p023`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it is benign or an attack. | `{"record_id": "rec-be74d2"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-be74d2"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-be74d2", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'dos' class and the features that support it, such as high packet rates and RST packets. | `{"query": "TCP SYN flood half-open connections, UDP flood, high packet rate, RST packets in DoS attacks"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24370/1453, wall-clock: 43.36 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p020, rfc4732#p013, rfc4987#p023
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
