# Incident report: rec-0a7e51

| | |
|---|---|
| Investigation | `inv-rec-0a7e51-20261216T084404-8e2f` |
| Started | 2026-12-16T08:44:04.504+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-0a7e51 is classified as a DoS attack based on the high number of packets and bytes sent by both the client and the server, the high packet rate, and the large number of RST packets sent by the server. These features are highly anomalous and suggest potential malicious activity. The trained intrusion detector predicted the class as 'dos' with a high score of 0.9991, and the SHAP analysis showed that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class.

## Key findings

- The flow has a high number of packets and bytes sent by both the client and the server, with a high packet rate (956.338 packets per second).
  - `OBS1.src_pkts` src_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 641320 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 641320 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent a large number of RST packets (16033), which is above the 95th percentile for benign traffic.
  - `OBS1.dst_rst` dst_rst = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'dos' with a high score of 0.9991.
  - `DET2` predicted dos, scores {'benign': 0.0007, 'bruteforce': 0.0, 'dos': 0.9991, 'probe': 0.0002}
- The SHAP analysis showed that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class.
  - `SHAP3.dst_rst` dst_rst = 16033: +0.1728 to P(dos) (supports)
  - `SHAP3.src_ip_bytes` src_ip_bytes = 641320: +0.1642 to P(dos) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1915 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 956.338: +0.0239 to P(dos) (supports)
- The retrieved knowledge supports the interpretation of the 'dos' class. It explains that high packet rates, RST floods, and TCP SYN floods are common in DoS attacks.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [mitre-attack#p020] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.3` [rfc4987#p023] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a high number of packets and bytes sent by both the client and the server, with a high packet rate (956.338 packets per second). The server sent a large number of RST packets (16033), which is above the 95th percentile for benign traffic. The destination port is 22, which is below the 25th percentile for benign traffic.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP analysis showed that features such as dst_rst, src_ip_bytes, closed_normally, and pkts_per_sec strongly support the 'dos' class. The dst_port feature slightly opposes the 'dos' class, but its contribution is minimal compared to the others.

Supporting features:
- `SHAP3.dst_rst` dst_rst = 16033: +0.1728 to P(dos) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 641320: +0.1642 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1915 to P(dos) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 956.338: +0.0239 to P(dos) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 22: -0.0122 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- High packet rates, RST floods, and TCP SYN floods are common in DoS attacks.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [mitre-attack#p020] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.3` [rfc4987#p023] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic with high packet rate, but the high number of RST packets and the high number of packets and bytes sent by both the client and the server suggest potential malicious activity.

## Limitations

- The detector uses dst_port. In its training data, SYN and TCP-ACK floods target port 123 and brute force targets ports 21 and 22. If the prediction rests mainly on dst_port, check the behaviour features (accepted, refused, closed_normally, packets and bytes in each direction, duration) before making

## Recommended response

The network flow record rec-0a7e51 is classified as a DoS attack. The high number of packets and bytes sent by both the client and the server, the high packet rate, and the large number of RST packets sent by the server are consistent with a DoS attack. The trained intrusion detector predicted the class as 'dos' with a high score of 0.9991, and the SHAP analysis showed that features such as dst_r.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `mitre-attack#p020`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1499/001
- `rfc4987#p023`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-0a7e51"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-0a7e51"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-0a7e51", "target_class": "dos"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the 'dos' class and the features that support it, such as high packet rates and RST packets. | `{"query": "TCP SYN flood half-open connections, UDP flood, high packet rate, RST packets in DoS attacks"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24420/1675, wall-clock: 49.38 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p020, rfc4732#p013, rfc4987#p023
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 956.338 is in the run's evidence but not in the cited items (claim: "The flow has a high number of packets and bytes sent by both the client and the server, wi")
- Whether each cited passage supports its claim is checked in the manual audit.
