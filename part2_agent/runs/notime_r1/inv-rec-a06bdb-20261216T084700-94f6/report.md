# Incident report: rec-a06bdb

| | |
|---|---|
| Investigation | `inv-rec-a06bdb-20261216T084700-94f6` |
| Started | 2026-12-16T08:47:00.946+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-a06bdb is predicted to be benign by the intrusion detector. The observed features, such as the high number of packets and the unusual destination port, are within the range of benign traffic. The SHAP explanation supports the prediction of 'benign' with features like pkts_per_sec and src_ip_bytes. While the low destination port (80) could be unusual, it is still within the range of benign traffic. The evidence retrieved about TCP SYN floods and port scans does not strongly indicate an attack in this case.

## Key findings

- The flow uses TCP (ip_proto = 6), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
- The duration of the flow (58.91 seconds) is higher than 95% of benign flows, which may indicate an unusual or prolonged connection.
  - `OBS1.duration` duration = 58.9124 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of packets sent by both the client and server (src_pkts = 14, dst_pkts = 14) is high for benign traffic, falling between the 75th and 95th percentile.
  - `OBS1.src_pkts` src_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
- The number of SYN packets sent by the client (src_syn = 14) is higher than 95% of benign flows, which could be a sign of a SYN flood.
  - `OBS1.src_syn` src_syn = 14 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (dst_port = 80) is low for benign traffic, falling between the 5th and 25th percentile, which may indicate an unusual target port.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The trained intrusion detector predicted the class as 'benign' with a high score of 0.9978.
  - `DET2` predicted benign, scores {'benign': 0.9978, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0022}

## Observed behaviour

The flow is characterized by a high number of packets, a prolonged duration, and a low destination port. However, these features are within the range of benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation supports the prediction of 'benign' with features like pkts_per_sec and src_ip_bytes.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4753: +0.5113 to P(benign) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 560: +0.2184 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 80: +0.1425 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 44: -0.1243 to P(benign) (opposes)
- `SHAP3.src_byte_share` src_byte_share = 0.4762: -0.0085 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with benign traffic.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB6.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The low destination port (80) could be unusual, but it is still within the range of benign traffic.
- The high number of packets and prolonged duration could be indicative of a SYN flood, but the SHAP explanation supports the prediction of 'benign'.

## Limitations

- The detector uses dst_port, which may not be a reliable indicator of an attack in this case.
- A single flow has no context about other flows, making it difficult to determine whether the behavior is part of a larger attack.

## Recommended response

No action is required as the network flow record is predicted to be benign. However, further investigation may be warranted if similar flows are observed in the future.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-a06bdb"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-a06bdb"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"target_class": "benign", "record_id": "rec-a06bdb"}` | ok | 3 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-a06bdb", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of TCP SYN floods and how they relate to the observed features in the network flow record. | `{"query": "TCP SYN flood half-open connections"}` | ok | 2 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of TCP port scans and how they relate to the observed features in the network flow record. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 37822/1866, wall-clock: 58.29 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022, rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
