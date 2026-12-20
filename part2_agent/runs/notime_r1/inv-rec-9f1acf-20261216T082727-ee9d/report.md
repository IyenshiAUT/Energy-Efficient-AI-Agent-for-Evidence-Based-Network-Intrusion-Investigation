# Incident report: rec-9f1acf

| | |
|---|---|
| Investigation | `inv-rec-9f1acf-20261216T082727-ee9d` |
| Started | 2026-12-16T08:27:27.718+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-9f1acf is classified as benign. The observed features are consistent with normal TCP connection behavior, and the detector's prediction of 'benign' is supported by the SHAP explanation. While the 'probe' class has some supporting features, the overall score is very low, and the evidence for 'probe' is weak. The retrieved knowledge about SYN floods and port scans does not strongly support the classification of this flow as an attack.

## Key findings

- The flow uses TCP (ip_proto = 6), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
- The duration of the flow (52.32 seconds) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.duration` duration = 52.3219 (high for benign traffic (between the 75th and 95th percentile))
- The number of packets sent by both the client and server (src_pkts = 12, dst_pkts = 12) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_pkts` src_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
- The number of SYN packets sent by the client (src_syn = 12) is higher than 95% of benign flows.
  - `OBS1.src_syn` src_syn = 12 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (dst_port = 80) is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The flow has no reply from the server (no_reply = 0), which is typical of benign traffic.
  - `OBS1.no_reply` no_reply = 0 (89.8% of benign training flows have the value 0)

## Observed behaviour

The flow is a normal TCP connection with a high duration and a high number of packets sent by both the client and server. The destination port is 80, which is typical for HTTP traffic. The flow has no reply from the server, which is typical of benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The features that supported the prediction of 'benign' include pkts_per_sec, src_ip_bytes, and dst_port. The features that opposed the prediction include dst_bytes_per_pkt and src_byte_share.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4587: +0.5113 to P(benign) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 480: +0.2184 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 80: +0.1425 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 44: -0.1243 to P(benign) (opposes)
- `SHAP3.src_byte_share` src_byte_share = 0.4762: -0.0085 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with benign traffic and not with a SYN flood or port scan.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB6.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The 'probe' class has a very low score (0.0022), indicating that the evidence for 'probe' is weak. The features that supported the 'probe' class include dst_bytes_per_pkt, closed_normally, and src_byte_share, but these features do not strongly support the classification of this flow as an attack.

## Limitations

- The detector uses dst_port, which may not be a reliable feature for distinguishing between benign traffic and attacks. However, the observed behavior is consistent with benign traffic, and the evidence for 'probe' is weak.

## Recommended response

No action is required as the flow is classified as benign. Monitor the network for any unusual activity, but no immediate action is needed based on this investigation.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-9f1acf"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-9f1acf"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-9f1acf", "target_class": "benign"}` | ok | 3 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-9f1acf", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of TCP SYN floods and how they relate to the observed features in the network flow record. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of TCP port scans and how they relate to the observed features in the network flow record. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 37880/1932, wall-clock: 58.51 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022, rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
