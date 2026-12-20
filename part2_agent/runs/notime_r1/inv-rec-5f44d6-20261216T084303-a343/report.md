# Incident report: rec-5f44d6

| | |
|---|---|
| Investigation | `inv-rec-5f44d6-20261216T084303-a343` |
| Started | 2026-12-16T08:43:03.769+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-5f44d6 is predicted to be 'benign' by the intrusion detector with a high confidence score. The observed features, such as the high source IP bytes and the low destination bytes, support this prediction. However, the high destination port (21116) and the lack of reply from the server may indicate potential probing or scanning activities. Despite this, the SHAP explanation for 'probe' has a very low score, and the features that support 'benign' are more significant.

## Key findings

- The IP protocol is UDP (17), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
- The duration of the flow is 16 seconds, which is within the normal range for benign traffic.
  - `OBS1.duration` duration = 16.0002 (typical of benign traffic (between the 25th and 75th percentile))
- The source sent 6 packets and 252 bytes, which are higher than the 75th percentile for benign traffic.
  - `OBS1.src_pkts` src_pkts = 6 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 252 (high for benign traffic (between the 75th and 95th percentile))
- The destination sent 0 packets and 0 bytes, which is lower than the 25th percentile for benign traffic.
  - `OBS1.dst_pkts` dst_pkts = 0 (low for benign traffic (between the 5th and 25th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 0 (low for benign traffic (between the 5th and 25th percentile))
- The destination port is 21116, which is higher than the 95th percentile for benign traffic, suggesting it may be unusual.
  - `OBS1.dst_port` dst_port = 21116 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has no reply from the server, which is observed in 10.2% of benign flows.
  - `OBS1.no_reply` no_reply = 1 (10.2% of benign training flows have the value 1)

## Observed behaviour

The flow has no reply from the server, and the destination port is higher than the 95th percentile for benign traffic. However, the source sent a significant number of packets and bytes, which is typical of benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The features that support 'benign' include src_ip_bytes, payload_share, pkts_per_sec, and closed_normally. The feature that opposes 'benign' is dst_bytes_per_pkt.

Supporting features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 252: +0.2094 to P(benign) (supports)
- `SHAP3.payload_share` payload_share = 0.3333: +0.1959 to P(benign) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.375: +0.1540 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1398 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: -0.0841 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The destination port is higher than the 95th percentile for benign traffic, suggesting it may be unusual.

## Security interpretation

- UDP traffic is commonly used for scanning activities, as seen in tools like Nmap.
  - `KB5.2` [nmap-scan#p012] Nmap Reference Guide: Port Scanning Techniques
- UDP scanning is generally slower and more difficult than TCP, but attackers still use it to identify exploitable services.
  - `KB5.2` [nmap-scan#p012] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The high destination port (21116) may be associated with probing or scanning activities, as it is higher than the 95th percentile for benign traffic.

## Limitations

- The detector uses dst_port, which may not be reliable for determining the class of the flow. A single flow has no context about other flows.

## Recommended response

No action is required as the flow is classified as benign with high confidence. However, further monitoring of the destination port (21116) may be recommended to ensure it is not associated with any malicious activities.

## Sources cited

- `nmap-scan#p012`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-5f44d6"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-5f44d6"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-5f44d6", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-5f44d6", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of UDP traffic and whether it can be associated with probing or scanning activities. | `{"query": "UDP traffic and probing activities"}` | ok | 1 | 3 |

LLM calls: 7, tool calls: 5, tokens in/out: 30352/2100, wall-clock: 60.71 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
