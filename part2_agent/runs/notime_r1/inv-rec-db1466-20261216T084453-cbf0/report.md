# Incident report: rec-db1466

| | |
|---|---|
| Investigation | `inv-rec-db1466-20261216T084453-cbf0` |
| Started | 2026-12-16T08:44:53.909+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-db1466 is classified as a probe attack based on the high score from the detector, the observed behavior consistent with a port scan, and the retrieved knowledge about TCP SYN port scans.

## Key findings

- The flow has a high packet rate (pkts_per_sec = 2000), which is HIGHER than 95% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (dst_port = 28483) is HIGHER than 95% of benign flows, suggesting a non-standard port.
  - `OBS1.dst_port` dst_port = 28483 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent an RST packet (refused = 1), which is relatively rare in benign traffic (only 3.8% of benign flows have this value).
  - `OBS1.refused` refused = 1 (3.8% of benign training flows have the value 1)
- The trained intrusion detector predicted the class as 'probe' with a high score of 0.9097.
  - `DET2` predicted probe, scores {'benign': 0.0417, 'bruteforce': 0.0, 'dos': 0.0486, 'probe': 0.9097}
- The feature 'pkts_per_sec' (value = 2000) supports the 'probe' class.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)
- The feature 'src_ip_bytes' (value = 44) supports the 'probe' class.
  - `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)

## Observed behaviour

The flow has a short duration (0.0 seconds), low src_ip_bytes and dst_ip_bytes, and a high packet rate. The server sent an RST packet, which is consistent with a port scan.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The model's prediction of 'probe' is supported by features such as src_ip_bytes, dst_bytes_per_pkt, closed_normally, and pkts_per_sec, but opposed by the dst_port.

Supporting features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: +0.1792 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1167 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 28483: -0.0441 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The low values for src_ip_bytes and dst_ip_bytes, and the short duration are typical of benign traffic.

## Security interpretation

- The flow is consistent with a TCP SYN port scan, which often results in RST responses from closed ports.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign connection with a short duration and low data transfer, but the high packet rate and non-standard port make this less likely.

## Limitations

- The detector's prediction is based on a single flow and may not account for context from other flows.
- The use of dst_port may be misleading if the port is not commonly targeted in the training data.

## Recommended response

Monitor the source IP and investigate further for signs of scanning activity. Consider blocking or limiting traffic from the source if it is determined to be malicious.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-db1466"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-db1466"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-db1466", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe class attack to better understand the prediction. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24560/1659, wall-clock: 48.82 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
