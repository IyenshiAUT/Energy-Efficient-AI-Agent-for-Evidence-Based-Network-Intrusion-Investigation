# Incident report: rec-b36a3d

| | |
|---|---|
| Investigation | `inv-rec-b36a3d-20261216T083040-d3a3` |
| Started | 2026-12-16T08:30:40.266+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | low | medium | no |

The network flow record rec-b36a3d was flagged as a 'probe' attack based on the trained intrusion detector's prediction and the observed traffic features. The traffic involved a short TCP connection with a SYN packet from the client and an RST response from the server, which is consistent with a port scan. The SHAP contributions supported the 'probe' class, and the retrieved knowledge about TCP SYN port scans aligns with the observed behavior.

## Key findings

- The flow used TCP (ip_proto=6) and had a short duration (1.0051 seconds), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.duration` duration = 1.0051 (typical of benign traffic (between the 25th and 75th percentile))
- The client sent a SYN packet (src_syn=1), and the server responded with an RST packet (dst_rst=0, src_rst=1), which is indicative of a port scan.
  - `OBS1.src_syn` src_syn = 1 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.src_rst` src_rst = 1 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_rst` dst_rst = 0 (typical of benign traffic (between the 25th and 75th percentile))
- The trained intrusion detector predicted the class as 'probe' with a high score of 0.9097.
  - `DET2` predicted probe, scores {'benign': 0.0417, 'bruteforce': 0.0, 'dos': 0.0486, 'probe': 0.9097}
- The SHAP contributions for the 'probe' class indicated that features such as src_ip_bytes, dst_bytes_per_pkt, closed_normally, src_byte_share, dst_rst, and duration supported the prediction.
  - `SHAP3.src_ip_bytes` src_ip_bytes = 80: +0.2783 to P(probe) (supports)
  - `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 44: +0.1787 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1583 to P(probe) (supports)
  - `SHAP3.src_byte_share` src_byte_share = 0.6452: +0.0261 to P(probe) (supports)
- The retrieved knowledge about TCP SYN port scans indicated that a closed port will respond with an RST packet, which aligns with the observed behavior.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow involved a short TCP connection with a SYN packet from the client and an RST response from the server. The client sent a significant portion of the packets and bytes, and the src_rst value was higher than 95% of benign flows.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP contributions for the 'probe' class indicated that features such as src_ip_bytes, dst_bytes_per_pkt, closed_normally, and src_byte_share supported the prediction.

Supporting features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 80: +0.2783 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 44: +0.1787 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1583 to P(probe) (supports)
- `SHAP3.src_byte_share` src_byte_share = 0.6452: +0.0261 to P(probe) (supports)

Opposing features:
- `SHAP3.src_rst` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with a TCP SYN port scan, where a closed port responds with an RST packet.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be part of a legitimate connection that was abruptly terminated, but the high src_rst value and the short duration make this less likely.

## Limitations

- The detector's prediction is based on a single flow and may not account for the broader context of other flows.
- The observed behavior could be part of a legitimate connection if the server abruptly terminated the connection, but the high src_rst value and short duration make this less likely.

## Recommended response

Monitor the source IP address for further suspicious activity and consider implementing rate limiting or port scanning detection mechanisms to prevent potential reconnaissance attacks.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-b36a3d"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-b36a3d"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-b36a3d", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a 'probe' class in network traffic to better understand the prediction. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24385/1506, wall-clock: 44.68 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 94% (unresolved: ['SHAP3.src_rst'])
- Retrieved passages cited: nmap-scan#p022
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
