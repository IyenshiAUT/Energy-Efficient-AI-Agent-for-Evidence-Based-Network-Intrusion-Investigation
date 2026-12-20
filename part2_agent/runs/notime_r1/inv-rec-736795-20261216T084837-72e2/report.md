# Incident report: rec-736795

| | |
|---|---|
| Investigation | `inv-rec-736795-20261216T084837-72e2` |
| Started | 2026-12-16T08:48:37.070+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-736795 is classified as an attack of the probe class. The flow exhibits behavior consistent with a TCP SYN port scan, including a high packet rate, a refused connection, and a non-standard destination port. The SHAP explanation supports the probe class, with several features contributing positively to the prediction. The retrieved knowledge further confirms that such behavior is consistent with a probe attack.

## Key findings

- The flow has a very high packet rate (2000 packets per second), which is higher than 95% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The connection was refused (refused = 1), which is less common in benign traffic (only 3.8% of benign flows have this value).
  - `OBS1.refused` refused = 1 (3.8% of benign training flows have the value 1)
- The destination port (58339) is higher than 95% of benign flows, suggesting it may be targeting a non-standard port.
  - `OBS1.dst_port` dst_port = 58339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as probe with a high score of 0.9097.
  - `DET2` predicted probe, scores {'benign': 0.0417, 'bruteforce': 0.0, 'dos': 0.0486, 'probe': 0.9097}
- The SHAP explanation supports the probe class, with several features contributing positively to the prediction.
  - `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)
  - `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: +0.1792 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1167 to P(probe) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)
- The retrieved knowledge supports the interpretation that a TCP SYN port scan can result in a RST response from a closed port, which aligns with the observed behavior of the flow.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow uses TCP (ip_proto = 6), which is typical of benign traffic. The duration is extremely short (0.0001 seconds), which is lower than 95% of benign flows. The flow has a very high packet rate (2000 packets per second), which is higher than 95% of benign flows. The destination port (58339) is higher than 95% of benign flows, suggesting it may be targeting a non-standard port. The server sent an RST packet (dst_rst = 1), which is higher than 95% of benign flows, indicating a potential refusal of the connection. The flow has no reply (no_reply = 0), which is typical of benign traffic. The R

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation supports the probe class, with several features contributing positively to the prediction.

Supporting features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: +0.1792 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1167 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 58339: -0.0441 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The flow exhibits behavior consistent with a TCP SYN port scan, including a high packet rate, a refused connection, and a non-standard destination port.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign traffic with a very short duration and a high packet rate, but the refusal of the connection and the non-standard destination port suggest a probe attack.

## Limitations

- The detector uses dst_port, which may be a potential weakness in the prediction if the flow is targeting a non-standard port.

## Recommended response

The flow is classified as a probe attack, and further investigation is recommended to confirm the nature of the traffic and to take appropriate security measures to mitigate potential threats from such attacks.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-736795"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-736795"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-736795", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a network flow flagged as 'probe' to understand if it aligns with known attack patterns or benign traffic. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24661/1819, wall-clock: 52.87 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
