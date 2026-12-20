# Incident report: rec-7906dc

| | |
|---|---|
| Investigation | `inv-rec-7906dc-20261216T082541-e820` |
| Started | 2026-12-16T08:25:41.913+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | low | medium | no |

The network flow record rec-7906dc is classified as a 'probe' attack, as it exhibits behavior consistent with a TCP SYN port scan, where the server does not respond with any packets and the client sends a high number of packets.

## Key findings

- The flow has a high number of packets sent by the client (14 packets), which is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_pkts` src_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
- The server sent no packets, which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_pkts` dst_pkts = 0 (low for benign traffic (between the 5th and 25th percentile))
- The packets per second is low (0.3864), which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.pkts_per_sec` pkts_per_sec = 0.3864 (low for benign traffic (between the 5th and 25th percentile))
- The mean size of a client packet is 28 bytes, which is lower than 95% of benign flows (below the 5th percentile).
  - `OBS1.src_bytes_per_pkt` src_bytes_per_pkt = 28 (LOWER than 95% of benign flows (below the 5th percentile))
- The server did not close the connection normally, which is 96.6% of benign training flows.
  - `OBS1.closed_normally` closed_normally = 0 (96.6% of benign training flows have the value 0)
- The predicted class is 'probe' with a score of 0.7607, and the runner-up class is 'benign' with a score of 0.2393.
  - `DET2` predicted probe, scores {'benign': 0.2393, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.7607}

## Observed behaviour

The flow has a high number of packets sent by the client, the server sent no packets, and the packets per second is low. The server did not close the connection normally.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The features that support the 'probe' class are low packets per second, low mean size of a client packet, low mean size of a server packet, and the server did not close the connection normally. The features that oppose the 'probe' class are high bytes sent by the client and high share of bytes sent by the client.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3864: +0.2612 to P(probe) (supports)
- `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.2510 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1075 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0941 to P(probe) (supports)

Opposing features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 392: -0.1196 to P(probe) (opposes)
- `SHAP3.src_byte_share` src_byte_share = 1: -0.1137 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The server sent no packets, which is low for benign traffic (between the 5th and 25th percentile).
- The server did not close the connection normally, which is 96.6% of benign training flows.

## Security interpretation

- The behavior is consistent with a TCP SYN port scan, where the server responds with RST packets if the port is closed.
  - `KB4.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign UDP flow with no response from the server, but the high number of packets sent by the client and the low packets per second suggest a probe behavior.

## Limitations

- The detector uses dst_port, which may not be reliable for UDP traffic. The prediction rests mainly on features like pkts_per_sec and src_bytes_per_pkt, which may not be specific to probe behavior.

## Recommended response

Monitor the source IP for further suspicious activity and consider blocking the IP if it continues to send high volumes of packets with no response from the server. Further investigation may be required to confirm the nature of the traffic and ensure it is not a false positive or a legitimate scan of the network infrastructure.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-7906dc"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7906dc"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-7906dc", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a 'probe' class in network traffic to better understand the prediction. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24795/2071, wall-clock: 59.92 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
