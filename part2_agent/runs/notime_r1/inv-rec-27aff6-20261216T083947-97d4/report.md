# Incident report: rec-27aff6

| | |
|---|---|
| Investigation | `inv-rec-27aff6-20261216T083947-97d4` |
| Started | 2026-12-16T08:39:47.545+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-27aff6 is classified as an attack of the probe class. The high packets per second (2000, OBS1.pkts_per_sec), the high destination port (30736, OBS1.dst_port), and the RST packet from the server (dst_rst = 1, OBS1.dst_rst) are consistent with probe behavior. The trained intrusion detector predicted the class as 'probe' with a high score (0.9097, DET2), and the SHAP explanation supports this prediction with features such as src_ip_bytes (SHAP3.src_ip_bytes), dst_bytes_per_pkt (SHAP3.dst_bytes_per_pkt), and pkts_per_sec (SHAP3.pkts_per_sec).

## Key findings

- The packets per second is higher than 95% of benign flows (OBS1.pkts_per_sec).
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port is higher than 95% of benign flows (OBS1.dst_port).
  - `OBS1.dst_port` dst_port = 30736 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'probe' with a high score (0.9097, DET2).
  - `DET2` predicted probe, scores {'benign': 0.0417, 'bruteforce': 0.0, 'dos': 0.0486, 'probe': 0.9097}
- The SHAP explanation supports the prediction of 'probe' with features such as src_ip_bytes (SHAP3.src_ip_bytes), dst_bytes_per_pkt (SHAP3.dst_bytes_per_pkt), and pkts_per_sec (SHAP3.pkts_per_sec).
  - `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)
  - `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: +0.1792 to P(probe) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)
- The retrieved knowledge about probe class attacks indicates that probe attacks typically involve sending packets to determine if a port is open or closed (KB4.1).
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow uses TCP (OBS1.ip_proto), has a very short duration (OBS1.duration), and the server sent an RST packet (OBS1.dst_rst). The connection was refused (OBS1.refused), and the number of packets and bytes sent by both the client and server is low (OBS1.src_pkts, OBS1.dst_pkts, OBS1.src_ip_bytes, OBS1.dst_ip_bytes).

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation indicates that features such as src_ip_bytes, dst_bytes_per_pkt, closed_normally, and pkts_per_sec support the prediction of 'probe', while the dst_port opposes it.

Supporting features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 44: +0.2783 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: +0.1792 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1167 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0805 to P(probe) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 30736: -0.0441 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The number of packets and bytes sent by both the client and server is low (OBS1.src_pkts, OBS1.dst_pkts, OBS1.src_ip_bytes, OBS1.dst_ip_bytes), which is typical of benign traffic.

## Security interpretation

- The flow is consistent with probe behavior.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign connection that was refused (OBS1.refused), but the high packets per second and high destination port are more consistent with probe behavior.

## Limitations

- The detector uses dst_port, which may not be reliable for this record as the destination port is very high (OBS1.dst_port).

## Recommended response

Monitor the network for further probe activity and consider implementing additional defenses against port scanning and reconnaissance attacks, such as rate limiting and firewall rules to block suspicious traffic patterns.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-27aff6"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-27aff6"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"target_class": "probe", "record_id": "rec-27aff6"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe class attack to better understand the prediction. | `{"query": "probe class attack behavior"}` | ok | 1 | 3 |
| C5 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"target_class": "dos", "record_id": "rec-27aff6"}` | ok | 2 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 30504/1812, wall-clock: 53.29 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p027
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
