# Incident report: rec-acf6b0

| | |
|---|---|
| Investigation | `inv-rec-acf6b0-20261216T084222-7d7c` |
| Started | 2026-12-16T08:42:22.705+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-acf6b0 is classified as a probe attack based on observed features, the detector's prediction, and supporting knowledge about UDP port scans.

## Key findings

- The flow uses UDP (ip_proto = 17), has a high duration (36.613 seconds), and the client sent 14 packets with 392 bytes, while the server sent no packets or bytes.
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.duration` duration = 36.613 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_pkts` src_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 392 (high for benign traffic (between the 75th and 95th percentile))
- The trained intrusion detector predicted the class as 'probe' with a score of 0.7607, with 'benign' as the runner-up class with a score of 0.2393.
  - `DET2` predicted probe, scores {'benign': 0.2393, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.7607}
- The SHAP analysis showed that features such as pkts_per_sec (0.3824), src_bytes_per_pkt (28), and dst_bytes_per_pkt (0) supported the 'probe' class prediction.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 0.3824: +0.2612 to P(probe) (supports)
  - `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.2510 to P(probe) (supports)
  - `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1075 to P(probe) (supports)
- The retrieved knowledge supports the interpretation that UDP traffic with no reply from the server is consistent with a UDP port scan, which is a form of probing behavior.
  - `KB4.1` [nmap-scan#p012] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow is UDP-based, has a high duration, and the server sent no packets or bytes. The client sent 14 packets with 392 bytes, and the destination port is 80, which is lower than the 25th percentile of benign traffic.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP analysis indicates that features such as pkts_per_sec, src_bytes_per_pkt, and dst_bytes_per_pkt supported the 'probe' class prediction, while src_ip_bytes and src_byte_share opposed it.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3824: +0.2612 to P(probe) (supports)
- `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.2510 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1075 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0941 to P(probe) (supports)

Opposing features:
- `SHAP3.src_ip_bytes` src_ip_bytes = 392: -0.1196 to P(probe) (opposes)
- `SHAP3.src_byte_share` src_byte_share = 1: -0.1137 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- UDP traffic with no reply from the server is consistent with a UDP port scan, which is a form of probing behavior.
  - `KB4.1` [nmap-scan#p012] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign UDP-based application that is not responding due to a misconfiguration or a firewall rule blocking the server's response.

## Limitations

- The detector's prediction is based on a single flow and may not account for context from other flows.
- The observed behavior could be consistent with a benign UDP-based application that is not responding due to a misconfiguration or a firewall rule blocking the server's response.

## Recommended response

Monitor the source IP and port for further suspicious activity. Consider blocking the source IP if it is associated with malicious behavior or if it is part of a larger scanning campaign. Further investigation may be required to confirm the nature of the traffic and ensure that legitimate traffic is not being blocked erroneously.

## Sources cited

- `nmap-scan#p012`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-acf6b0"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-acf6b0"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-acf6b0", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a 'probe' class in network traffic, specifically related to UDP traffic and no reply from the server. | `{"query": "UDP port scan no reply from server"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24015/1365, wall-clock: 41.05 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - comparison: OBS1.ip_proto is typical of benign traffic, claim calls it unusual/high/low (claim: "The flow uses UDP (ip_proto = 17), has a high duration (36.613 seconds), and the client se")
- Whether each cited passage supports its claim is checked in the manual audit.
