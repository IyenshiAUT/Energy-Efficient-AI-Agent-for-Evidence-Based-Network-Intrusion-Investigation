# Incident report: rec-f8ff00

| | |
|---|---|
| Investigation | `inv-rec-f8ff00-20261216T065622-066d` |
| Started | 2026-12-16T06:56:22.708+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record rec-f8ff00 was flagged as a brute force attack based on the trained intrusion detector's prediction, SHAP feature contributions, and retrieved knowledge about brute force attacks targeting port 22.

## Key findings

- The trained intrusion detector predicted the class as 'bruteforce' with a score of 1.0.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP explanation indicates that the feature 'closed_normally' (value 1) and 'dst_port' (value 22) significantly support the prediction of 'bruteforce'.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- The destination port is 22, which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
- The retrieved knowledge indicates that brute force attacks often target common ports such as 22 (SSH).
  - `KB4.1` [nmap-scan#p033] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow record shows a duration of 24.04 seconds, which is high for benign traffic (between the 75th and 95th percentile). The number of packets sent by the client (18) and the server (25) are also high for benign traffic.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The SHAP contributions indicate that the feature 'closed_normally' (value 1) and 'dst_port' (value 22) significantly support the prediction of 'bruteforce'.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 1.7887: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 2495: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 3298: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Brute force attacks often target common ports such as 22 (SSH).
  - `KB4.1` [nmap-scan#p033] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow record could be a legitimate SSH connection that was closed normally after a successful login. However, the high number of packets and the destination port being 22 (a common target for brute force attacks) support the prediction of a brute force attack.

## Limitations

- The detector's prediction is based on the feature 'dst_port' and 'closed_normally', which may not be sufficient to confirm a brute force attack without further analysis.

## Recommended response

Monitor the source IP address for further suspicious activity and consider implementing rate limiting or authentication mechanisms to prevent brute force attacks on port 22 (SSH). If the source IP is associated with a legitimate user, further investigation may be required to confirm the nature of the traffic.

## Sources cited

- `nmap-scan#p033`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-f8ff00"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-f8ff00"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-f8ff00", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, particularly focusing on the use of port 22 and the implications of a connection being closed normally. | `{"query": "bruteforce attack port 22 closed normally"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31220/1286, wall-clock: 41.93 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p031, nmap-scan#p033
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
