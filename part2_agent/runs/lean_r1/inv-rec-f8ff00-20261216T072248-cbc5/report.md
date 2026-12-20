# Incident report: rec-f8ff00

| | |
|---|---|
| Investigation | `inv-rec-f8ff00-20261216T072248-cbc5` |
| Started | 2026-12-16T07:22:48.098+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | yes |

The network flow record rec-f8ff00 was flagged as a potential brute force attack based on the detector's prediction and the observed features. The evidence supports this classification, although some features are typical of benign traffic.

## Key findings

- The detector predicted 'bruteforce' with a class score of 1.0, indicating a strong confidence in this classification.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The feature 'closed_normally' contributed positively to the 'bruteforce' prediction, suggesting that the connection was closed normally, which is consistent with a successful login attempt.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The destination port (22) is a common target for brute force attacks, as it is the default port for SSH.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- The feature 'pkts_per_sec' contributed positively to the 'bruteforce' prediction, indicating a moderate packet rate that is typical of legitimate SSH traffic.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1.7887: +0.0187 to P(bruteforce) (supports)
- The 'closed_normally' feature is also relevant to the behavior of brute force attacks, as successful login attempts often result in a normal closure of the connection.
  - `KB4.1` [nmap-scan#p033] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The network flow record rec-f8ff00 involved a connection to port 22, which is commonly used for SSH. The connection was closed normally, and the packet rate was moderate. The number of packets and bytes sent by both the client and server were higher than typical for benign traffic, which could indicate an attempt to establish a connection or transfer data.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The model's prediction of 'bruteforce' was supported by the 'closed_normally' feature and the destination port (22). However, the 'ip_proto', 'src_ip_bytes', and 'dst_ip_bytes' features did not contribute to the prediction.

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

- The 'ip_proto' feature was neutral in its contribution to the 'bruteforce' prediction, indicating that the protocol used (TCP) is not a strong indicator of a brute force attack.
- The 'src_ip_bytes' and 'dst_ip_bytes' features did not contribute to the prediction, suggesting that the volume of data transferred is not a strong indicator of a brute force attack.

## Security interpretation

- Port 22 is a common target for brute force attacks, as it is the default port for SSH.
  - `KB4.1` [nmap-scan#p033] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- A connection that is closed normally may indicate a successful login attempt, which is consistent with a brute force attack.
  - `KB4.1` [nmap-scan#p033] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The observed behavior could be attributed to a legitimate SSH connection, as the packet rate and connection closure are typical of normal traffic.
- The high number of packets and bytes sent by both the client and server could be due to normal data transfer rather than an attack.

## Limitations

- The detector's prediction is based on a decision tree model, which may not capture all nuances of network traffic.
- The observed behavior could be consistent with both benign and malicious traffic, making it difficult to distinguish between the two without additional context.

## Recommended response

Further investigation is recommended to confirm whether the network flow record rec-f8ff00 is indeed a brute force attack or a legitimate SSH connection. This could involve analyzing the traffic in more detail, such as examining the payload of the packets or checking for signs of repeated login attempts with different credentials.

## Sources cited

- `nmap-scan#p033`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-f8ff00"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-f8ff00"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-f8ff00", "target_class": "bruteforce"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, particularly focusing on the use of port 22 and the implications of a connection being closed normally. | `{"query": "bruteforce attack port 22 closed normally"}` | ok | 1 | 3 |
| C5 | explain_prediction | Check the detector's prediction for an alternative class, such as 'benign', to ensure there is no conflicting evidence. | `{"record_id": "rec-f8ff00", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 38583/1276, wall-clock: 42.12 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p031, nmap-scan#p033
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
