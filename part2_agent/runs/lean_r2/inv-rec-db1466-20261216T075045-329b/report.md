# Incident report: rec-db1466

| | |
|---|---|
| Investigation | `inv-rec-db1466-20261216T075045-329b` |
| Started | 2026-12-16T07:50:45.251+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-db1466 is classified as a probe attack based on the high number of attempts and ports scanned, combined with the detector's prediction and SHAP explanation.

## Key findings

- The flow has a very high number of attempts and ports scanned in the last 60 seconds, which is highly unusual for benign traffic.
  - `OBS1.attempts_60s` attempts_60s = 112607 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.ports_60s` ports_60s = 65447 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'probe' with a score of 1.0, indicating a strong confidence in this classification.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- The SHAP explanation for the 'probe' class highlights that the high number of ports scanned in the last 60 seconds and the lack of a closed connection strongly support the 'probe' classification.
  - `SHAP3.ports_60s` ports_60s = 65447: +0.4675 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
- The behavior of the flow aligns with the characteristics of a probe attack, such as scanning multiple ports and not completing a connection.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow has a very high number of attempts and ports scanned in the last 60 seconds, which is highly unusual for benign traffic. The server sent an RST packet, indicating that the connection was refused. The flow has a very high packet rate, which is typical of scanning behavior.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation for the 'probe' class highlights that the high number of ports scanned in the last 60 seconds and the lack of a closed connection strongly support the 'probe' classification.

Supporting features:
- `ports_60s` (**does not resolve**)
- `closed_normally` (**does not resolve**)
- `src_pkts` (**does not resolve**)
- `pkts_per_sec` (**does not resolve**)

Opposing features:
- `dst_port` (**does not resolve**)
- `burst` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The detector's prediction for 'benign' is weak, as the SHAP explanation indicates that the 'dst_port' feature alone contributes significantly to the 'benign' class, which is known to be a weakness in the model.

## Security interpretation

- The behavior of the flow aligns with the characteristics of a probe attack, such as scanning multiple ports and not completing a connection.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a legitimate scan if it is part of a network discovery process. However, the high number of attempts and ports scanned in a short period of time is more indicative of a probe attack.

## Limitations

- The detector may over-rely on the 'dst_port' feature, which could lead to false positives or negatives if the port is not a typical target for benign traffic.

## Recommended response

Monitor the source IP and block further traffic from this IP if it is determined to be malicious. Conduct further investigation to confirm the nature of the traffic and ensure that legitimate traffic is not being blocked erroneously.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-db1466"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-db1466"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"target_class": "probe", "top_k": 6, "record_id": "rec-db1466"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 0 | 3 |
| C5 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-db1466", "target_class": "benign", "top_k": 6}` | ok | 3 | 7 |
| C6 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 0 | 0 |
| C7 | retrieve_knowledge | Find information about the behavior of a benign network flow to better understand the prediction and observed features. | `{"query": "benign network flow behavior and characteristics"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 55216/1134, wall-clock: 40.06 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 60% (unresolved: ['burst', 'closed_normally', 'dst_port', 'pkts_per_sec', 'ports_60s', 'src_pkts'])
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 60 is in the run's evidence but not in the cited items (claim: "The SHAP explanation for the 'probe' class highlights that the high number of ports scanne")
- Whether each cited passage supports its claim is checked in the manual audit.
