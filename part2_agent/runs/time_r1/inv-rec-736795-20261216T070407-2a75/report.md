# Incident report: rec-736795

| | |
|---|---|
| Investigation | `inv-rec-736795-20261216T070407-2a75` |
| Started | 2026-12-16T07:04:07.569+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-736795 is classified as an attack, specifically a probe attack. The observed features, including a high number of attempts, unusual destination port, and high rate of packets per second, are consistent with the behavior of a probe attack. The trained intrusion detector predicted the class as 'probe' with a score of 1.0, and the feature contributions from the SHAP explanation support this prediction.

## Key findings

- The flow has a high number of attempts in the last 1 second and 10 seconds, which is higher than 95% of benign flows.
  - `OBS1.attempts_1s` attempts_1s = 7001 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.attempts_10s` attempts_10s = 20541 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (58339) is higher than 95% of benign flows, indicating an unusual port.
  - `OBS1.dst_port` dst_port = 58339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of packets per second (2000) is higher than 95% of benign flows, indicating a high rate of traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'probe' with a score of 1.0.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- The feature 'ports_60s' (65535) strongly supports the prediction of 'probe'.
  - `SHAP3.ports_60s` ports_60s = 65535: +0.4675 to P(probe) (supports)
- The feature 'closed_normally' (0) supports the prediction of 'probe'.
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)

## Observed behaviour

The flow has a high number of attempts, unusual destination port, and high rate of packets per second, which are consistent with the behavior of a probe attack.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The features 'ports_60s', 'closed_normally', 'src_pkts', and 'pkts_per_sec' support the prediction of 'probe', while 'dst_port' and 'burst' oppose it.

Supporting features:
- `SHAP3.ports_60s` ports_60s = 65535: +0.4675 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
- `SHAP3.src_pkts` src_pkts = 1: +0.1080 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0893 to P(probe) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 58339: -0.0441 to P(probe) (opposes)
- `SHAP3.burst` burst = 0.0458: -0.0099 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Probe attacks are characterized by scanning techniques such as Null scan, FIN scan, and Xmas scan, which involve sending packets with specific TCP flags to determine the state of ports on a target system.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques
- If a RST packet is received, the port is considered closed, while no response means it is open|filtered.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign traffic with unusual behavior, but the high number of attempts and unusual port make this less likely.

## Limitations

- The detector's prediction is based on the observed features and may not account for all possible scenarios.
- Further investigation is needed to confirm the classification.

## Recommended response

Monitor the network for similar traffic patterns and investigate further to confirm the classification as a probe attack. Implement additional security measures to prevent potential reconnaissance activities.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-736795"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-736795"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-736795", "target_class": "probe"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31659/1762, wall-clock: 54.16 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
