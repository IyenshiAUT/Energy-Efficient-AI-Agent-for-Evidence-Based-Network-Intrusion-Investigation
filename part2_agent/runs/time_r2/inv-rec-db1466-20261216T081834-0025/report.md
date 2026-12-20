# Incident report: rec-db1466

| | |
|---|---|
| Investigation | `inv-rec-db1466-20261216T081834-0025` |
| Started | 2026-12-16T08:18:34.247+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-db1466 is classified as a probe attack based on the high number of packets per second, the high number of different destination ports scanned in the last 60 seconds, and the detector's prediction of 'probe'. These features are consistent with a port scan, which is a common probe behavior.

## Key findings

- The flow has a very high number of packets per second (2000), which is significantly higher than 95% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (28483) is much higher than 95% of benign flows.
  - `OBS1.dst_port` dst_port = 28483 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports in the last 60 seconds (65447) is extremely high.
  - `OBS1.ports_60s` ports_60s = 65447 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'probe' with a score of 1.0.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- The SHAP values indicate that the feature 'ports_60s' (65447) and 'closed_normally' (0) significantly support the prediction of a probe attack.
  - `SHAP3.ports_60s` ports_60s = 65447: +0.4675 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
- The retrieved knowledge supports the interpretation that a probe attack involves scanning multiple ports and receiving responses such as RST packets or no response.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow has a very high number of packets per second (2000), which is significantly higher than 95% of benign flows. The destination port (28483) is much higher than 95% of benign flows. The number of different destination ports in the last 60 seconds (65447) is extremely high.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP values indicate that the feature 'ports_60s' (65447) and 'closed_normally' (0) significantly support the prediction of a probe attack.

Supporting features:
- `SHAP3.ports_60s` ports_60s = 65447: +0.4675 to P(probe) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
- `SHAP3.src_pkts` src_pkts = 1: +0.1080 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0893 to P(probe) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 28483: -0.0441 to P(probe) (opposes)
- `SHAP3.burst` burst = 0.0168: -0.0099 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- A probe attack involves scanning multiple ports and receiving responses such as RST packets or no response.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations


## Limitations


## Recommended response

Investigate further to confirm the nature of the probe attack and take appropriate measures to mitigate potential threats, such as blocking the source IP or implementing additional network monitoring and filtering rules to prevent further scanning activities.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-db1466"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-db1466"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-db1466", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 0 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31257/1328, wall-clock: 42.85 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
