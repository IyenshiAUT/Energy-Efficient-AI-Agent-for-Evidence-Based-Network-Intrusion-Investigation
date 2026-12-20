# Incident report: rec-27aff6

| | |
|---|---|
| Investigation | `inv-rec-27aff6-20261216T065400-aac9` |
| Started | 2026-12-16T06:54:00.928+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-27aff6 is classified as a probe attack based on the intrusion detector's prediction, SHAP explanation, and retrieved knowledge about probe behavior.

## Key findings

- The destination port (30736) is higher than 95% of benign flows.
  - `OBS1.dst_port` dst_port = 30736 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports in the last 60 seconds (51916) strongly supports the 'probe' class.
  - `SHAP3.ports_60s` ports_60s = 51916: +0.4675 to P(probe) (supports)
- The flow did not close normally (value 0), which supports the 'probe' class.
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
- The packets per second (2000) is higher than 95% of benign flows and supports the 'probe' class.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0893 to P(probe) (supports)
- The intrusion detector predicted the class as 'probe' with a score of 1.0.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- Probe attacks are characterized by scanning techniques that send packets with specific flags to determine the state of ports on a target system.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow has a high number of different destination ports in the last 60 seconds, a high packets per second rate, and a destination port that is higher than 95% of benign flows.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation indicates that the 'ports_60s', 'closed_normally', 'src_pkts', and 'pkts_per_sec' features supported the 'probe' class, while 'dst_port' and 'burst' opposed it.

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

- none reported

## Security interpretation

- The flow is consistent with a probe attack, which involves scanning techniques to determine the state of ports on a target system.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The high number of different destination ports and the high packets per second rate could be indicative of a port scan or reconnaissance activity.
- The flow's behavior is not consistent with benign traffic, as it has several features that are highly anomalous compared to benign flows.

## Limitations

- The intrusion detector's prediction is based on a decision tree model, which may have limitations in certain scenarios.
- The SHAP explanation provides feature attribution for the model's prediction, but it does not directly indicate the real-world cause of the flow.

## Recommended response

Further investigation is recommended to confirm the nature of the flow and to determine the appropriate response. This may include analyzing the packets in more detail and monitoring for similar activity in the future.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-27aff6"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-27aff6"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"target_class": "probe", "record_id": "rec-27aff6"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31583/1662, wall-clock: 51.51 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 62% (unresolved: ['burst', 'closed_normally', 'dst_port', 'pkts_per_sec', 'ports_60s', 'src_pkts'])
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
