# Incident report: rec-27aff6

| | |
|---|---|
| Investigation | `inv-rec-27aff6-20261216T074612-b728` |
| Started | 2026-12-16T07:46:12.900+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-27aff6 is classified as an attack of the probe class. This is supported by the high number of attempts and ports scanned, as well as the high packet rate, which are typical of a port scan.

## Key findings

- The destination port (30736) is higher than 95% of benign flows, indicating an unusual port.
  - `OBS1.dst_port` dst_port = 30736 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of attempts in the last 1 second (2743) is higher than 95% of benign flows, suggesting a high volume of traffic.
  - `OBS1.attempts_1s` attempts_1s = 2743 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports in the last 1 second (2507) is higher than 95% of benign flows, indicating a port scan.
  - `OBS1.ports_1s` ports_1s = 2507 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packet rate (2000 packets per second) is higher than 95% of benign flows, suggesting a high volume of traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'probe' with a score of 1.0, indicating a high confidence in this classification.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- The SHAP explanation for the 'probe' class indicates that features such as 'ports_60s', 'closed_normally', 'src_pkts', and 'pkts_per_sec' supported the prediction, while 'dst_port' and 'burst' opposed it.
  - `SHAP3.ports_60s` ports_60s = 51916: +0.4675 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)
  - `SHAP3.src_pkts` src_pkts = 1: +0.1080 to P(probe) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.0893 to P(probe) (supports)

## Observed behaviour

The flow has a very high packet rate, a high number of attempts and ports scanned, and an unusual destination port. These are typical of a port scan.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation for the 'probe' class indicates that features such as 'ports_60s', 'closed_normally', 'src_pkts', and 'pkts_per_sec' supported the prediction, while 'dst_port' and 'burst' opposed it.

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

- The SHAP explanation for the 'benign' class indicates that the feature 'dst_port' supported the prediction, but this is known to be a weakness of the detector.

## Security interpretation

- The behavior observed is consistent with a probe attack, specifically a port scan.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The high number of attempts and ports scanned could be due to a legitimate scan, but the high packet rate and unusual port make this less likely.

## Limitations

- The detector is known to over-rely on the 'dst_port' feature, which may lead to false positives in some cases.

## Recommended response

Investigate further to confirm the nature of the traffic and ensure that it is not a legitimate scan. If confirmed as a probe attack, take appropriate measures to mitigate the threat and secure the network.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-27aff6"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-27aff6"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-27aff6", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 1 | 3 |
| C5 | explain_prediction | Check the contribution of features to the 'benign' class prediction to compare with the 'probe' class explanation. | `{"record_id": "rec-27aff6", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 38690/1124, wall-clock: 38.26 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 65% (unresolved: ['burst', 'closed_normally', 'dst_port', 'pkts_per_sec', 'ports_60s', 'src_pkts'])
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
