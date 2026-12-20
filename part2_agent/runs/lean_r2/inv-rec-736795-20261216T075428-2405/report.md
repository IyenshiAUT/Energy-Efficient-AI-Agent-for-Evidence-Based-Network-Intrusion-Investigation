# Incident report: rec-736795

| | |
|---|---|
| Investigation | `inv-rec-736795-20261216T075428-2405` |
| Started | 2026-12-16T07:54:28.226+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-736795 is classified as an attack of the probe class. This is supported by the high number of flows to different ports, the high number of attempts in the last 10 seconds, and the high pkts_per_sec. These features are consistent with a port scan, as described in the Nmap Reference Guide.

## Key findings

- The destination port (58339) is higher than 95% of benign flows, indicating an unusual port.
  - `OBS1.dst_port` dst_port = 58339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports in the last 10 seconds (20378) is higher than 95% of benign flows, indicating a port scan.
  - `OBS1.ports_10s` ports_10s = 20378 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of attempts in the last 10 seconds (20541) is higher than 95% of benign flows, indicating a high volume of traffic.
  - `OBS1.attempts_10s` attempts_10s = 20541 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packets per second (2000) is higher than 95% of benign flows, indicating a high rate of traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'probe' with a score of 1.0, indicating a high confidence in the prediction.
  - `DET2` predicted probe, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 1.0}
- The SHAP explanation for the 'probe' class indicates that the feature 'ports_60s' (65535) and 'closed_normally' (0) strongly support the prediction.
  - `SHAP3.ports_60s` ports_60s = 65535: +0.4675 to P(probe) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1325 to P(probe) (supports)

## Observed behaviour

The network flow record shows a high number of attempts to different ports, a high rate of packets per second, and a high number of different ports in the last 10 seconds. These features are consistent with a port scan.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP explanation for the 'probe' class indicates that the feature 'ports_60s' (65535) and 'closed_normally' (0) strongly support the prediction.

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

- The SHAP explanation for the 'benign' class indicates that the feature 'dst_port' (58339) supports the prediction, but this is known to be a weakness of the detector.

## Security interpretation

- The observed behavior is consistent with a port scan, as described in the Nmap Reference Guide.
  - `KB4.1` [nmap-scan#p027] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.2` [nmap-scan#p023] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The high number of attempts to different ports could be due to a legitimate scan, but the high rate of packets per second and the high number of different ports in the last 10 seconds are more consistent with a port scan.

## Limitations

- The detector is known to over-rely on the port feature, which may lead to false positives.

## Recommended response

The network flow record should be blocked and further investigation should be conducted to determine the source of the traffic and to prevent further attacks.

## Sources cited

- `nmap-scan#p027`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p023`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-736795"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-736795"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-736795", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "probe attack behavior and characteristics"}` | ok | 0 | 3 |
| C5 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-736795", "target_class": "benign"}` | ok | 3 | 7 |
| C6 | retrieve_knowledge | Find information about the behavior of a probe attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 47708/1183, wall-clock: 41.19 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 60% (unresolved: ['burst', 'closed_normally', 'dst_port', 'pkts_per_sec', 'ports_60s', 'src_pkts'])
- Retrieved passages cited: nmap-scan#p023, nmap-scan#p027
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 65535 is in the run's evidence but not in the cited items (claim: "The SHAP explanation for the 'probe' class indicates that the feature 'ports_60s' (65535) ")
  - citation: 0 is in the run's evidence but not in the cited items (claim: "The SHAP explanation for the 'probe' class indicates that the feature 'ports_60s' (65535) ")
- Whether each cited passage supports its claim is checked in the manual audit.
