# Incident report: rec-7e3c70

| | |
|---|---|
| Investigation | `inv-rec-7e3c70-20261216T083902-e61c` |
| Started | 2026-12-16T08:39:02.191+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-7e3c70 is classified as a probe attack based on the intrusion detector's prediction and the observed features. The high packets per second, unusual destination port, and the detector's strong confidence in the 'probe' class support this classification.

## Key findings

- The intrusion detector predicted the class as 'probe' with a high score of 0.8987.
  - `DET2` predicted probe, scores {'benign': 0.1013, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.8987}
- The feature 'pkts_per_sec' (1000) supports the 'probe' class.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1000: +0.0801 to P(probe) (supports)
- The feature 'dst_port' (17538) is higher than 95% of benign flows, indicating an unusual port.
  - `OBS1.dst_port` dst_port = 17538 (HIGHER than 95% of benign flows (above the 95th percentile))
- The feature 'ip_proto' (UDP) supports the 'probe' class.
  - `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)
- The feature 'src_ip_bytes' (28) supports the 'probe' class.
  - `SHAP3.src_ip_bytes` src_ip_bytes = 28: +0.1878 to P(probe) (supports)
- The feature 'src_byte_share' (1) supports the 'probe' class.
  - `SHAP3.src_byte_share` src_byte_share = 1: +0.0929 to P(probe) (supports)

## Observed behaviour

The flow has a duration of 0 seconds, which is lower than 95% of benign flows, and the server sent no reply. The packets per second is 1000, which is high for benign traffic. The destination port is 17538, which is higher than 95% of benign flows.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The model's prediction of 'probe' is supported by features such as 'ip_proto' (UDP), 'pkts_per_sec' (1000), 'src_ip_bytes' (28), and 'dst_bytes_per_pkt' (0). However, the feature 'duration' (0) opposes this prediction.

Supporting features:
- `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 1000: +0.0801 to P(probe) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 28: +0.1878 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1211 to P(probe) (supports)

Opposing features:
- `SHAP3.duration` duration = 0: -0.1944 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The duration is 0 seconds, which is lower than 95% of benign flows, suggesting a very short or incomplete connection.

## Security interpretation

- The 'probe' class is associated with scanning and reconnaissance activities, such as port scans and beaconing in wireless networks.
  - `KB4.2` [rfc4732#p040] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Alternative explanations

- The flow could be a short-lived UDP connection that is not malicious, but the high packets per second and unusual destination port suggest otherwise.

## Limitations

- The intrusion detector uses 'dst_port' as a feature, and in its training data, SYN and TCP-ACK floods target port 123, while brute force attacks target ports 21 and 22. This record's destination port (17538) is not typical of these attacks, but the high packets per second and unusual port still make

## Recommended response

Monitor the destination port and investigate further for signs of scanning or reconnaissance activities. Consider blocking or throttling traffic to this port if it is confirmed to be malicious.

## Sources cited

- `rfc4732#p040`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it is benign or an attack. | `{"record_id": "rec-7e3c70"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7e3c70"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-7e3c70", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics in network traffic"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24152/1533, wall-clock: 45.33 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p040
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
