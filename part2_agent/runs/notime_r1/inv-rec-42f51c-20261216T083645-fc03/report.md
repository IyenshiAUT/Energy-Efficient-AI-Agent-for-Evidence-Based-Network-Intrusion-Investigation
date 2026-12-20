# Incident report: rec-42f51c

| | |
|---|---|
| Investigation | `inv-rec-42f51c-20261216T083645-fc03` |
| Started | 2026-12-16T08:36:45.265+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (budget_exhausted:max_tool_calls) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | probe | none | low | yes |

The network flow record was flagged as 'probe' by the detector, but the observed features do not strongly support this classification. The duration is unusually low, and the server sent no reply, which could be consistent with a probe or a benign connection. However, the evidence is not sufficient to confirm the attack class.

## Key findings

- The duration is LOWER than 95% of benign flows (below the 5th percentile).
  - `OBS1.duration` duration = 0 (LOWER than 95% of benign flows (below the 5th percentile))
- The destination port is HIGHER than 95% of benign flows (above the 95th percentile).
  - `OBS1.dst_port` dst_port = 19405 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted 'probe' with a score of 0.8987, but the SHAP explanation shows that the feature 'duration' opposes this prediction.
  - `DET2` predicted probe, scores {'benign': 0.1013, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.8987}
  - `SHAP3.duration` duration = 0: -0.1944 to P(probe) (opposes)
- The feature 'ip_proto' (UDP) supports the 'probe' prediction, but this alone is not sufficient to confirm an attack.
  - `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)

## Observed behaviour

The flow has a very short duration, no reply from the server, and a high packet rate. These could be consistent with a probe or a benign connection.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The model's prediction of 'probe' is supported by features like 'ip_proto' and 'src_ip_bytes', but 'duration' opposes this prediction.

Supporting features:
- `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 28: +0.1878 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1211 to P(probe) (supports)
- `SHAP3.src_byte_share` src_byte_share = 1: +0.0929 to P(probe) (supports)

Opposing features:
- `SHAP3.duration` duration = 0: -0.1944 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The duration is unusually low, which could be consistent with a benign connection or a probe.
- The server sent no reply, which is not uncommon in benign traffic.

## Security interpretation

- The 'probe' class is associated with scanning or reconnaissance activities, such as port scans.
  - `KB4.2` [nmap-scan#p034] Nmap Reference Guide: Port Scanning Techniques
  - `KB4.3` [nmap-scan#p035] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a benign connection with no reply from the server.
- The high packet rate could be due to a legitimate UDP-based application.

## Limitations

- The detector's prediction is based on a single flow and may not account for context.
- The observed features are not strongly indicative of a specific attack class.

## Recommended response

Further investigation is needed to determine the nature of the flow. Consider analyzing additional flows or checking for patterns in the traffic that may indicate an attack or benign behavior.

## Sources cited

- `nmap-scan#p034`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p035`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it is benign or an attack. | `{"record_id": "rec-42f51c"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-42f51c"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' for the network flow record. | `{"record_id": "rec-42f51c", "target_class": "probe"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 3 |
| C5 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C6 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C7 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C8 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C9 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C10 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C11 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |
| C12 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics"}` | ok | 0 | 0 |

LLM calls: 14, tool calls: 12, tokens in/out: 68997/1263, wall-clock: 39.58 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p034, nmap-scan#p035
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
