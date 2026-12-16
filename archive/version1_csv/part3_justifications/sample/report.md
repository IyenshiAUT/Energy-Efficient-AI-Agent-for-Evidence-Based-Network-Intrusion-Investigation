# Incident report: rec-f22193

| | |
|---|---|
| Investigation | `inv-rec-f22193-20261215T071915-4d7c` |
| Started | 2026-12-15T07:19:15.187+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-netslab5g-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record exhibits characteristics consistent with a denial-of-service (dos) attack, including a very short duration, high packets per second, and a server reset. The detector's prediction of 'dos' is supported by the observed behavior, despite the model's known over-reliance on the destination port.

## Key findings

- The connection duration is extremely low (0.0001 seconds), which is below the 5th percentile of benign traffic.
  - `OBS1.duration` duration = 0.0001 (LOWER than 95% of benign flows (below the 5th percentile))
- The packets per second (42553.19) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.pkts_per_sec` pkts_per_sec = 42553.1915 (high for benign traffic (between the 75th and 95th percentile))
- The server did not send data (hist_resp_data = 0), which is uncommon for benign traffic (only 10.7% of benign flows have this value).
  - `OBS1.hist_resp_data` hist_resp_data = 0 (10.7% of benign training flows have the value 0)
- The server reset the connection (hist_resp_rst = 1), which is rare in benign traffic (only 2.3% of benign flows have this value).
  - `OBS1.hist_resp_rst` hist_resp_rst = 1 (2.3% of benign training flows have the value 1)
- The detector predicted 'dos' with a high score of 0.9992, and the runner-up class was 'probe' with a score of 0.0007.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9992, 'probe': 0.0007}
- The feature 'dst_port' (value 80) contributed the most to the 'dos' prediction (48.76% of the support).
  - `SHAP3.dst_port` dst_port = 80: +0.4876 to P(dos) (supports)

## Observed behaviour

The flow has a very short duration, high packets per second, no data sent by the server, and a server reset. These are consistent with a denial-of-service attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is heavily influenced by the destination port (80), which is a known weakness of the model.

Supporting features:
- `SHAP3.dst_port` dst_port = 80: +0.4876 to P(dos) (supports)
- `SHAP3.hist_resp_data` hist_resp_data = 0: +0.2849 to P(dos) (supports)

Opposing features:
- `SHAP3.is_GET_mthd` is_GET_mthd = 0: -0.0311 to P(dos) (opposes)
- `SHAP3.src_bytes` src_bytes = 0: -0.0130 to P(dos) (opposes)
- `SHAP3.files_total_bytes` files_total_bytes = 0: -0.0072 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The model's prediction is heavily influenced by the destination port (80), which is a known weakness of the model.

## Security interpretation

- The observed behavior is consistent with a TCP SYN flood attack, where the attacker sends a flood of SYN packets to the victim, causing the victim to instantiate state for half-open connections, which can exhaust resources.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a TCP SYN port scan, but the evidence (e.g., high packets per second, no data sent by the server, and a server reset) is more consistent with a denial-of-service attack than a port scan.

## Limitations

- The model's prediction is heavily influenced by the destination port (80), which is a known weakness of the model.

## Recommended response

This flow is highly likely to be a denial-of-service attack. Further investigation is recommended to confirm the attack vector and mitigate potential impacts on the network infrastructure.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed values of the network flow record and compare them with the benign reference percentiles to identify any anomalies. | `{"record_id": "rec-f22193"}` | ok | 37 | 25 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-f22193"}` | ok | 53 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-f22193", "target_class": "dos", "top_k": 6}` | ok | 5 | 7 |
| C4 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"record_id": "rec-f22193", "target_class": "probe", "top_k": 6}` | ok | 4 | 7 |
| C5 | retrieve_knowledge | Find information about the 'dos' class and the behavior of TCP SYN flood attacks to understand if the network flow record matches a known attack pattern. | `{"query": "TCP SYN flood half-open connections"}` | ok | 4 | 3 |
| C6 | retrieve_knowledge | Find information about the 'probe' class and the behavior of TCP SYN port scans to understand if the network flow record matches a known scanning pattern. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 2 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 40341/2039, wall-clock: 63.93 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
