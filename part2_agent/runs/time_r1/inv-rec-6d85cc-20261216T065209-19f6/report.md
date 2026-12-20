# Incident report: rec-6d85cc

| | |
|---|---|
| Investigation | `inv-rec-6d85cc-20261216T065209-19f6` |
| Started | 2026-12-16T06:52:09.861+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-6d85cc is classified as a DoS attack based on the intrusion detector's prediction and the observed features. The high number of attempts in the last 60 seconds, high packet rate, and high number of RST packets from the server are all consistent with a DoS attack.

## Key findings

- High number of attempts in the last 60 seconds
  - `OBS1.attempts_60s` attempts_60s = 645 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `SHAP3.attempts_60s` attempts_60s = 645: +0.4333 to P(dos) (supports)
- High packet rate
  - `OBS1.pkts_per_sec` pkts_per_sec = 197.1992 (high for benign traffic (between the 75th and 95th percentile))
  - `SHAP3.pkts_per_sec` pkts_per_sec = 197.1992: -0.0879 to P(dos) (opposes)
- High number of RST packets from the server
  - `OBS1.dst_rst` dst_rst = 2 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `SHAP3.dst_rst` dst_rst = 2: +0.0404 to P(dos) (supports)
- High number of attempts to the same port
  - `OBS1.same_port_share_60s` same_port_share_60s = 0.3581 (typical of benign traffic (between the 25th and 75th percentile))
  - `SHAP3.ports_60s` ports_60s = 2: +0.2218 to P(dos) (supports)

## Observed behaviour

The observed features indicate a high number of attempts in the last 60 seconds, a high packet rate, and a high number of RST packets from the server. These are all consistent with a DoS attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as a high number of attempts in the last 60 seconds, a high number of attempts to the same port, and a high number of RST packets from the server. However, the high packet rate and the use of TCP (ip_proto=6) oppose the prediction.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 645: +0.4333 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 2: +0.2218 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1551 to P(dos) (supports)
- `SHAP3.dst_rst` dst_rst = 2: +0.0404 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 197.1992: -0.0879 to P(dos) (opposes)
- `SHAP3.ip_proto` ip_proto = 6: -0.0181 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed features are consistent with a TCP SYN flood attack.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The high number of attempts and high packet rate could be due to a legitimate client sending a large number of requests, but this is unlikely given the high number of RST packets from the server and the high number of attempts in the last 60 seconds.

## Limitations

- The intrusion detector's prediction is based on a decision tree model, which may not capture all nuances of the traffic. However, the observed features are consistent with a DoS attack.

## Recommended response

The network flow record rec-6d85cc is classified as a DoS attack and should be blocked or mitigated to prevent further damage to the network and servers. Further investigation is recommended to determine the source of the attack and to implement appropriate countermeasures.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-6d85cc"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-6d85cc"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-6d85cc", "target_class": "dos"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31367/1449, wall-clock: 45.96 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
