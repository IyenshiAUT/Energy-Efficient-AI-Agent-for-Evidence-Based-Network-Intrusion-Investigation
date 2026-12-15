# Incident report: val-81dceb

| | |
|---|---|
| Investigation | `inv-val-81dceb-20261212T121309-19d5` |
| Started | 2026-12-12T12:13:09.997+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-netslab5g-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record val-81dceb is classified as a denial-of-service (dos) attack. The evidence includes high packets per second, low connection duration, and a connection state that is not typical of benign traffic. The trained intrusion detector predicted 'dos' with a high score, and the SHAP contributions support this prediction, particularly the destination port (80) and the lack of server data transfer.

## Key findings

- The destination port (80) is typical of benign traffic but is a major contributor to the 'dos' prediction.
  - `OBS1.dst_port` dst_port = 80 (typical of benign traffic (between the 25th and 75th percentile))
  - `SHAP3.dst_port` dst_port = 80: +0.4843 to P(dos) (supports)
- The connection duration is lower than 95% of benign flows, indicating a potential attack.
  - `OBS1.duration` duration = 0.0001 (LOWER than 95% of benign flows (below the 5th percentile))
- The packets per second is high for benign traffic, which is consistent with a denial-of-service attack.
  - `OBS1.pkts_per_sec` pkts_per_sec = 66666.6667 (high for benign traffic (between the 75th and 95th percentile))
- The connection state 'RSTRH' is not among the most common values in benign traffic, suggesting an abnormal behavior.
  - `OBS1.conn_state` conn_state = RSTRH (not among the 5 most common values in benign training flows)
- The trained intrusion detector predicted 'dos' with a high score (0.9992), and the SHAP contributions support this prediction.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9992, 'probe': 0.0007}
  - `SHAP3` SHAP for dos: base 0.25 -> score 0.9992; warning: 61% of the support for dos comes from dst_port alone. The detector is known to over-rely on the port; check the behaviour features or explain an alternative class before relying on this.
- The retrieved knowledge about TCP SYN flood attacks aligns with the observed behavior, supporting the 'dos' classification.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The network flow has a very short duration, high packets per second, and no data transfer from the server, which is consistent with a denial-of-service attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is primarily supported by the destination port (80), the lack of server data transfer, and the service field. However, the lack of GET method and low source bytes oppose the prediction.

Supporting features:
- `SHAP3.dst_port` dst_port = 80: +0.4843 to P(dos) (supports)
- `SHAP3.hist_resp_data` hist_resp_data = 0: +0.2920 to P(dos) (supports)
- `SHAP3.service` service = -: +0.0060 to P(dos) (supports)

Opposing features:
- `SHAP3.is_GET_mthd` is_GET_mthd = 0: -0.0310 to P(dos) (opposes)
- `SHAP3.src_bytes` src_bytes = 0: -0.0130 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The 'probe' class was also considered, but the SHAP contributions for 'probe' do not strongly support this class, and the retrieved knowledge about port scanning does not align as closely with the observed behavior.

## Security interpretation

- The observed behavior aligns with a TCP SYN flood attack, which is a known denial-of-service attack mechanism.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The 'probe' class was considered, but the evidence does not strongly support this classification. The retrieved knowledge about port scanning does not align as closely with the observed behavior.

## Limitations

- The detector relies heavily on the destination port, which may lead to over-reliance on this feature. However, the observed behavior, including high packets per second and low connection duration, supports the 'dos' classification.

## Recommended response

This is a high-severity denial-of-service attack. Immediate mitigation measures should be taken to prevent further impact on the network and systems. Investigate the source of the attack and implement appropriate defenses, such as rate limiting and SYN flood protection mechanisms, to prevent similar attacks in the future.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed values of the network flow record and compare them with the benign reference percentiles to identify any anomalies. | `{"record_id": "val-81dceb"}` | ok | 14 | 25 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "val-81dceb"}` | ok | 31 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"target_class": "dos", "top_k": 6, "record_id": "val-81dceb"}` | ok | 6 | 7 |
| C4 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"record_id": "val-81dceb", "target_class": "probe", "top_k": 6}` | ok | 3 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'dos' class to understand if the observed behavior aligns with known attack mechanisms. | `{"query": "TCP SYN flood half-open connections"}` | ok | 2 | 3 |
| C6 | retrieve_knowledge | Look up information about the 'probe' class to understand if the observed behavior aligns with known scanning or reconnaissance behaviors. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 39945/1742, wall-clock: 56.32 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
