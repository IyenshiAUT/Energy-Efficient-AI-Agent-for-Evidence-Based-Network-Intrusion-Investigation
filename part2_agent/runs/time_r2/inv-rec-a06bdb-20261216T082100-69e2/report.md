# Incident report: rec-a06bdb

| | |
|---|---|
| Investigation | `inv-rec-a06bdb-20261216T082100-69e2` |
| Started | 2026-12-16T08:21:00.996+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | medium | medium | yes |

The network flow record rec-a06bdb exhibits characteristics that are consistent with both benign and potential DoS attack behavior. The trained intrusion detector predicted it as 'benign' with a score of 0.7189, and 'dos' as the runner-up class with a score of 0.2811. The observed behavior aligns with normal TCP connection establishment and termination, but the high number of attempts and the low destination port may be indicative of a potential DoS attack. The evidence is not conclusive.

## Key findings

- The flow used TCP (ip_proto = 6), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
- The duration of the flow was 58.91 seconds, which is higher than 95% of benign flows, indicating a potentially long connection.
  - `OBS1.duration` duration = 58.9124 (HIGHER than 95% of benign flows (above the 95th percentile))
- The client and server sent 14 packets each, which is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_pkts` src_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
- The client sent 14 SYN packets, which is higher than 95% of benign flows, suggesting potential for a SYN flood.
  - `OBS1.src_syn` src_syn = 14 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port was 80, which is low for benign traffic (between the 5th and 25th percentile), possibly indicating a targeted port.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The number of attempts in the last 1 second, 10 seconds, and 60 seconds were all extremely high, indicating a potential for a flood or brute force attack.
  - `OBS1.attempts_1s` attempts_1s = 13504 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.attempts_10s` attempts_10s = 96556 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.attempts_60s` attempts_60s = 115899 (HIGHER than 95% of benign flows (above the 95th percentile))

## Observed behaviour

The flow did not close normally, and the payload share was 0, which is typical of benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The features that supported the prediction of 'benign' included duration, pkts_per_sec, refused_share_60s, and dst_port.

Supporting features:
- `SHAP3.duration` duration = 58.9124: +0.2780 to P(benign) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4753: +0.1853 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 80: +0.0890 to P(benign) (supports)

Opposing features:
- `SHAP3.attempts_60s` attempts_60s = 115899: -0.2837 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The high number of attempts in the last 1 second, 10 seconds, and 60 seconds may indicate a potential for a flood or brute force attack.

## Security interpretation

- TCP SYN flood attacks involve sending a flood of SYN packets to exhaust the backlog of half-open connections.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- A normal TCP connection is characterized by the conn_state SF, which is consistent with the observed behavior of the flow.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Alternative explanations

- The high number of attempts and the low destination port may be indicative of a potential DoS attack, but the evidence is not conclusive.

## Limitations

- The detector's prediction is not the certainty of the decision. The observed behavior must be checked against the prediction.

## Recommended response

Further investigation is recommended to determine whether the flow is benign or an attack. The evidence is not conclusive, and the flow may require additional analysis to rule out a potential DoS attack.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-a06bdb"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-a06bdb"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-a06bdb", "target_class": "benign"}` | ok | 3 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"target_class": "dos", "record_id": "rec-a06bdb"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'dos' class to understand if the observed behavior aligns with known DoS attack patterns. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Look up information about the 'benign' class to understand if the observed behavior aligns with known benign traffic patterns. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 47079/1828, wall-clock: 57.87 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041, zeek-conn#p004
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
