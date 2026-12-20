# Incident report: rec-947cb3

| | |
|---|---|
| Investigation | `inv-rec-947cb3-20261216T080045-e780` |
| Started | 2026-12-16T08:00:45.520+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-947cb3 is classified as a DoS attack based on the intrusion detector's prediction, the observed traffic features, and the SHAP explanation. The evidence indicates a high number of attempts to the same server within a short time frame, and the destination port is low for benign traffic. These findings align with the characteristics of a TCP SYN flood attack.

## Key findings

- The number of attempts to the same server within 60 seconds is higher than 95% of benign flows.
  - `OBS1.attempts_60s` attempts_60s = 12553 (HIGHER than 95% of benign flows (above the 95th percentile))
- The intrusion detector predicted the class as 'dos' with a score of 1.0.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation supports the prediction of 'dos' by highlighting features such as attempts_60s, ports_60s, and no_reply.
  - `SHAP3.attempts_60s` attempts_60s = 12553: +0.3017 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
  - `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)
- The destination port is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))

## Observed behaviour

The flow has a high number of attempts to the same server within a short time frame, and the destination port is low for benign traffic. The server did not reply to the client's packets.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as attempts_60s, ports_60s, and no_reply, and opposed by pkts_per_sec.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 12553: +0.3017 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3897: -0.0734 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior aligns with the characteristics of a TCP SYN flood attack, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but does not complete the connection setup, leading to resource exhaustion on the victim's side.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic pattern if the high number of attempts is due to a legitimate service or application. However, the low destination port and lack of server response make this less likely.

## Limitations

- The intrusion detector's prediction is based on the trained model and may not account for all possible scenarios. Further investigation may be required to confirm the classification.

## Recommended response

The network flow record rec-947cb3 is classified as a DoS attack. It is recommended to take appropriate measures to mitigate the attack and protect the network resources from being exhausted. Further investigation may be required to confirm the classification and understand the source of the attack.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-947cb3"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-947cb3"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-947cb3", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 30917/1182, wall-clock: 39.09 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
