# Incident report: rec-acf6b0

| | |
|---|---|
| Investigation | `inv-rec-acf6b0-20261216T081539-042b` |
| Started | 2026-12-16T08:15:39.498+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-acf6b0 is indicative of a DoS attack. The intrusion detector predicted 'dos' with a score of 1.0, and the SHAP explanation highlights features such as attempts_60s, ports_60s, and no_reply as strong contributors to this prediction. The observed traffic shows a high number of attempts to the same server within a short time frame, and the server did not respond to the client's packets, which is typical of a DoS attack.

## Key findings

- The number of attempts to the same server in the last 60 seconds is significantly higher than the 95th percentile of benign traffic.
  - `OBS1.attempts_60s` attempts_60s = 7829 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server did not respond to the client's packets, which is typical of a DoS attack.
  - `OBS1.no_reply` no_reply = 1 (10.2% of benign training flows have the value 1)
- The intrusion detector predicted 'dos' with a score of 1.0.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation supports the prediction of 'dos', with features such as attempts_60s, ports_60s, and no_reply contributing positively to the score for the 'dos' class.
  - `SHAP3.attempts_60s` attempts_60s = 7829: +0.3017 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
  - `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)
- The retrieved knowledge about TCP SYN flood attacks aligns with the observed behavior, where the attacker sends a flood of SYN packets to the victim, requesting connection setup but not completing the connection setup, leading to resource exhaustion on the victim's side.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a high number of attempts to the same server within a short time frame, and the server did not respond to the client's packets.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as attempts_60s, ports_60s, and no_reply, while pkts_per_sec opposes the prediction.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 7829: +0.3017 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3824: -0.0734 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with a TCP SYN flood attack, where the attacker sends a flood of SYN packets to the victim, requesting connection setup but not completing the connection setup, leading to resource exhaustion on the victim's side.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic spike, but the high number of attempts and lack of server response make this unlikely.

## Limitations

- The intrusion detector's prediction is based on the observed features, and while the SHAP explanation supports the prediction, it does not provide a definitive proof of the attack.

## Recommended response

The network flow record rec-acf6b0 is indicative of a DoS attack, and appropriate mitigation measures should be taken to prevent further attacks and protect the network resources from being exhausted. The traffic should be blocked, and the source IP address should be logged for further investigation and potential blacklisting if the attack persists.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-acf6b0"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-acf6b0"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-acf6b0", "target_class": "dos", "top_k": 6}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 30970/1347, wall-clock: 43.22 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
