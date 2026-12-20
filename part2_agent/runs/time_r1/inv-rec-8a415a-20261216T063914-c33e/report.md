# Incident report: rec-8a415a

| | |
|---|---|
| Investigation | `inv-rec-8a415a-20261216T063914-c33e` |
| Started | 2026-12-16T06:39:14.199+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-8a415a is classified as a DoS attack based on the intrusion detector's prediction, the SHAP explanation, and the observed features. The flow has a very high number of attempts (1339) and different destination ports (3) within the last 60 seconds, which are strong indicators of a DoS attack. Additionally, the packets per second (2000) is extremely high, which is typical of a flood attack. The server did not accept the connection (accepted = 0), and the flow was not closed normally (closed_normally = 0), which is consistent with a DoS attack where the connection isnot

## Key findings

- The flow has a very high number of attempts (1339) within the last 60 seconds.
  - `OBS1.attempts_60s` attempts_60s = 1339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has a high number of different destination ports (3) within the last 60 seconds.
  - `OBS1.ports_60s` ports_60s = 3 (high for benign traffic (between the 75th and 95th percentile))
- The packets per second (2000) is extremely high, which is typical of a flood attack.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server did not accept the connection (accepted = 0), and the flow was not closed normally (closed_normally = 0).
  - `OBS1.accepted` accepted = 0 (56.5% of benign training flows have the value 0)
  - `OBS1.closed_normally` closed_normally = 0 (96.6% of benign training flows have the value 0)
- The intrusion detector predicted the class as 'dos' with a high score.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9999, 'probe': 0.0}
- The SHAP explanation indicates that the features 'attempts_60s', 'ports_60s', and 'pkts_per_sec' strongly support the 'dos' class.
  - `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)

## Observed behaviour

The flow has a very high number of attempts (1339) and different destination ports (3) within the last 60 seconds. The packets per second (2000) is extremely high, which is typical of a flood attack. The server did not accept the connection (accepted = 0), and the flow was not closed normally (closed_normally = 0).

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP explanation indicates that the features 'attempts_60s', 'ports_60s', and 'pkts_per_sec' strongly support the 'dos' class.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0952 to P(dos) (supports)

Opposing features:
- none

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed features are consistent with a TCP SYN flood attack, where the attacker sends a flood of SYN packets to the victim, requesting connection setup but not completing the connection setup, leading to resource exhaustion on the victim's side.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic spike, but the high number of attempts and different destination ports within a short time frame is more indicative of a DoS attack.

## Limitations

- The intrusion detector's prediction is based on the observed features and may not account for all possible scenarios.

## Recommended response

The network flow record rec-8a415a is classified as a DoS attack. It is recommended to investigate further and take appropriate measures to mitigate the attack, such as implementing SYN flood protection mechanisms and monitoring the network for any further suspicious activity.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-8a415a"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-8a415a"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-8a415a", "target_class": "dos"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31240/1391, wall-clock: 44.77 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
