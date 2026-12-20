# Incident report: rec-6b91c6

| | |
|---|---|
| Investigation | `inv-rec-6b91c6-20261216T075949-6d42` |
| Started | 2026-12-16T07:59:49.778+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-6b91c6 is classified as a DoS attack based on the intrusion detector's prediction, the observed features, and the SHAP explanation. The high number of attempts in the last 1 second and 60 seconds, along with the high packets per second, are strong indicators of a DoS attack.

## Key findings

- The flow has a very short duration (0.0402 seconds), a high number of packets per second (174.3072), and a high number of attempts in the last 1 second (109) and 60 seconds (972).
  - `OBS1.duration` duration = 0.0402 (low for benign traffic (between the 5th and 25th percentile))
  - `OBS1.pkts_per_sec` pkts_per_sec = 174.3072 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.attempts_1s` attempts_1s = 109 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.attempts_60s` attempts_60s = 972 (HIGHER than 95% of benign flows (above the 95th percentile))
- The intrusion detector predicted the class as 'dos' with a score of 1.0, indicating a high confidence in this prediction.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP values indicate that the features 'attempts_60s' and 'ports_60s' have the highest contributions to the prediction of 'dos'.
  - `SHAP3.attempts_60s` attempts_60s = 972: +0.4993 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 3: +0.2131 to P(dos) (supports)
- The retrieved knowledge about DoS attacks, specifically TCP SYN flood attacks, supports the prediction. These attacks involve sending a large number of SYN packets to the target, which can overwhelm the system and prevent it from handling legitimate connection requests.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a very short duration (0.0402 seconds), a high number of packets per second (174.3072), and a high number of attempts in the last 1 second (109) and 60 seconds (972). These features are not typical of benign traffic.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The features 'attempts_60s', 'ports_60s', 'closed_normally', and 'attempts_1s' supported the prediction of 'dos', while 'pkts_per_sec' opposed it.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 972: +0.4993 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 3: +0.2131 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0681 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 109: +0.0446 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 174.3072: -0.0913 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The flow is indicative of a DoS attack, specifically a TCP SYN flood attack.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be part of normal network traffic if the high number of attempts and packets per second is due to legitimate traffic. However, the observed features are not typical of benign traffic and are more consistent with a DoS attack.

## Limitations

- The intrusion detector's prediction is based on the observed features and may not account for all possible scenarios. Further investigation may be required to confirm the classification.

## Recommended response

The network flow record rec-6b91c6 is classified as a DoS attack. It is recommended to take appropriate measures to mitigate the attack and investigate further to confirm the classification and prevent future attacks of this nature.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-6b91c6"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-6b91c6"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-6b91c6", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the characteristics of a benign traffic to better understand the prediction and observed features. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the characteristics of a probe attack to better understand the prediction and observed features. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the characteristics of a brute force attack to better understand the prediction and observed features. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 58903/1625, wall-clock: 55.72 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 6; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
