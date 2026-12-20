# Incident report: rec-6b91c6

| | |
|---|---|
| Investigation | `inv-rec-6b91c6-20261216T073430-7790` |
| Started | 2026-12-16T07:34:30.116+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-6b91c6 is flagged as a potential denial-of-service (DoS) attack based on the observed traffic features and the trained intrusion detector's prediction. The traffic exhibits a high number of connection attempts within a short time frame, which is consistent with a DoS attack pattern.

## Key findings

- The number of attempts in the last 60 seconds (attempts_60s) is higher than 95% of benign flows, indicating a potential flood of connection attempts.
  - `OBS1.attempts_60s` attempts_60s = 972 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'dos' with a score of 1.0, indicating a high confidence in the prediction.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation highlights that the feature 'attempts_60s' and 'ports_60s' strongly support the 'dos' class prediction, while 'pkts_per_sec' slightly opposes it.
  - `SHAP3.attempts_60s` attempts_60s = 972: +0.4993 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 3: +0.2131 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 174.3072: -0.0913 to P(dos) (opposes)
- The destination port (dst_port) is 80, which is lower than the 25th percentile of benign traffic, suggesting an unusual target port for this type of traffic.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The traffic is consistent with a TCP SYN flood attack, where the attacker sends a large number of SYN packets to overwhelm the server's connection backlog.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The traffic shows a high number of connection attempts within a short time frame, with a low duration and high packet rate, which is typical of a DoS attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as 'attempts_60s' and 'ports_60s', which indicate a high number of connection attempts and a limited number of ports targeted, consistent with a DoS attack.

Supporting features:
- `attempts_60s` (**does not resolve**)
- `ports_60s` (**does not resolve**)
- `closed_normally` (**does not resolve**)
- `attempts_1s` (**does not resolve**)

Opposing features:
- `pkts_per_sec` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The traffic is consistent with a TCP SYN flood attack, where the attacker sends a large number of SYN packets to overwhelm the server's connection backlog.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The traffic could be part of a legitimate service with high traffic volume, but the observed features (such as the high number of attempts and low duration) are more consistent with a DoS attack than with normal traffic.

## Limitations

- The detector's prediction is based on the observed features and may not account for all possible benign traffic patterns.
- The traffic could be part of a legitimate service with high traffic volume, but the observed features (such as the high number of attempts and low duration) are more consistent with a DoS attack than with normal traffic.

## Recommended response

The network flow record should be blocked or further investigated to prevent potential denial-of-service attacks on the server. The traffic should be monitored closely to ensure that it does not cause any disruption to the service or network performance.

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

LLM calls: 9, tool calls: 7, tokens in/out: 58594/1224, wall-clock: 44.61 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 71% (unresolved: ['attempts_1s', 'attempts_60s', 'closed_normally', 'pkts_per_sec', 'ports_60s'])
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
