# Incident report: rec-8a415a

| | |
|---|---|
| Investigation | `inv-rec-8a415a-20261216T073251-48af` |
| Started | 2026-12-16T07:32:51.210+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | yes |

The network flow record rec-8a415a is classified as a denial-of-service (DoS) attack based on the high number of connection attempts, packets per second, and the low duration of the flow, which are all indicative of a flood attack.

## Key findings

- The flow has a very high number of attempts in the last 60 seconds (1339), which is higher than 95% of benign flows.
  - `OBS1.attempts_60s` attempts_60s = 1339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has a very high number of packets per second (2000), which is higher than 95% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has a very low duration (0.0001 seconds), which is lower than 95% of benign flows.
  - `OBS1.duration` duration = 0.0001 (LOWER than 95% of benign flows (below the 5th percentile))
- The detector predicted the class as 'dos' with a high score (0.9999), and the SHAP explanation indicates that features like 'attempts_60s', 'pkts_per_sec', and 'ports_60s' strongly support the 'dos' class.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9999, 'probe': 0.0}
  - `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)
- The flow's destination port (80) is low for benign traffic, which is consistent with a flood attack targeting a specific port.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The knowledge retrieved about TCP SYN flood attacks supports the interpretation of this flow as a DoS attack.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a very high number of connection attempts, packets per second, and a very low duration, which are all indicative of a flood attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is strongly supported by features like 'attempts_60s', 'pkts_per_sec', and 'ports_60s', which are all indicative of a flood attack.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 1339: +0.1625 to P(dos) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2000: +0.1364 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 3: +0.2547 to P(dos) (supports)

Opposing features:
- `SHAP3.closed_normally` closed_normally = 0: +0.0952 to P(dos) (supports)
- `SHAP3.burst` burst = 0.0814: +0.0509 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 109: +0.0446 to P(dos) (supports)
- `SHAP3.same_port_share_1s` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The flow's destination port (80) is low for benign traffic, but this could also be a legitimate traffic pattern.
- The flow's duration is very low, but this could be due to a legitimate connection that was quickly terminated.

## Security interpretation

- The flow is consistent with a TCP SYN flood attack, which is a type of DoS attack that exhausts the victim's resources by sending a large number of SYN packets.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The flow's high number of connection attempts and packets per second are consistent with a flood attack, which is a common DoS attack technique.
  - `OBS1.attempts_60s` attempts_60s = 1339 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))

## Alternative explanations

- The flow could be a legitimate traffic pattern, but the high number of connection attempts and packets per second make this unlikely.
- The flow could be a probe attack, but the high number of connection attempts and packets per second are more consistent with a DoS attack.

## Limitations

- The detector's prediction is based on the flow's features, which may not always be accurate in distinguishing between benign and malicious traffic.
- The flow's low duration and high number of connection attempts could be due to a legitimate connection that was quickly terminated.

## Recommended response

The flow should be blocked or mitigated as it is likely a DoS attack. Further investigation is recommended to confirm the attack and take appropriate action to protect the network from further attacks.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-8a415a"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-8a415a"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-8a415a", "target_class": "dos"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the characteristics of a probe attack to better understand the prediction and observed features. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the characteristics of a brute force attack to better understand the prediction and observed features. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |
| C7 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-8a415a", "target_class": "benign"}` | ok | 3 | 7 |

LLM calls: 9, tool calls: 7, tokens in/out: 58939/1409, wall-clock: 49.34 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 96% (unresolved: ['SHAP3.same_port_share_1s'])
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.closed_normally listed as opposing but supports
  - model evidence: SHAP3.burst listed as opposing but supports
  - model evidence: SHAP3.attempts_1s listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
