# Incident report: rec-b36a3d

| | |
|---|---|
| Investigation | `inv-rec-b36a3d-20261216T071152-17e6` |
| Started | 2026-12-16T07:11:52.940+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-b36a3d was flagged as a potential denial-of-service (DoS) attack based on the trained intrusion detector and the observed features of the flow. The detector predicted the class 'dos' with a score of 1.0, and the SHAP explanation highlighted features such as 'attempts_60s' and 'ports_60s' as strong contributors to this prediction. The observed behavior of the flow, including a high number of attempts in the last 60 seconds and a low number of different ports targeted, aligns with known DoS attack patterns.

## Key findings

- The flow has a high number of attempts in the last 60 seconds (54191), which is higher than 95% of benign flows.
  - `OBS1.attempts_60s` attempts_60s = 54191 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow targets a single port (80), which is lower than the 25th percentile of benign traffic.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))
- The flow has a high number of attempts in the last 1 second (7692), which is higher than 95% of benign flows.
  - `OBS1.attempts_1s` attempts_1s = 7692 (HIGHER than 95% of benign flows (above the 95th percentile))
- The flow has a high share of packets sent by the client (66.67%), which is higher than 75% of benign traffic.
  - `OBS1.src_pkt_share` src_pkt_share = 0.6667 (high for benign traffic (between the 75th and 95th percentile))
- The flow has a high share of bytes sent by the client (64.52%), which is higher than 75% of benign traffic.
  - `OBS1.src_byte_share` src_byte_share = 0.6452 (high for benign traffic (between the 75th and 95th percentile))
- The flow has a high number of packets per second (2.98), which is typical of benign traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 2.9848 (typical of benign traffic (between the 25th and 75th percentile))

## Observed behaviour

The flow has a high number of attempts in the last 60 seconds, targets a single port, and has a high share of packets and bytes sent by the client. These features are typical of a DoS attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features such as 'attempts_60s' and 'ports_60s', which indicate a high number of attempts and a low number of different ports targeted. The feature 'pkts_per_sec' slightly opposes the prediction.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 54191: +0.4993 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2139 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0684 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 7692: +0.0444 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.9848: -0.0950 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- A high number of attempts in the last 60 seconds is a known behavior of DoS attacks.
  - `KB4.1` [rfc4732#p097] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.1` [nist-800-61r3#p064] NIST SP 800-61r3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management (2025)
- A low number of different ports targeted is a known behavior of DoS attacks.
  - `KB6.1` [rfc4987#p001] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB6.2` [rfc4732#p097] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
- A high number of attempts in the last 1 second is a known behavior of DoS attacks.
  - `KB5.1` [nist-800-61r3#p064] NIST SP 800-61r3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management (2025)
  - `KB5.3` [rfc4987#p017] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a legitimate traffic pattern if the high number of attempts is due to a legitimate service or application. However, the low number of different ports targeted and the high share of packets and bytes sent by the client are more indicative of a DoS attack.

## Limitations

- The detector's prediction is based on the observed features of the flow and may not account for all possible scenarios. Additional analysis may be required to confirm the nature of the flow.

## Recommended response

The flow should be investigated further to confirm whether it is a legitimate traffic pattern or a DoS attack. If it is confirmed to be a DoS attack, appropriate mitigation measures should be taken to prevent further attacks and protect the network infrastructure from potential damage or disruption.

## Sources cited

- `rfc4732#p097`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `nist-800-61r3#p064`: NIST SP 800-61r3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management (2025), NIST. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf
- `rfc4987#p017`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p001`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-b36a3d"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-b36a3d"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-b36a3d", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack, specifically focusing on the 'attempts_60s' and 'ports_60s' features. | `{"query": "DoS attack behavior with high attempts_60s and low ports_60s"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack, specifically focusing on the 'attempts_1s' feature. | `{"query": "DoS attack behavior with high attempts_1s"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack, specifically focusing on the 'dst_port' feature. | `{"query": "DoS attack behavior with low dst_port"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack, specifically focusing on the 'src_rst' feature. | `{"query": "DoS attack behavior with high src_rst"}` | ok | 1 | 3 |
| C8 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack, specifically focusing on the 'src_pkt_share' feature. | `{"query": "DoS attack behavior with high src_pkt_share"}` | ok | 1 | 3 |

LLM calls: 10, tool calls: 8, tokens in/out: 71147/1500, wall-clock: 54.08 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nist-800-61r3#p064, rfc4732#p097, rfc4987#p001, rfc4987#p017
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 60 is in the run's evidence but not in the cited items (claim: "A high number of attempts in the last 60 seconds is a known behavior of DoS attacks.")
- Whether each cited passage supports its claim is checked in the manual audit.
