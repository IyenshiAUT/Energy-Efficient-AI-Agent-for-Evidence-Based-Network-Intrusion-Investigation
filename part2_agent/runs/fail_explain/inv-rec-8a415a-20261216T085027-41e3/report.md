# Incident report: rec-8a415a

| | |
|---|---|
| Investigation | `inv-rec-8a415a-20261216T085027-41e3` |
| Started | 2026-12-16T08:50:27.757+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | incomplete (agent_finished_incomplete) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | none | low | yes |

The network flow record rec-8a415a was flagged as a potential 'dos' attack by the intrusion detector. However, the investigation was incomplete due to the failure of the explain_prediction tool, which prevented a detailed analysis of the features contributing to the prediction. While some observed features (e.g., high packet rate, high number of attempts) are consistent with a DoS attack, the lack of feature attribution and the inability to confirm or refute the prediction based on the model's reasoning limits the confidence in the decision.

## Key findings

- The flow has a very high packet rate (2000 packets per second), which is higher than 95% of benign flows.
  - `OBS6.pkts_per_sec` pkts_per_sec = 2000 (HIGHER than 95% of benign flows (above the 95th percentile))
- There were 109 attempts from the same client to the same server in the last 1 second, which is higher than 95% of benign flows.
  - `OBS6.attempts_1s` attempts_1s = 109 (HIGHER than 95% of benign flows (above the 95th percentile))
- There were 176 attempts from the same client to the same server in the last 10 seconds, which is higher than 95% of benign flows.
  - `OBS6.attempts_10s` attempts_10s = 176 (HIGHER than 95% of benign flows (above the 95th percentile))
- There were 1339 attempts from the same client to the same server in the last 60 seconds, which is higher than 95% of benign flows.
  - `OBS6.attempts_60s` attempts_60s = 1339 (HIGHER than 95% of benign flows (above the 95th percentile))
- The share of finished flows that the server refused in the last 60 seconds is 0.2695, which is higher than 95% of benign flows.
  - `OBS6.refused_share_60s` refused_share_60s = 0.2695 (HIGHER than 95% of benign flows (above the 95th percentile))

## Observed behaviour

The flow has a very high packet rate, a large number of attempts from the same client to the same server in a short time frame, and a high share of refused flows. These features are consistent with a potential DoS attack.

## Model evidence

Explained class: **dos**; output scale: leaf-node class fractions of the decision tree.

The model predicted 'dos' with a high score of 0.9999, but the explain_prediction tool failed to provide feature attribution, making it impossible to determine which features supported or opposed the prediction.

Supporting features:

Opposing features:
- none

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior is consistent with a TCP SYN flood attack, which is a type of DoS attack.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The high number of attempts could also be due to a probe or scanning activity, but the high packet rate and the high share of refused flows are more indicative of a DoS attack.

## Limitations

- The explain_prediction tool failed to provide feature attribution, which is essential for understanding the model's reasoning and verifying the prediction.
- The investigation is incomplete due to the failure of the explain_prediction tool, which prevents a definitive decision.

## Recommended response

Further investigation is required to confirm or refute the 'dos' prediction. This includes retrieving feature attribution from the model and analyzing the behavior in more detail to determine whether it is a legitimate attack or a false positive.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-8a415a"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-8a415a"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"target_class": "dos", "record_id": "rec-8a415a"}` | error | 0 | 0 |
| C4 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-8a415a", "target_class": "dos"}` | error | 0 | 0 |
| C5 | retrieve_knowledge | Look up information about the 'dos' class to understand what behaviors are typically associated with it. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | inspect_traffic | Re-inspect specific features of the network flow record to check for anomalies that may support or contradict the 'dos' prediction. | `{"record_id": "rec-8a415a", "features": ["duration", "pkts_per_sec", "attempts_1s", "ports_1s", "same_port_share_1s", "attempts_10s", "ports_10s", "same_port_share_10s", "attempts_60s", "ports_60s", "same_port_share_60s", "refused_share_60s"]}` | ok | 0 | 12 |
| C7 | retrieve_knowledge | Look up information about the 'probe' class to understand what behaviors are typically associated with it. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C8 | retrieve_knowledge | Look up information about the 'bruteforce' class to understand what behaviors are typically associated with it. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |

LLM calls: 10, tool calls: 8, tokens in/out: 66319/2123, wall-clock: 69.74 s

## Validation

- All required tools completed: **False** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': False, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - uncited: no evidence ID (claim: "The model predicted 'dos' with a high score of 0.9999, but the explain_prediction tool fai")
- Whether each cited passage supports its claim is checked in the manual audit.
