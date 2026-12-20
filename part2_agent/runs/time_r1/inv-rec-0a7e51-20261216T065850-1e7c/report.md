# Incident report: rec-0a7e51

| | |
|---|---|
| Investigation | `inv-rec-0a7e51-20261216T065850-1e7c` |
| Started | 2026-12-16T06:58:50.491+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | medium | medium | yes |

The network flow record shows characteristics that could be consistent with a denial-of-service (DoS) attack, such as a high number of packets, a high packet rate, and a high number of RST packets. However, the intrusion detector predicted the class as 'benign' with a higher score. The SHAP explanation indicates that the high packet rate and the number of RST packets are contributing factors to the 'dos' class prediction, but the high packet rate also opposes the 'dos' class prediction. Given the conflicting evidence, the evidence is insufficient to definitively classify the flow as an attack.

## Key findings

- The flow has a high number of packets sent by both the client and the server (src_pkts and dst_pkts) which is higher than 95% of benign flows.
  - `OBS1.src_pkts` src_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packet rate (pkts_per_sec) is 956.338, which is higher than 75% of benign flows.
  - `OBS1.pkts_per_sec` pkts_per_sec = 956.338 (high for benign traffic (between the 75th and 95th percentile))
- The number of RST packets sent by the server (dst_rst) is 16,033, which is higher than 95% of benign flows.
  - `OBS1.dst_rst` dst_rst = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
- The intrusion detector predicted the class as 'benign' with a score of 0.7925, and 'dos' as the runner-up class with a score of 0.2075.
  - `DET2` predicted benign, scores {'benign': 0.7925, 'bruteforce': 0.0, 'dos': 0.2075, 'probe': 0.0}
- The SHAP explanation for the 'benign' class indicates that the high packet rate (pkts_per_sec) contributed positively, while the number of RST packets (dst_rst) opposed the 'benign' class prediction.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 956.338: +0.2286 to P(benign) (supports)
  - `SHAP3.dst_rst` dst_rst = 16033: -0.1132 to P(benign) (opposes)
- The SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst) and the number of packets sent by the client (src_pkts) contributed positively, while the high packet rate (pkts_per_sec) opposed the 'dos' class prediction.
  - `SHAP4.dst_rst` dst_rst = 16033: +0.1132 to P(dos) (supports)
  - `SHAP4.src_pkts` src_pkts = 16033: +0.0848 to P(dos) (supports)
  - `SHAP4.pkts_per_sec` pkts_per_sec = 956.338: -0.2151 to P(dos) (opposes)

## Observed behaviour

The flow has a high number of packets, a high packet rate, and a high number of RST packets, which are typically associated with denial-of-service (DoS) attacks.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction for the 'dos' class is supported by the number of RST packets sent by the server, the number of packets sent by the client, and the fact that the connection was not closed normally. However, the high packet rate and the IP protocol (TCP) oppose the 'dos' class prediction.

Supporting features:
- `SHAP4.dst_rst` dst_rst = 16033: +0.1132 to P(dos) (supports)
- `SHAP4.src_pkts` src_pkts = 16033: +0.0848 to P(dos) (supports)
- `SHAP4.closed_normally` closed_normally = 0: +0.0821 to P(dos) (supports)

Opposing features:
- `SHAP4.pkts_per_sec` pkts_per_sec = 956.338: -0.2151 to P(dos) (opposes)
- `SHAP4.ip_proto` ip_proto = 6: -0.0740 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The intrusion detector predicted the class as 'benign' with a higher score than 'dos'.
- The SHAP explanation for the 'benign' class indicates that the high packet rate (pkts_per_sec) contributed positively, while the number of RST packets (dst_rst) opposed the 'benign' class prediction.

## Security interpretation

- High packet rates and RST packets can be associated with denial-of-service (DoS) attacks.
  - `KB5.1` [rfc4987#p003] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- High packet rates can be part of normal traffic or other types of attacks, and further analysis is needed to confirm the nature of the traffic.
  - `KB5.2` [rfc4732#p050] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Alternative explanations

- The high number of packets and RST packets could be due to a legitimate client retrying a refused connection multiple times, which was sometimes predicted as a DoS attack.
- The high packet rate could be part of normal traffic or other types of attacks, and further analysis is needed to confirm the nature of the traffic.

## Limitations

- The intrusion detector's prediction is not the certainty of the decision. The observed behavior must be checked against the prediction.
- The detector uses dst_port, which may not be a reliable indicator of the attack class in this case.

## Recommended response

Further analysis is recommended to confirm the nature of the traffic. A human review is recommended for a more accurate determination of whether the flow is benign or an attack.

## Sources cited

- `rfc4987#p003`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4732#p050`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-0a7e51"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-0a7e51"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-0a7e51", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"record_id": "rec-0a7e51", "target_class": "dos"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of a network flow that is flagged as a potential denial-of-service (dos) attack, specifically focusing on high packet rates and RST packets. | `{"query": "high packet rate and RST packets in dos attack", "top_k": 3}` | ok | 1 | 3 |

LLM calls: 7, tool calls: 5, tokens in/out: 39134/2272, wall-clock: 68.45 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p050, rfc4987#p003
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **2**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP3.pkts_per_sec supports, claim says opposes (claim: "The SHAP explanation for the 'benign' class indicates that the high packet rate (pkts_per_")
  - shap_sign: SHAP4.dst_rst supports, claim says opposes (claim: "The SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst")
  - shap_sign: SHAP4.src_pkts supports, claim says opposes (claim: "The SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst")
- Whether each cited passage supports its claim is checked in the manual audit.
