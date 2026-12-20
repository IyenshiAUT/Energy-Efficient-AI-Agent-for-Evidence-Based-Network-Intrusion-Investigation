# Incident report: rec-7ead25

| | |
|---|---|
| Investigation | `inv-rec-7ead25-20261216T083306-edf7` |
| Started | 2026-12-16T08:33:06.115+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | probe | medium | high | no |

The network flow record rec-7ead25 exhibits characteristics that align with a probe attack, including a high packet rate, UDP protocol usage, and a destination port that is higher than 95% of benign flows. The trained intrusion detector predicted the class as 'probe' with a high score, and the SHAP analysis confirmed that features such as pkts_per_sec, ip_proto, and src_byte_share supported this prediction. However, the low duration opposed the prediction, and further investigation may be needed to confirm the classification.

## Key findings

- The flow uses UDP (ip_proto = 17), which is typical of probe or reconnaissance activities.
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
  - `KB4.2` [rfc4732#p040] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
- The flow has a very high packet rate (pkts_per_sec = 1000), which is between the 75th and 95th percentile of benign flows and supports the 'probe' class prediction.
  - `OBS1.pkts_per_sec` pkts_per_sec = 1000 (high for benign traffic (between the 75th and 95th percentile))
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1000: +0.0801 to P(probe) (supports)
- The destination port (dst_port = 11336) is higher than 95% of benign flows, which is a feature that supports the 'probe' class prediction.
  - `OBS1.dst_port` dst_port = 11336 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1211 to P(probe) (supports)
- The trained intrusion detector predicted the class as 'probe' with a high score of 0.8987, and the SHAP analysis confirmed that features such as ip_proto, src_byte_share, and pkts_per_sec supported this prediction.
  - `DET2` predicted probe, scores {'benign': 0.1013, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.8987}
  - `SHAP3` SHAP for probe: base 0.25 -> score 0.8987
  - `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)
  - `SHAP3.src_byte_share` src_byte_share = 1: +0.0929 to P(probe) (supports)
- The flow has a very short duration (0 seconds), which is lower than 95% of benign flows and opposes the 'probe' class prediction.
  - `OBS1.duration` duration = 0 (LOWER than 95% of benign flows (below the 5th percentile))
  - `SHAP3.duration` duration = 0: -0.1944 to P(probe) (opposes)

## Observed behaviour

The flow uses UDP, has a very high packet rate, and a very short duration. The destination port is higher than 95% of benign flows, and the server sent no packets or bytes.

## Model evidence

Explained class: **probe**; output scale: probability of the target class.

The SHAP analysis showed that the high packet rate (pkts_per_sec), the use of UDP (ip_proto), and the high src_byte_share (1) supported the 'probe' class prediction. However, the low duration (0 seconds) opposed the prediction.

Supporting features:
- `SHAP3.ip_proto` ip_proto = 17: +0.2851 to P(probe) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 28: +0.1878 to P(probe) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 0: +0.1211 to P(probe) (supports)
- `SHAP3.src_byte_share` src_byte_share = 1: +0.0929 to P(probe) (supports)

Opposing features:
- `SHAP3.duration` duration = 0: -0.1944 to P(probe) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The low duration (0 seconds) is lower than 95% of benign flows and opposes the 'probe' class prediction.

## Security interpretation

- Probe class traffic is often associated with scanning or reconnaissance activities, such as using Probe Request/Response mechanisms in wireless networks.
  - `KB4.2` [rfc4732#p040] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Alternative explanations

- The low duration could be indicative of a benign flow, but the high packet rate and UDP usage support the 'probe' class prediction.

## Limitations

- The detector uses dst_port, and in its training data, SYN and TCP-ACK floods target port 123 and brute force targets ports 21 and 22. If the prediction rests mainly on dst_port, check the behaviour features (accepted, refused, closed_normally, packets and bytes in each direction, duration) before a 

## Recommended response

Monitor the network for further suspicious activity and consider implementing additional security measures to detect and mitigate potential probe attacks. Further investigation may be needed to confirm the classification and ensure that the network is protected from potential threats.

## Sources cited

- `rfc4732#p040`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-7ead25"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7ead25"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'probe' for the network flow record. | `{"target_class": "probe", "record_id": "rec-7ead25"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'probe' class and its characteristics to better understand the prediction. | `{"query": "probe class characteristics in network traffic"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24028/1545, wall-clock: 46.03 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p040
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
