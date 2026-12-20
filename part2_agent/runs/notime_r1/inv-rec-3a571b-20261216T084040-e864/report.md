# Incident report: rec-3a571b

| | |
|---|---|
| Investigation | `inv-rec-3a571b-20261216T084040-e864` |
| Started | 2026-12-16T08:40:40.859+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | none | none | medium | yes |

The network flow record was predicted as 'benign' by the detector, but the observed features (high dst_port, high pkts_per_sec, high src_bytes_per_pkt, and high closed_normally) are not typical of benign traffic. The detector's prediction is over-reliant on the dst_port feature, which is a known weakness. The evidence is insufficient to determine whether the record is benign or an attack.

## Key findings

- The detector predicted the class as 'benign' with a class score of 1.0.
  - `DET2` predicted benign, scores {'benign': 1.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0}
- The observed dst_port value (9904) is higher than 95% of benign flows.
  - `OBS1.dst_port` dst_port = 9904 (HIGHER than 95% of benign flows (above the 95th percentile))
- The observed pkts_per_sec value (107.9157) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.pkts_per_sec` pkts_per_sec = 107.9157 (high for benign traffic (between the 75th and 95th percentile))
- The observed src_bytes_per_pkt value (76.5) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_bytes_per_pkt` src_bytes_per_pkt = 76.5 (high for benign traffic (between the 75th and 95th percentile))
- The observed closed_normally value (1) is rare in benign traffic (only 3.4% of benign flows have this value).
  - `OBS1.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)
- The SHAP explanation indicates that 65% of the support for 'benign' comes from the dst_port feature alone, which is a known weakness of the detector.
  - `SHAP3.dst_port` dst_port = 9904: +0.5594 to P(benign) (supports)
  - `SHAP3` SHAP for benign: base 0.25 -> score 1.0; warning: 65% of the support for benign comes from dst_port alone. The detector is known to over-rely on the port; check the behaviour features or explain an alternative class before relying on this.

## Observed behaviour

The observed features (high dst_port, high pkts_per_sec, high src_bytes_per_pkt, and high closed_normally) are not typical of benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The model's prediction of 'benign' is supported by features such as dst_port, src_pkts, pkts_per_sec, and src_ip_bytes, but opposed by dst_bytes_per_pkt and closed_normally.

Supporting features:
- `SHAP3.dst_port` dst_port = 9904: +0.5594 to P(benign) (supports)
- `SHAP3.src_pkts` src_pkts = 2: +0.1762 to P(benign) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 107.9157: +0.0703 to P(benign) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 153: +0.0529 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 40: -0.0699 to P(benign) (opposes)
- `SHAP3.closed_normally` closed_normally = 1: -0.0330 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The observed features (high dst_port, high pkts_per_sec, high src_bytes_per_pkt, and high closed_normally) are not typical of benign traffic.

## Security interpretation

- High dst_port values are not typical of benign traffic.
  - `OBS1.dst_port` dst_port = 9904 (HIGHER than 95% of benign flows (above the 95th percentile))
- High pkts_per_sec values are not typical of benign traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 107.9157 (high for benign traffic (between the 75th and 95th percentile))
- High src_bytes_per_pkt values are not typical of benign traffic.
  - `OBS1.src_bytes_per_pkt` src_bytes_per_pkt = 76.5 (high for benign traffic (between the 75th and 95th percentile))

## Alternative explanations

- The detector's prediction may be over-reliant on the dst_port feature, which is a known weakness.

## Limitations

- The detector may over-rely on the dst_port feature, which could lead to inaccurate predictions.

## Recommended response

Further investigation is recommended to validate the findings and interpret the evidence in the context of the network environment. A human review is advised to ensure the accuracy of the classification and to rule out potential attacks or anomalies that may have been missed by the detector due to its known weaknesses.

## Sources cited


## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it is benign or an attack. | `{"record_id": "rec-3a571b"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-3a571b"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-3a571b", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's alternative class 'bruteforce' for the network flow record. | `{"record_id": "rec-3a571b", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the significance of a high dst_port value in network flow records. | `{"query": "high dst_port value in network flow records"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the significance of a high pkts_per_sec value in network flow records. | `{"query": "high pkts_per_sec value in network flow records"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the significance of a high src_bytes_per_pkt value in network flow records. | `{"query": "high src_bytes_per_pkt value in network flow records"}` | ok | 1 | 3 |
| C8 | retrieve_knowledge | Find information about the significance of a high src_byte_share value in network flow records. | `{"query": "high src_byte_share value in network flow records"}` | ok | 1 | 3 |
| C9 | retrieve_knowledge | Find information about the significance of a high closed_normally value in network flow records. | `{"query": "high closed_normally value in network flow records"}` | ok | 1 | 3 |

LLM calls: 11, tool calls: 9, tokens in/out: 63926/2043, wall-clock: 65.56 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: none
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
