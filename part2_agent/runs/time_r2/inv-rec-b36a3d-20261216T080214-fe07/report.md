# Incident report: rec-b36a3d

| | |
|---|---|
| Investigation | `inv-rec-b36a3d-20261216T080214-fe07` |
| Started | 2026-12-16T08:02:14.906+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | none | medium | yes |

The network flow record rec-b36a3d was flagged as a potential denial-of-service (DoS) attack by the intrusion detector. However, the observed behavior does not clearly align with the characteristics of a DoS attack, and the evidence is inconclusive.

## Key findings

- The intrusion detector predicted the class as 'dos' with a score of 1.0.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation highlights that the feature 'attempts_60s' (value: 54191) and 'ports_60s' (value: 1) significantly support the prediction of a DoS attack.
  - `SHAP3.attempts_60s` attempts_60s = 54191: +0.4993 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2139 to P(dos) (supports)
- The observed features from the inspect_traffic function show that the flow has a low number of packets and bytes, and the connection was accepted by the server, which is more typical of benign traffic.
  - `OBS1.src_pkts` src_pkts = 2 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.dst_pkts` dst_pkts = 1 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.accepted` accepted = 1 (43.5% of benign training flows have the value 1)
- The feature 'src_rst' is higher than 95% of benign flows, which might indicate an anomaly, but it is not sufficient to confirm a DoS attack on its own.
  - `OBS1.src_rst` src_rst = 1 (HIGHER than 95% of benign flows (above the 95th percentile))
- Retrieved knowledge about TCP SYN flood attacks supports the mechanism of overwhelming a server with connection requests, but the observed behavior does not clearly align with this mechanism.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Observed behaviour

The flow has a low number of packets and bytes, and the connection was accepted by the server, which is more typical of benign traffic.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction is supported by features indicating a high number of attempts to the same server within the last 60 seconds and a low number of different ports targeted. However, the feature 'pkts_per_sec' opposes the prediction.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 54191: +0.4993 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2139 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0684 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 7692: +0.0444 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.9848: -0.0950 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- OBS1.src_pkts
- OBS1.dst_pkts
- OBS1.accepted

## Security interpretation

- TCP SYN flood attacks involve overwhelming a server with connection requests, leading to resource exhaustion.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The observed behavior is more consistent with benign traffic, as the flow has a low number of packets and bytes, and the connection was accepted by the server.

## Limitations

- The intrusion detector's prediction may be influenced by features such as 'attempts_60s' and 'ports_60s', which may not be sufficient to confirm a DoS attack on their own.

## Recommended response

Further investigation or human review is recommended to determine whether the network flow record rec-b36a3d is an attack or benign traffic, as the evidence is inconclusive at this time.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-b36a3d"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-b36a3d"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"top_k": 6, "record_id": "rec-b36a3d", "target_class": "dos"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a 'dos' attack to better understand the prediction and compare it with the observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31206/1428, wall-clock: 45.47 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
