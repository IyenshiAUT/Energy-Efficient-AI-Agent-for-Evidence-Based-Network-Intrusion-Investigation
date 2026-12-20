# Incident report: rec-9f1acf

| | |
|---|---|
| Investigation | `inv-rec-9f1acf-20261216T075833-8191` |
| Started | 2026-12-16T07:58:33.265+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-9f1acf is classified as a denial-of-service (dos) attack. The high number of attempts from the same client to the same server in the last 1, 10, and 60 seconds strongly supports this classification. The SHAP explanation highlights that the feature 'attempts_60s' is the most significant contributor to the 'dos' prediction. The observed behavior aligns with the characteristics of a TCP SYN flood, which aims to exhaust the victim's resources by overwhelming them with connection requests.

## Key findings

- The number of attempts from the same client to the same server in the last 60 seconds is extremely high, far above the 95th percentile for benign traffic.
  - `OBS1.attempts_60s` attempts_60s = 121979 (HIGHER than 95% of benign flows (above the 95th percentile))
- The feature 'attempts_60s' has the highest contribution to the 'dos' class, indicating that the high number of attempts in the last 60 seconds strongly supports the 'dos' prediction.
  - `SHAP3.attempts_60s` attempts_60s = 121979: +0.4993 to P(dos) (supports)
- The feature 'ports_60s' also contributes positively to the 'dos' class.
  - `SHAP3.ports_60s` ports_60s = 1: +0.2139 to P(dos) (supports)
- The feature 'closed_normally' contributes positively to the 'dos' class.
  - `SHAP3.closed_normally` closed_normally = 0: +0.0686 to P(dos) (supports)
- The feature 'attempts_1s' contributes positively to the 'dos' class.
  - `SHAP3.attempts_1s` attempts_1s = 14821: +0.0446 to P(dos) (supports)
- The feature 'dst_port' contributes positively to the 'dos' class.
  - `SHAP3.dst_port` dst_port = 80: +0.0398 to P(dos) (supports)

## Observed behaviour

The flow is using TCP (ip_proto = 6), which is typical for benign traffic. The duration of the flow is high (52.32 seconds), which is above the 75th percentile for benign traffic. The number of packets sent by both the client and server (src_pkts = 12, dst_pkts = 12) is high for benign traffic. The number of SYN packets sent by the client (src_syn = 12) is above the 95th percentile for benign traffic. The number of attempts from the same client to the same server in the last 1 second (attempts_1s = 14821), 10 seconds (attempts_10s = 99033), and 60 seconds (attempts_60s = 121979) is extremely, 

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The feature 'attempts_60s' has the highest contribution to the 'dos' class, indicating that the high number of attempts in the last 60 seconds strongly supports the 'dos' prediction. The feature 'ports_60s' also contributes positively to the 'dos' class. The feature 'closed_normally' contributes positively to the 'dos' class. The feature 'attempts_1s' contributes positively to the 'dos' class. The feature 'dst_port' contributes positively to the 'dos' class.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 121979: +0.4993 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2139 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0686 to P(dos) (supports)
- `SHAP3.attempts_1s` attempts_1s = 14821: +0.0446 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4587: -0.0949 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed behavior aligns with the characteristics of a TCP SYN flood, which aims to exhaust the victim's resources by overwhelming them with connection requests.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The flow could be a benign flow with a high number of attempts due to a legitimate reason, but the observed behavior does not align with typical benign traffic.

## Limitations

- The detector uses the 'dst_port' feature, which may not be reliable for determining the class of the flow. The observed behavior does not align with typical benign traffic.

## Recommended response

The network flow record rec-9f1acf is classified as a denial-of-service (dos) attack. The high number of attempts from the same client to the same server in the last 1, 10, and 60 seconds strongly supports this classification. The SHAP explanation highlights that the feature 'attempts_60s' is the most significant contributor to the 'dos' prediction. The observed behavior aligns with the behavior,

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-9f1acf"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-9f1acf"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-9f1acf", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of a 'dos' attack to better understand the prediction and compare it with the observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the behavior of a 'probe' attack to better understand the prediction and compare it with the observed features. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of a 'bruteforce' attack to better understand the prediction and compare it with the observed features. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the behavior of a 'benign' flow to better understand the prediction and compare it with the observed features. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 59791/2392, wall-clock: 76.49 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
