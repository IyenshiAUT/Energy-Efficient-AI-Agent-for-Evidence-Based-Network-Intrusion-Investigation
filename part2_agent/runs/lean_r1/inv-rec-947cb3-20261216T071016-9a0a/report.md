# Incident report: rec-947cb3

| | |
|---|---|
| Investigation | `inv-rec-947cb3-20261216T071016-9a0a` |
| Started | 2026-12-16T07:10:16.455+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | yes |

The network flow record rec-947cb3 is flagged as a potential denial-of-service (DoS) attack based on the observed traffic features and the trained intrusion detector's prediction. The traffic exhibits characteristics consistent with a TCP SYN flood, including a high number of attempts to the same server within a short time frame and a lack of server response.

## Key findings

- The number of attempts from the same client to the same server in the 60 seconds before this flow is HIGHER than 95% of benign flows (above the 95th percentile).
  - `OBS1.attempts_60s` attempts_60s = 12553 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'dos' with a score of 1.0, indicating a high confidence in the prediction.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The feature 'attempts_60s' contributed positively to the prediction of 'dos', indicating that the high number of attempts is a strong indicator of a DoS attack.
  - `SHAP3.attempts_60s` attempts_60s = 12553: +0.3017 to P(dos) (supports)
- The feature 'ports_60s' also contributed positively to the prediction of 'dos', indicating that the lack of variation in destination ports is a strong indicator of a DoS attack.
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- The feature 'no_reply' contributed positively to the prediction of 'dos', indicating that the lack of server response is a strong indicator of a DoS attack.
  - `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)
- The feature 'src_bytes_per_pkt' contributed positively to the prediction of 'dos', indicating that the small packet size is a strong indicator of a DoS attack.
  - `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.0886 to P(dos) (supports)

## Observed behaviour

The network flow record rec-947cb3 has a high number of attempts from the same client to the same server within a short time frame, and the server did not respond to the connection attempts. The traffic is consistent with a TCP SYN flood, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but then does not complete the connection setup.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by the high number of attempts from the same client to the same server within a short time frame, the lack of variation in destination ports, the small packet size, and the lack of server response. The low packet rate is an opposing feature.

Supporting features:
- `attempts_60s` (**does not resolve**)
- `ports_60s` (**does not resolve**)
- `src_bytes_per_pkt` (**does not resolve**)
- `closed_normally` (**does not resolve**)

Opposing features:
- `pkts_per_sec` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The observed traffic is consistent with a TCP SYN flood, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but then does not complete the connection setup.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)

## Alternative explanations

- The traffic could be a benign connection attempt that was not completed due to a network issue or a misconfigured server. However, the high number of attempts from the same client to the same server within a short time frame and the lack of server response make this explanation less likely.

## Limitations

- The detector's prediction is based on the observed traffic features and may not account for all possible benign traffic patterns. Further investigation may be required to confirm the nature of the traffic.

## Recommended response

The network flow record rec-947cb3 is flagged as a potential denial-of-service (DoS) attack based on the observed traffic features and the trained intrusion detector's prediction. The traffic exhibits characteristics consistent with a TCP SYN flood, including a high number of attempts to the same server within a short time frame and a lack of server response. Further investigation is recommended, 

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-947cb3"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-947cb3"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-947cb3", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the characteristics of a benign network flow to better understand the prediction and observed features. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the characteristics of a probe attack to better understand the prediction and observed features. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the characteristics of a brute force attack to better understand the prediction and observed features. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 58101/1335, wall-clock: 47.48 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 64% (unresolved: ['attempts_60s', 'closed_normally', 'pkts_per_sec', 'ports_60s', 'src_bytes_per_pkt'])
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
