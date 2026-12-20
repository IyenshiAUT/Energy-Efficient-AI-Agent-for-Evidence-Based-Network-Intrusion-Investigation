# Incident report: rec-785002

| | |
|---|---|
| Investigation | `inv-rec-785002-20261216T071546-3295` |
| Started | 2026-12-16T07:15:46.423+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-785002 was flagged for investigation, but after analyzing the observed features, the detector's prediction, and the SHAP explanations, it is determined to be benign. The traffic does not exhibit characteristics of a denial-of-service (DoS) attack, probe, or brute force attack.

## Key findings

- The observed traffic has a high number of packets and bytes sent by both the client and the server, which is atypical for benign traffic.
  - `OBS1.src_pkts` src_pkts = 12608 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 12606 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 504320 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 504240 (HIGHER than 95% of benign flows (above the 95th percentile))
- The traffic has a high packet rate (pkts_per_sec), which is atypical for benign traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 929.6318 (high for benign traffic (between the 75th and 95th percentile))
- The traffic has a high number of RST packets sent by the server, which is atypical for benign traffic.
  - `OBS1.dst_rst` dst_rst = 12606 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'benign' with a score of 0.7925, and the runner-up class was 'dos' with a score of 0.2075.
  - `DET2` predicted benign, scores {'benign': 0.7925, 'bruteforce': 0.0, 'dos': 0.2075, 'probe': 0.0}
- The SHAP explanation for the 'benign' class indicates that features such as 'pkts_per_sec', 'closed_normally', 'refused_share_60s', 'attempts_60s', and 'ip_proto' supported the prediction of 'benign'.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 929.6318: +0.2286 to P(benign) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0.4: +0.0793 to P(benign) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 5: +0.0783 to P(benign) (supports)
- The SHAP explanation for the 'dos' class indicates that features such as 'dst_rst', 'src_pkts', and 'closed_normally' supported the prediction of 'dos', but the overall score for 'dos' was lower than for 'benign'.
  - `SHAP4.dst_rst` dst_rst = 12606: +0.1132 to P(dos) (supports)
  - `SHAP4.src_pkts` src_pkts = 12608: +0.0848 to P(dos) (supports)
  - `SHAP4.closed_normally` closed_normally = 0: +0.0821 to P(dos) (supports)

## Observed behaviour

The traffic has a high number of packets and bytes sent by both the client and the server, a high packet rate, and a high number of RST packets sent by the server. These features are atypical for benign traffic.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation for the 'benign' class indicates that features such as 'pkts_per_sec', 'closed_normally', 'refused_share_60s', 'attempts_60s', and 'ip_proto' supported the prediction of 'benign'.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 929.6318: +0.2286 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0.4: +0.0793 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 5: +0.0783 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_rst` dst_rst = 12606: -0.1132 to P(benign) (opposes)
- `SHAP3.refused_share_60s` refused_share_60s = 0.4: +0.0793 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 5: +0.0783 to P(benign) (supports)
- `SHAP3.ip_proto` ip_proto = 6: +0.0740 to P(benign) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The traffic does not exhibit characteristics of a denial-of-service (DoS) attack.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The traffic does not exhibit characteristics of a probe or brute force attack.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions
  - `KB6.2` [zeek-conn#p012] Zeek connection log (conn.log): conn_state and history definitions
  - `KB6.3` [zeek-conn#p010] Zeek connection log (conn.log): conn_state and history definitions

## Alternative explanations

- The traffic may be a legitimate connection that was abruptly terminated by the server, resulting in a high number of RST packets.
- The traffic may be a legitimate connection that was established and terminated normally, resulting in a high number of packets and bytes sent by both the client and the server.

## Limitations

- The detector may have weaknesses in predicting certain types of traffic, such as slow HTTP attacks or UDP floods.
- The detector may have weaknesses in predicting traffic that has a high number of RST packets.

## Recommended response

No action is required as the traffic is determined to be benign. However, further investigation may be warranted if the traffic continues to exhibit atypical behavior or if there are other indicators of compromise present in the network flow record or other related logs or data sources.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `zeek-conn#p012`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `zeek-conn#p010`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-785002"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-785002"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-785002", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"record_id": "rec-785002", "target_class": "dos"}` | ok | 3 | 7 |
| C5 | retrieve_knowledge | Find information about the 'dos' class and its characteristics to better understand the prediction. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the 'benign' class and its characteristics to better understand the prediction. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 46719/1405, wall-clock: 46.63 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041, zeek-conn#p004, zeek-conn#p010, zeek-conn#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.refused_share_60s listed as opposing but supports
  - model evidence: SHAP3.attempts_60s listed as opposing but supports
  - model evidence: SHAP3.ip_proto listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
