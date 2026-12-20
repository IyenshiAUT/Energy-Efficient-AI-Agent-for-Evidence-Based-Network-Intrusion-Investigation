# Incident report: rec-be74d2

| | |
|---|---|
| Investigation | `inv-rec-be74d2-20261216T071103-6141` |
| Started | 2026-12-16T07:11:03.958+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-be74d2 is classified as a denial-of-service (DoS) attack based on the high number of packets and bytes sent by both the client and server, the high packet rate, and the high share of refused connections. These features align with known characteristics of DoS attacks, such as TCP SYN floods and UDP floods.

## Key findings

- The client and server sent a very high number of packets and bytes, which is HIGHER than 95% of benign flows (above the 95th percentile).
  - `OBS1.src_pkts` src_pkts = 20075 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 20084 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 803000 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 803360 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packet rate (pkts_per_sec) is HIGHER than 95% of benign flows (above the 95th percentile), indicating a high volume of traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 1896.7891 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent a high number of RST packets (dst_rst), which is HIGHER than 95% of benign flows (above the 95th percentile), indicating that the server is rejecting connections.
  - `OBS1.dst_rst` dst_rst = 20084 (HIGHER than 95% of benign flows (above the 95th percentile))
- The share of refused connections in the last 60 seconds (refused_share_60s) is HIGHER than 95% of benign flows (above the 95th percentile), indicating that the server is rejecting a large number of connections.
  - `OBS1.refused_share_60s` refused_share_60s = 0.6667 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the class as 'dos' with a high score (0.9999), and the SHAP explanation indicates that features such as pkts_per_sec, closed_normally, ports_60s, and src_pkts strongly support the 'dos' class.
  - `DET2` predicted dos, scores {'benign': 0.0001, 'bruteforce': 0.0, 'dos': 0.9999, 'probe': 0.0}
  - `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.3214 to P(dos) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1723 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 2: +0.1680 to P(dos) (supports)
- The flow's behavior aligns with known characteristics of DoS attacks, such as TCP SYN floods and UDP floods, which involve sending a high volume of traffic to overwhelm the target.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.1` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow involves a high number of packets and bytes sent by both the client and server, a high packet rate, and a high share of refused connections. These features are typical of DoS attacks, such as TCP SYN floods and UDP floods.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP explanation indicates that features such as pkts_per_sec, closed_normally, ports_60s, and src_pkts strongly support the 'dos' class, while ip_proto and attempts_60s oppose it.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 1896.7891: +0.3214 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1723 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 2: +0.1680 to P(dos) (supports)
- `SHAP3.src_pkts` src_pkts = 20075: +0.0848 to P(dos) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: -0.0740 to P(dos) (opposes)
- `SHAP3.attempts_60s` attempts_60s = 2: -0.0457 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The flow's behavior is consistent with a DoS attack, such as a TCP SYN flood or UDP flood, which involves sending a high volume of traffic to overwhelm the target.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.1` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be a legitimate traffic spike, but the high number of packets, bytes, and refused connections makes this unlikely.
- The flow could be a benign connection that was misclassified, but the high packet rate and high share of refused connections make this unlikely.

## Limitations

- The detector may have limitations in distinguishing between legitimate traffic spikes and DoS attacks, especially if the traffic is not clearly malicious.
- The flow's behavior may be influenced by other factors, such as network congestion or legitimate traffic spikes, but the high packet rate and high share of refused connections make this unlikely.

## Recommended response

The flow should be blocked or mitigated to prevent further attacks. The network administrator should investigate the source of the traffic and take appropriate action to prevent future attacks. The flow may be part of a larger attack, and further investigation is recommended to determine the full scope of the attack and to implement appropriate mitigation measures.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `mitre-attack#p012`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1498/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-be74d2"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-be74d2"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-be74d2", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction. | `{"query": "UDP flood"}` | ok | 0 | 3 |
| C6 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction. | `{"query": "Slow HTTP Slowloris keep connections open"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the characteristics of a benign network flow to better understand the prediction. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 58446/1409, wall-clock: 48.96 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p012, rfc4732#p013
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
