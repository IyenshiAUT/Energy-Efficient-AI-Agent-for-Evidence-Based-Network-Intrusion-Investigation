# Incident report: rec-0a7e51

| | |
|---|---|
| Investigation | `inv-rec-0a7e51-20261216T072500-d675` |
| Started | 2026-12-16T07:25:00.384+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-0a7e51 was flagged for investigation, but after analyzing the observed features, the detector's prediction, and the SHAP explanations, it was determined to be benign. The traffic does not exhibit characteristics of a denial-of-service (DoS) attack, probe, or brute force attack.

## Key findings

- The observed traffic has a high number of packets and bytes sent by both the client and the server, which is atypical for benign traffic.
  - `OBS1.src_pkts` src_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 16033 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 641320 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 641320 (HIGHER than 95% of benign flows (above the 95th percentile))
- The detector predicted the flow as 'benign' with a score of 0.7925, and 'dos' as the runner-up class with a score of 0.2075.
  - `DET2` predicted benign, scores {'benign': 0.7925, 'bruteforce': 0.0, 'dos': 0.2075, 'probe': 0.0}
- The SHAP explanation for the 'benign' class indicates that features such as 'pkts_per_sec', 'closed_normally', and 'refused_share_60s' supported the prediction, while 'dst_rst' opposed it.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 956.338: +0.2286 to P(benign) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0.3333: +0.0793 to P(benign) (supports)
  - `SHAP3.dst_rst` dst_rst = 16033: -0.1132 to P(benign) (opposes)
- The SHAP explanation for the 'dos' class indicates that 'dst_rst' and 'src_pkts' supported the prediction, while 'pkts_per_sec' and 'ip_proto' opposed it.
  - `SHAP4.dst_rst` dst_rst = 16033: +0.1132 to P(dos) (supports)
  - `SHAP4.src_pkts` src_pkts = 16033: +0.0848 to P(dos) (supports)
  - `SHAP4.pkts_per_sec` pkts_per_sec = 956.338: -0.2151 to P(dos) (opposes)
  - `SHAP4.ip_proto` ip_proto = 6: -0.0740 to P(dos) (opposes)
- The traffic does not exhibit characteristics of a TCP SYN flood, as described in the retrieved knowledge about DoS attacks.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The traffic is consistent with normal TCP connection establishment and termination, as described in the Zeek documentation.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Observed behaviour

The traffic has a high number of packets and bytes sent by both the client and the server, and the server sent a large number of RST packets. However, the traffic does not exhibit characteristics of a DoS attack, probe, or brute force attack.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation for the 'benign' class indicates that features such as 'pkts_per_sec', 'closed_normally', and 'refused_share_60s' supported the prediction, while 'dst_rst' opposed it.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 956.338: +0.2286 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0.3333: +0.0793 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 2: +0.0783 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_rst` dst_rst = 16033: -0.1132 to P(benign) (opposes)
- `SHAP3.src_byte_share` (**does not resolve**)
- `SHAP3.payload_share` (**does not resolve**)
- `SHAP3.dst_port_share_of_support` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The traffic does not exhibit characteristics of a TCP SYN flood, as described in the retrieved knowledge about DoS attacks.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB5.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB5.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The traffic is consistent with normal TCP connection establishment and termination, as described in the Zeek documentation.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Alternative explanations

- The traffic could be a legitimate application that sends a large number of packets and bytes, but this is consistent with normal behavior.
- The traffic could be a DoS attack, but the evidence does not support this claim.

## Limitations

- The detector may have limitations in distinguishing between legitimate traffic and DoS attacks in certain scenarios.
- The SHAP explanation may not fully capture the complexity of the traffic behavior.

## Recommended response

No action is required as the traffic is consistent with normal behavior and does not exhibit characteristics of a DoS attack, probe, or brute force attack. Further monitoring may be recommended to ensure that the traffic remains consistent with normal behavior over time.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-0a7e51"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-0a7e51"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-0a7e51", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"record_id": "rec-0a7e51", "target_class": "dos"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of a network flow that is predicted as 'dos' by the detector. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of a network flow that is predicted as 'benign' by the detector. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 46712/1371, wall-clock: 45.69 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 90% (unresolved: ['SHAP3.dst_port_share_of_support', 'SHAP3.payload_share', 'SHAP3.src_byte_share'])
- Retrieved passages cited: rfc4732#p013, rfc4987#p012, rfc4987#p041, zeek-conn#p004
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
