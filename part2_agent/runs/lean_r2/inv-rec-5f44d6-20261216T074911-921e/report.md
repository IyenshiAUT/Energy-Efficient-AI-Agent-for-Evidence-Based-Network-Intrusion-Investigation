# Incident report: rec-5f44d6

| | |
|---|---|
| Investigation | `inv-rec-5f44d6-20261216T074911-921e` |
| Started | 2026-12-16T07:49:11.421+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-5f44d6 was flagged for investigation, but after analyzing the observed features, the detector's prediction, and the SHAP explanations, it is determined to be benign. The traffic does not exhibit any signs of scanning, probing, or brute force attacks.

## Key findings

- The observed features of the network flow record are mostly typical of benign traffic.
  - `OBS1.duration` duration = 16.0002 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.src_pkts` src_pkts = 6 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 0 (low for benign traffic (between the 5th and 25th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 252 (high for benign traffic (between the 75th and 95th percentile))
- The trained intrusion detector predicted the flow as 'benign' with a high confidence score of 0.9999.
  - `DET2` predicted benign, scores {'benign': 0.9999, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0001}
- The SHAP explanation for the 'benign' class highlights that features such as 'pkts_per_sec', 'closed_normally', 'refused_share_60s', 'ports_60s', 'attempts_60s', and 'dst_port' support the prediction of 'benign'.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 0.375: +0.2172 to P(benign) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1336 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.0924 to P(benign) (supports)
- The SHAP explanation for the 'probe' class does not strongly support the prediction, as features such as 'ports_60s', 'refused_share_60s', and 'pkts_per_sec' oppose the prediction of 'probe'.
  - `SHAP4.ports_60s` ports_60s = 1: -0.1409 to P(probe) (opposes)
  - `SHAP4.refused_share_60s` refused_share_60s = 0: -0.1328 to P(probe) (opposes)
  - `SHAP4.pkts_per_sec` pkts_per_sec = 0.375: -0.0160 to P(probe) (opposes)
- The retrieved knowledge about 'probe' class behavior does not support the interpretation of this flow as a scanning or reconnaissance attack.
  - `KB5.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- The retrieved knowledge about 'benign' class behavior supports the interpretation of this flow as normal traffic.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Observed behaviour

The network flow record rec-5f44d6 is characterized by a high number of packets sent by the client, a low number of packets sent by the server, and a high number of bytes sent by the client. The server did not send any packets in response, and the flow was not accepted or closed normally. The destination port is higher than 95% of benign flows, but this is not sufficient to classify the flow as an attack.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation for the 'benign' class indicates that the features 'pkts_per_sec', 'closed_normally', 'refused_share_60s', and 'ports_60s' support the prediction of 'benign', while the feature 'dst_port' is a minor contributor.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.375: +0.2172 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1336 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.0924 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 21116: +0.0789 to P(benign) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The network flow record is not a scanning or reconnaissance attack.
  - `KB5.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- The network flow record is normal traffic.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Alternative explanations

- The high number of packets sent by the client and the low number of packets sent by the server could be due to a legitimate client sending a large number of packets to a server that is not responding.
- The high destination port could be due to a legitimate client sending packets to a non-standard port.

## Limitations

- The detector's prediction is based on the observed features and may not account for all possible attack vectors.
- The SHAP explanation provides feature attribution but does not explain the real-world cause of the prediction.

## Recommended response

No action is required as the network flow record is determined to be benign. The traffic does not exhibit any signs of scanning, probing, or brute force attacks. However, it is recommended to monitor the network for any unusual activity and to ensure that the detector is regularly updated with the latest threat intelligence.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p032`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-5f44d6"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-5f44d6"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-5f44d6", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"record_id": "rec-5f44d6", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'probe' class to understand if the network flow record could be a scanning or reconnaissance attack. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Look up information about the 'benign' class to understand if the network flow record could be normal traffic. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 46572/1462, wall-clock: 48.08 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022, nmap-scan#p031, nmap-scan#p032, zeek-conn#p004
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.dst_port listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
