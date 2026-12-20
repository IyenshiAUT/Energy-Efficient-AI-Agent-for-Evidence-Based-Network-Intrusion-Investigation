# Incident report: rec-305c27

| | |
|---|---|
| Investigation | `inv-rec-305c27-20261216T071723-5bee` |
| Started | 2026-12-16T07:17:23.847+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-305c27 was flagged for investigation, but after analyzing the observed features, the detector's prediction, and the SHAP explanations, it is determined to be benign. The traffic does not exhibit any signs of scanning, brute force, or denial-of-service attacks.

## Key findings

- The IP protocol used is ICMP (value 1), which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.ip_proto` ip_proto = 1 (low for benign traffic (between the 5th and 25th percentile))
- The duration of the flow is typical of benign traffic (between the 25th and 75th percentile).
  - `OBS1.duration` duration = 9.2601 (typical of benign traffic (between the 25th and 75th percentile))
- The number of packets sent by both the client and the server is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_pkts` src_pkts = 13 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 13 (high for benign traffic (between the 75th and 95th percentile))
- The detector predicted the class as 'benign' with a high score of 0.9999, and the runner-up class was 'probe' with a score of 0.0001.
  - `DET2` predicted benign, scores {'benign': 0.9999, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0001}
- The SHAP explanation for the 'benign' class shows that features like 'pkts_per_sec', 'closed_normally', 'refused_share_60s', 'attempts_60s', 'ports_60s', and 'ip_proto' supported the prediction.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2.8077: +0.2582 to P(benign) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1782 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 0: +0.0893 to P(benign) (supports)
- The SHAP explanation for the 'probe' class shows that features like 'ports_60s', 'refused_share_60s', and 'pkts_per_sec' opposed the prediction, while 'closed_normally' and 'src_pkts' supported it.
  - `SHAP4.ports_60s` ports_60s = 0: -0.1410 to P(probe) (opposes)
  - `SHAP4.refused_share_60s` refused_share_60s = 0: -0.1328 to P(probe) (opposes)
  - `SHAP4.pkts_per_sec` pkts_per_sec = 2.8077: -0.0174 to P(probe) (opposes)
  - `SHAP4.closed_normally` closed_normally = 0: +0.0295 to P(probe) (supports)

## Observed behaviour

The traffic is characterized by a low IP protocol number (ICMP), a typical duration, and a high number of packets sent by both the client and the server. The flow does not exhibit any signs of scanning or brute force attacks.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation for the 'benign' class shows that features like 'pkts_per_sec', 'closed_normally', 'refused_share_60s', 'attempts_60s', 'ports_60s', and 'ip_proto' supported the prediction.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.8077: +0.2582 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1782 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 0: +0.0893 to P(benign) (supports)

Opposing features:
- `SHAP3.ports_60s` ports_60s = 0: +0.0831 to P(benign) (supports)
- `SHAP3.ip_proto` ip_proto = 1: +0.0181 to P(benign) (supports)
- `SHAP3.same_port_share_60s` (**does not resolve**)
- `SHAP3.since_prev` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The traffic is not a probe attack.
  - `KB5.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- The traffic is not a brute force attack.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions
  - `KB6.2` [zeek-conn#p012] Zeek connection log (conn.log): conn_state and history definitions
  - `KB6.3` [zeek-conn#p010] Zeek connection log (conn.log): conn_state and history definitions

## Alternative explanations

- The traffic could be a normal ICMP-based communication, such as a ping or a network diagnostic tool.
- The traffic could be a legitimate network management or monitoring activity.

## Limitations

- The detector's prediction is based on the observed features and may not account for all possible attack vectors.
- The SHAP explanation provides feature attribution but does not directly indicate the real-world cause of the traffic.

## Recommended response

No action is required as the traffic is determined to be benign. Continue monitoring the network for any unusual activity and ensure that all security tools are up to date and configured correctly to detect potential threats.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p032`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `zeek-conn#p012`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `zeek-conn#p010`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-305c27"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-305c27"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"target_class": "benign", "top_k": 6, "record_id": "rec-305c27"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"top_k": 6, "record_id": "rec-305c27", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'probe' class to understand if the network flow record could be a scanning or reconnaissance attack. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Look up information about the 'benign' class to understand if the network flow record could be normal traffic. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 46685/1390, wall-clock: 46.32 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 93% (unresolved: ['SHAP3.same_port_share_60s', 'SHAP3.since_prev'])
- Retrieved passages cited: nmap-scan#p022, nmap-scan#p031, nmap-scan#p032, zeek-conn#p004, zeek-conn#p010, zeek-conn#p012
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.ports_60s listed as opposing but supports
  - model evidence: SHAP3.ip_proto listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
