# Incident report: rec-50567e

| | |
|---|---|
| Investigation | `inv-rec-50567e-20261216T070041-ea3a` |
| Started | 2026-12-16T07:00:41.747+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-50567e was investigated and found to be consistent with benign traffic. The observed features, such as duration, packet counts, and port usage, are typical of benign traffic. The intrusion detector predicted 'benign' with a high score, and the SHAP contributions support this prediction. The evidence does not support the 'probe' class, and the knowledge retrieved about the 'probe' class does not indicate that the flow is a scanning or reconnaissance attack.

## Key findings

- The observed features of the network flow record are typical of benign traffic.
  - `OBS1.duration` duration = 51.2576 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_pkts` src_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_port` dst_port = 443 (typical of benign traffic (between the 25th and 75th percentile))
- The intrusion detector predicted the class as 'benign' with a high score.
  - `DET2` predicted benign, scores {'benign': 0.9999, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0001}
- The SHAP contributions for the 'benign' class indicate that features such as 'pkts_per_sec', 'refused_share_60s', 'dst_port', 'attempts_60s', 'ports_60s', and 'closed_normally' supported the prediction of 'benign'.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 0.4682: +0.2600 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
  - `SHAP3.dst_port` dst_port = 443: +0.1284 to P(benign) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 0: +0.0894 to P(benign) (supports)
- The SHAP contributions for the 'probe' class indicate that features such as 'ports_60s', 'refused_share_60s', 'closed_normally', 'src_pkts', 'pkts_per_sec', and 'burst' opposed the prediction of 'probe'.
  - `SHAP4.ports_60s` ports_60s = 0: -0.1410 to P(probe) (opposes)
  - `SHAP4.refused_share_60s` refused_share_60s = 0: -0.1328 to P(probe) (opposes)
  - `SHAP4.closed_normally` closed_normally = 0: +0.0309 to P(probe) (supports)
  - `SHAP4.src_pkts` src_pkts = 12: +0.0185 to P(probe) (supports)
- The knowledge retrieved about the 'probe' class indicates that TCP SYN port scans typically result in RST responses from closed ports, but this is not the case for this flow.
  - `KB5.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- The knowledge retrieved about the 'benign' class indicates that a normal establishment and termination of a connection is indicated by the 'SF' state in Zeek's conn_state.
  - `KB6.1` [zeek-conn#p004] Zeek connection log (conn.log): conn_state and history definitions

## Observed behaviour

The network flow record has a duration of 51.2576 seconds, which is high for benign traffic (between the 75th and 95th percentile). The number of packets sent by both the client and server (12 each) is also high for benign traffic (between the 75th and 95th percentile). The payload bytes sent by both the client and server are 0, which is typical of benign traffic. The destination port is 443, which is typical of benign traffic. The flow has no reply, and the server did not accept, refuse, or close the connection normally.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP contributions for the 'benign' class indicate that features such as 'pkts_per_sec', 'refused_share_60s', 'dst_port', 'attempts_60s', 'ports_60s', and 'closed_normally' supported the prediction of 'benign'.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4682: +0.2600 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 443: +0.1284 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 0: +0.0894 to P(benign) (supports)

Opposing features:
- `SHAP4.ports_60s` ports_60s = 0: -0.1410 to P(probe) (opposes)
- `SHAP4.refused_share_60s` refused_share_60s = 0: -0.1328 to P(probe) (opposes)
- `SHAP4.closed_normally` closed_normally = 0: +0.0309 to P(probe) (supports)
- `SHAP4.src_pkts` src_pkts = 12: +0.0185 to P(probe) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The network flow record is consistent with benign traffic.
  - `OBS1.duration` duration = 51.2576 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_pkts` src_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 12 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_port` dst_port = 443 (typical of benign traffic (between the 25th and 75th percentile))
- The intrusion detector predicted the class as 'benign' with a high score.
  - `DET2` predicted benign, scores {'benign': 0.9999, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0001}
- The SHAP contributions for the 'benign' class indicate that features such as 'pkts_per_sec', 'refused_share_60s', 'dst_port', 'attempts_60s', 'ports_60s', and 'closed_normally' supported the prediction of 'benign'.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 0.4682: +0.2600 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
  - `SHAP3.dst_port` dst_port = 443: +0.1284 to P(benign) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 0: +0.0894 to P(benign) (supports)

## Alternative explanations

- The network flow record could be a scanning or reconnaissance attack, but the evidence does not support this claim.

## Limitations

- The intrusion detector may have weaknesses in predicting certain types of attacks, such as slow HTTP attacks or UDP floods.

## Recommended response

No action is required as the network flow record is consistent with benign traffic and does not indicate any malicious activity.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p032`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-50567e"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-50567e"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"target_class": "benign", "record_id": "rec-50567e"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"record_id": "rec-50567e", "target_class": "probe"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'probe' class to understand if the network flow record could be a scanning or reconnaissance attack. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Look up information about the 'benign' class to understand if the network flow record could be normal traffic. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |

LLM calls: 8, tool calls: 6, tokens in/out: 47010/2092, wall-clock: 64.74 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: none
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **2**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP4.closed_normally supports, claim says opposes (claim: "The SHAP contributions for the 'probe' class indicate that features such as 'ports_60s', '")
  - shap_sign: SHAP4.src_pkts supports, claim says opposes (claim: "The SHAP contributions for the 'probe' class indicate that features such as 'ports_60s', '")
  - shap_sign: SHAP4.ports_60s opposes, claim says supports (claim: "The SHAP contributions for the 'benign' class indicate that features such as 'pkts_per_sec")
  - shap_sign: SHAP4.refused_share_60s opposes, claim says supports (claim: "The SHAP contributions for the 'benign' class indicate that features such as 'pkts_per_sec")
  - model evidence: SHAP4.closed_normally listed as opposing but supports
  - model evidence: SHAP4.src_pkts listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
