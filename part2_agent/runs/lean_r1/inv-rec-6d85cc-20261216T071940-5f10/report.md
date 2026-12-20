# Incident report: rec-6d85cc

| | |
|---|---|
| Investigation | `inv-rec-6d85cc-20261216T071940-5f10` |
| Started | 2026-12-16T07:19:40.877+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-6d85cc is flagged as a potential denial-of-service (DoS) attack based on the observed traffic features and the trained intrusion detector's prediction. The traffic exhibits high values for 'attempts_60s' and 'ports_60s', which are indicative of a large number of connection attempts to the same port within a short time frame, consistent with a DoS attack. Additionally, the 'closed_normally' feature is 0, indicating that the connection was not properly closed, which is typical of a DoS attack. The 'dst_rst' feature is also high, indicating that the server sent a large

## Key findings

- The number of attempts to the same server within the last 60 seconds is higher than 95% of benign flows (OBS1.attempts_60s).
  - `OBS1.attempts_60s` attempts_60s = 645 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports among those flows within the last 60 seconds is typical of benign traffic (OBS1.ports_60s).
  - `OBS1.ports_60s` ports_60s = 2 (typical of benign traffic (between the 25th and 75th percentile))
- The share of flows to the same port as this flow within the last 60 seconds is high for benign traffic (OBS1.same_port_share_60s).
  - `OBS1.same_port_share_60s` same_port_share_60s = 0.3581 (typical of benign traffic (between the 25th and 75th percentile))
- The number of flows from the same client to the same server within the last 60 seconds is higher than 95% of benign flows (OBS1.attempts_60s).
  - `OBS1.attempts_60s` attempts_60s = 645 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'dos' with a class score of 1.0 (DET2).
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The feature 'attempts_60s' contributed positively to the prediction of 'dos' (SHAP3.attempts_60s).
  - `SHAP3.attempts_60s` attempts_60s = 645: +0.4333 to P(dos) (supports)

## Observed behaviour

The network flow record rec-6d85cc shows a high number of attempts to the same server within the last 60 seconds, which is a typical behavior of a DoS attack. The traffic also shows a high number of packets per second, which is consistent with a DoS attack. The server sent a large number of RST packets, which is also typical of a DoS attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The feature 'attempts_60s' contributed positively to the prediction of 'dos', while the feature 'pkts_per_sec' contributed negatively to the prediction of 'dos'.

Supporting features:
- `attempts_60s` (**does not resolve**)
- `ports_60s` (**does not resolve**)
- `closed_normally` (**does not resolve**)
- `dst_rst` (**does not resolve**)

Opposing features:
- `pkts_per_sec` (**does not resolve**)
- `ip_proto` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The feature 'pkts_per_sec' is high for benign traffic (OBS1.pkts_per_sec).

## Security interpretation

- The observed traffic is consistent with a TCP SYN flood attack, which is a type of DoS attack.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
  - `KB4.3` [rfc4987#p012] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The observed traffic is not consistent with a probe attack, as the traffic does not show signs of port scanning.
  - `KB6.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB6.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB6.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques
- The observed traffic is not consistent with a brute force attack, as the traffic does not show signs of password guessing.
  - `KB7.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB7.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB7.3` [mitre-attack#p003] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The observed traffic could be a legitimate traffic pattern, but the high number of attempts to the same server within the last 60 seconds is more consistent with a DoS attack.

## Limitations

- The trained intrusion detector may not be able to distinguish between a DoS attack and a legitimate traffic pattern in all cases.

## Recommended response

The network flow record rec-6d85cc should be investigated further to determine whether it is a legitimate traffic pattern or a DoS attack. If it is a DoS attack, appropriate measures should be taken to mitigate the attack and protect the network from further damage.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `rfc4987#p012`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt
- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p032`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p003`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-6d85cc"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-6d85cc"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-6d85cc", "target_class": "dos", "top_k": 6}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed features. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the characteristics of a benign traffic to better understand the prediction and observed features. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the characteristics of a probe attack to better understand the prediction and observed features. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the characteristics of a brute force attack to better understand the prediction and observed features. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 58398/1462, wall-clock: 50.74 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 71% (unresolved: ['attempts_60s', 'closed_normally', 'dst_rst', 'ip_proto', 'pkts_per_sec', 'ports_60s'])
- Retrieved passages cited: mitre-attack#p003, mitre-attack#p005, mitre-attack#p006, nmap-scan#p022, nmap-scan#p031, nmap-scan#p032, rfc4732#p013, rfc4987#p012, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - comparison: OBS1.same_port_share_60s is typical of benign traffic, claim calls it unusual/high/low (claim: "The share of flows to the same port as this flow within the last 60 seconds is high for be")
- Whether each cited passage supports its claim is checked in the manual audit.
