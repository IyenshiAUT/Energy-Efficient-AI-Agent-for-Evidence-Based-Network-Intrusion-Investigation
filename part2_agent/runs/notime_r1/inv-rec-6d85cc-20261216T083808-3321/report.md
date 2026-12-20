# Incident report: rec-6d85cc

| | |
|---|---|
| Investigation | `inv-rec-6d85cc-20261216T083808-3321` |
| Started | 2026-12-16T08:38:08.976+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-6d85cc is classified as a denial-of-service (DoS) attack based on the observed features, the detector's prediction, and the SHAP explanation. The high number of RST packets from the server, the high packet rate, and the high destination port are consistent with the characteristics of a DoS attack.

## Key findings

- The flow uses TCP (ip_proto = 6), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
- The duration is very short (0.0406 seconds), which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.duration` duration = 0.0406 (low for benign traffic (between the 5th and 25th percentile))
- The number of packets sent by the client (src_pkts = 4) and the payload bytes sent by the client (src_bytes = 188) are high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.src_pkts` src_pkts = 4 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_bytes` src_bytes = 188 (high for benign traffic (between the 75th and 95th percentile))
- The number of RST packets sent by the server (dst_rst = 2) is higher than 95% of benign flows.
  - `OBS1.dst_rst` dst_rst = 2 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packets per second (pkts_per_sec = 197.1992) and the mean size of a client packet (src_bytes_per_pkt = 101) are also high for benign traffic.
  - `OBS1.pkts_per_sec` pkts_per_sec = 197.1992 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_bytes_per_pkt` src_bytes_per_pkt = 101 (high for benign traffic (between the 75th and 95th percentile))
- The destination port (dst_port = 8080) is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.dst_port` dst_port = 8080 (high for benign traffic (between the 75th and 95th percentile))

## Observed behaviour

The flow has a short duration, high packet rate, high number of RST packets from the server, and a high destination port.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP contributions indicate that several features support the 'dos' class prediction, including closed_normally, dst_rst, src_ip_bytes, and dst_bytes_per_pkt.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 0: +0.1883 to P(dos) (supports)
- `SHAP3.dst_rst` dst_rst = 2: +0.1848 to P(dos) (supports)
- `SHAP3.src_ip_bytes` src_ip_bytes = 404: +0.1650 to P(dos) (supports)
- `SHAP3.dst_bytes_per_pkt` dst_bytes_per_pkt = 51: +0.1157 to P(dos) (supports)

Opposing features:
- `SHAP3.dst_port` dst_port = 8080: +0.0376 to P(dos) (supports)
- `SHAP3.accepted` accepted = 1: +0.0341 to P(dos) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Denial-of-service (DoS) attacks are characterized by flooding the target with traffic until it cannot respond or crashes.
  - `KB4.1` [rfc4732#p002] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [cisa-dos#p001] Understanding Denial-of-Service Attacks
  - `KB4.3` [mitre-attack#p009] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The high number of RST packets from the server and the high packet rate could be indicative of a DoS attack.
  - `KB4.1` [rfc4732#p002] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [cisa-dos#p001] Understanding Denial-of-Service Attacks
- The high destination port (8080) could be a target of a DoS attack, as it is a common port for web services.
  - `KB4.1` [rfc4732#p002] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.3` [mitre-attack#p009] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be part of a legitimate traffic spike, but the high number of RST packets and the high packet rate are more consistent with a DoS attack.

## Limitations

- The detector uses dst_port, which may not be sufficient to distinguish between a DoS attack and other types of traffic.

## Recommended response

The network flow record rec-6d85cc is classified as a denial-of-service (DoS) attack. It is recommended to investigate further and take appropriate measures to mitigate the attack, such as rate limiting or blocking the source IP address if it is determined to be malicious.

## Sources cited

- `rfc4732#p002`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `cisa-dos#p001`: Understanding Denial-of-Service Attacks, CISA (US Cybersecurity and Infrastructure Security Agency). https://www.cisa.gov/news-events/news/understanding-denial-service-attacks
- `mitre-attack#p009`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1498

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-6d85cc"}` | ok | 0 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-6d85cc"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-6d85cc", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'dos' class and the features that support it, such as 'dst_rst' and 'dst_port', to understand if the observed behavior aligns with a denial-of-service attack. | `{"query": "Denial-of-service attack characteristics, including the significance of 'dst_rst' and 'dst_port' in identifying such attacks."}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 24536/1833, wall-clock: 53.2 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: cisa-dos#p001, mitre-attack#p009, rfc4732#p002
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 8080 is in the run's evidence but not in the cited items (claim: "The high destination port (8080) could be a target of a DoS attack, as it is a common port")
  - model evidence: SHAP3.dst_port listed as opposing but supports
  - model evidence: SHAP3.accepted listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
