# Incident report: rec-7906dc

| | |
|---|---|
| Investigation | `inv-rec-7906dc-20261216T005735-20a0` |
| Started | 2026-12-16T00:57:35.655+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v1 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-7906dc is classified as a denial-of-service (DoS) attack. The observed features, including a high number of attempts, lack of server response, and use of UDP protocol, align with the characteristics of a UDP flood attack. The trained detector predicted 'dos' with a high score, and the SHAP explanation supports this prediction with features such as payload_share, attempts_60s, refused_share_60s, dst_port, and closed_normally.

## Key findings

- The IP protocol is UDP (value 17), which is typical for UDP flood attacks.
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
- The number of attempts in the last 60 seconds is extremely high (9796), which is above the 95th percentile for benign traffic.
  - `OBS1.attempts_60s` attempts_60s = 9796 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent 0 packets, which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_pkts` dst_pkts = 0 (low for benign traffic (between the 5th and 25th percentile))
- The server did not reply, which is 11.9% of benign flows.
  - `OBS1.no_reply` no_reply = 1 (11.9% of benign training flows have the value 1)
- The predicted class is 'dos' with a score of 0.8482, and the runner-up class is 'probe' with a score of 0.0771.
  - `DET2` predicted dos, scores {'benign': 0.0748, 'bruteforce': 0.0, 'dos': 0.8482, 'probe': 0.0771}
- The feature 'payload_share' (value 0) supports the 'dos' class, and the feature 'attempts_60s' (value 9796) supports the 'dos' class.
  - `SHAP3.payload_share` payload_share = 0: +0.2988 to P(dos) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 9796: +0.1210 to P(dos) (supports)

## Observed behaviour

The network flow record shows a high number of attempts, lack of server response, and use of UDP protocol, which are typical of a UDP flood attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP explanation supports the 'dos' class with features such as payload_share, attempts_60s, refused_share_60s, dst_port, and closed_normally.

Supporting features:
- `SHAP3.payload_share` payload_share = 0: +0.2988 to P(dos) (supports)
- `SHAP3.attempts_60s` attempts_60s = 9796: +0.1210 to P(dos) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1168 to P(dos) (supports)
- `SHAP3.dst_port` dst_port = 80: +0.0840 to P(dos) (supports)

Opposing features:
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 0: -0.2192 to P(dos) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- UDP flood attacks are characterized by sending a high volume of network traffic to a target, often using stateless protocols like UDP or ICMP.
  - `KB4.2` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- Direct Network Floods can use any network protocol, but stateless protocols like UDP or ICMP are commonly used.
  - `KB4.2` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The observed behavior could be a benign UDP traffic if the high number of attempts is due to legitimate traffic, but the lack of server response and the use of UDP protocol align more with a UDP flood attack.

## Limitations

- The detector uses dst_port, which may not be reliable if the attack targets a common port like 80. However, the high number of attempts and lack of server response strongly support the 'dos' class.

## Recommended response

The network flow record should be blocked or mitigated as it is classified as a denial-of-service (DoS) attack. Further investigation may be required to determine the source of the attack and implement appropriate countermeasures to prevent future attacks of this nature.

## Sources cited

- `mitre-attack#p012`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1498/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-7906dc"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7906dc"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-7906dc", "target_class": "dos", "top_k": 6}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about UDP flood attacks and whether the observed behavior aligns with such an attack. | `{"query": "UDP flood attack characteristics"}` | ok | 20 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31517/1932, wall-clock: 59.41 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
