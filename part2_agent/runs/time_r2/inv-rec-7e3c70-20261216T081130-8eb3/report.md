# Incident report: rec-7e3c70

| | |
|---|---|
| Investigation | `inv-rec-7e3c70-20261216T081130-8eb3` |
| Started | 2026-12-16T08:11:30.456+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | medium | medium | yes |

The network flow record has characteristics that are inconsistent with benign traffic, such as a high number of attempts and different ports in the 1s, 10s, and 60s time windows, and a destination port that is much higher than the 95th percentile of benign traffic. However, the trained intrusion detector predicted the class as 'benign' with a score of 1.0, and the SHAP values indicate that some features support the 'benign' class. The retrieved knowledge suggests that UDP flood attacks involve sending a high volume of network traffic to a target, which is consistent with the observed behavior.

## Key findings

- The flow uses UDP (ip_proto = 17), has a duration of 0 seconds, and no packets or bytes were sent by the server (dst_pkts = 0, dst_ip_bytes = 0). The client sent one packet (src_pkts = 1) with 28 bytes (src_ip_bytes = 28).
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.duration` duration = 0 (LOWER than 95% of benign flows (below the 5th percentile))
  - `OBS1.dst_pkts` dst_pkts = 0 (low for benign traffic (between the 5th and 25th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 0 (low for benign traffic (between the 5th and 25th percentile))
- The flow has a very high number of attempts and different ports in the 1s, 10s, and 60s time windows, indicating a potential flood or scan.
  - `OBS1.attempts_1s` attempts_1s = 4697 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.ports_1s` ports_1s = 1749 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.attempts_10s` attempts_10s = 31851 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.ports_10s` ports_10s = 8786 (HIGHER than 95% of benign flows (above the 95th percentile))
- The destination port (dst_port = 17538) is much higher than the 95th percentile of benign traffic.
  - `OBS1.dst_port` dst_port = 17538 (HIGHER than 95% of benign flows (above the 95th percentile))
- The trained intrusion detector predicted the class as 'benign' with a score of 1.0.
  - `DET2` predicted benign, scores {'benign': 1.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0}
- The SHAP values indicate that the feature 'refused_share_60s' (value = 0.0001) and 'ports_60s' (value = 21026) strongly support the 'benign' class. However, 'attempts_60s' (value = 153809) opposes the 'benign' class. The feature 'dst_port' (value = 17538) also supports the 'benign' class.
  - `SHAP3.refused_share_60s` refused_share_60s = 0.0001: +0.5499 to P(benign) (supports)
  - `SHAP3.ports_60s` ports_60s = 21026: +0.1351 to P(benign) (supports)
  - `SHAP3.attempts_60s` attempts_60s = 153809: -0.1229 to P(benign) (opposes)
  - `SHAP3.dst_port` dst_port = 17538: +0.0854 to P(benign) (supports)
- The retrieved knowledge indicates that UDP flood attacks involve sending a high volume of network traffic to a target, often using stateless protocols like UDP.
  - `KB4.1` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow has a very high number of attempts and different ports in the 1s, 10s, and 60s time windows, indicating a potential flood or scan. The destination port (dst_port = 17538) is much higher than the 95th percentile of benign traffic. The flow has a duration of 0 seconds, and no packets or bytes were sent by the server (dst_pkts = 0, dst_ip_bytes = 0). The client sent one packet (src_pkts = 1) with 28 bytes (src_ip_bytes = 28).

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP values indicate that the feature 'refused_share_60s' (value = 0.0001) and 'ports_60s' (value = 21026) strongly support the 'benign' class. However, 'attempts_60s' (value = 153809) opposes the 'benign' class. The feature 'dst_port' (value = 17538) also supports the 'benign' class.

Supporting features:
- `SHAP3.refused_share_60s` refused_share_60s = 0.0001: +0.5499 to P(benign) (supports)
- `SHAP3.ports_60s` ports_60s = 21026: +0.1351 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 17538: +0.0854 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0767 to P(benign) (supports)

Opposing features:
- `SHAP3.attempts_60s` attempts_60s = 153809: -0.1229 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The flow has a very high number of attempts and different ports in the 1s, 10s, and 60s time windows, indicating a potential flood or scan. The destination port (dst_port = 17538) is much higher than the 95th percentile of benign traffic. The retrieved knowledge indicates that UDP flood attacks are 
- 
- The trained intrusion detector predicted the class as 'benign' with a score of 1.0.

## Security interpretation

- UDP flood attacks involve sending a high volume of network traffic to a target, often using stateless protocols like UDP.
  - `KB4.1` [mitre-attack#p012] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be a UDP flood attack, as indicated by the high number of attempts and different ports in the 1s, 10s, and 60s time windows, and the destination port (dst_port = 17538) being much higher than the 95th percentile of benign traffic.
- The trained intrusion detector predicted the class as 'benign' with a score of 1.0, and the SHAP values indicate that some features support the 'benign' class.

## Limitations

- The trained intrusion detector may not be able to distinguish between UDP flood attacks and benign traffic accurately.
- The SHAP values may not be able to capture the full complexity of the network flow record.

## Recommended response

Further investigation is recommended to determine whether the flow is a UDP flood attack or benign traffic. This could involve analyzing the network traffic in more detail, such as looking at the packets and bytes sent by the client and server, and checking for any other flows that may be related to this flow.

## Sources cited

- `mitre-attack#p012`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1498/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-7e3c70"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7e3c70"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-7e3c70", "target_class": "benign"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of benign traffic and UDP flood attacks to better interpret the observed features and detector prediction. | `{"query": "UDP flood attack behavior and benign traffic characteristics"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31485/2186, wall-clock: 65.15 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 2
  - citation: 28 is in the run's evidence but not in the cited items (claim: "The flow uses UDP (ip_proto = 17), has a duration of 0 seconds, and no packets or bytes we")
  - citation: 28 is in the run's evidence but not in the cited items (claim: "The flow uses UDP (ip_proto = 17), has a duration of 0 seconds, and no packets or bytes we")
  - citation: 60 is in the run's evidence but not in the cited items (claim: "The flow has a very high number of attempts and different ports in the 1s, 10s, and 60s ti")
- Whether each cited passage supports its claim is checked in the manual audit.
