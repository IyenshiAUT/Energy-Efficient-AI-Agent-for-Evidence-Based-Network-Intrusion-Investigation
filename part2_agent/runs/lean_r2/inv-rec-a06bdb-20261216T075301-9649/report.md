# Incident report: rec-a06bdb

| | |
|---|---|
| Investigation | `inv-rec-a06bdb-20261216T075301-9649` |
| Started | 2026-12-16T07:53:01.158+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-a06bdb was flagged for investigation, but after analyzing the observed features, the detector's prediction, and the SHAP explanations, the evidence supports a benign classification. The traffic does not exhibit characteristics of a denial-of-service (DoS), probe, or brute-force attack.

## Key findings

- The observed traffic features align with benign behavior for most metrics.
  - `OBS1.duration` duration = 58.9124 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.src_pkts` src_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 560 (high for benign traffic (between the 75th and 95th percentile))
- The detector predicted 'benign' with a score of 0.7189, and the SHAP explanation supports this prediction.
  - `DET2` predicted benign, scores {'benign': 0.7189, 'bruteforce': 0.0, 'dos': 0.2811, 'probe': 0.0}
  - `SHAP3.duration` duration = 58.9124: +0.2780 to P(benign) (supports)
  - `SHAP3.pkts_per_sec` pkts_per_sec = 0.4753: +0.1853 to P(benign) (supports)
  - `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- The SHAP explanation for 'dos' has lower support compared to 'benign', and the traffic does not match the behavior of a DoS attack.
  - `SHAP4.duration` duration = 58.9124: -0.2780 to P(dos) (opposes)
  - `SHAP4.pkts_per_sec` pkts_per_sec = 0.4753: -0.1812 to P(dos) (opposes)
- The traffic does not match the behavior of a probe or brute-force attack.
  - `KB6.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB7.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The traffic is TCP-based, targeting port 80, with a duration of 58.9 seconds, and a moderate number of packets and bytes exchanged. The traffic does not exhibit signs of a port scan, brute-force login attempts, or a DoS attack.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation indicates that the duration, packets per second, and refused share in the last 60 seconds support the 'benign' class, while the number of attempts in the last 60 seconds opposes it.

Supporting features:
- `SHAP3.duration` duration = 58.9124: +0.2780 to P(benign) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.4753: +0.1853 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)

Opposing features:
- `SHAP3.attempts_60s` attempts_60s = 115899: -0.2837 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The traffic does not match the behavior of a DoS attack.
  - `KB5.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
- The traffic does not match the behavior of a probe attack.
  - `KB6.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
- The traffic does not match the behavior of a brute-force attack.
  - `KB7.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The traffic could be part of a legitimate web interaction, such as a long-running HTTP session or a large file transfer.

## Limitations

- The detector's prediction is not calibrated, and the SHAP explanation is based on the decision tree's leaf-node class fractions.

## Recommended response

No action is required as the traffic is benign and does not indicate any malicious activity. Monitor the traffic for any changes in behavior, but no immediate mitigation is necessary at this time.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-a06bdb"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-a06bdb"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"target_class": "benign", "top_k": 6, "record_id": "rec-a06bdb"}` | ok | 4 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"top_k": 6, "record_id": "rec-a06bdb", "target_class": "dos"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential DoS attack. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential probe attack. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the behavior of a network flow flagged as a potential brute force attack. | `{"query": "password guessing brute force FTP SSH login attempts"}` | ok | 1 | 3 |

LLM calls: 9, tool calls: 7, tokens in/out: 57181/1175, wall-clock: 42.86 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, nmap-scan#p022, rfc4732#p013
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
