# Incident report: rec-3a571b

| | |
|---|---|
| Investigation | `inv-rec-3a571b-20261216T065452-c43e` |
| Started | 2026-12-16T06:54:52.454+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | probe | low | medium | yes |

The network flow record has features that are consistent with both benign and potentially malicious behavior. The high dst_port value and high pkts_per_sec suggest a probe or scan, but other features like closed_normally and the detector's prediction of benign indicate normal traffic. The evidence is not conclusive.

## Key findings

- The destination port (dst_port) is higher than 95% of benign flows, suggesting it may be unusual or potentially malicious.
  - `OBS1.dst_port` dst_port = 9904 (HIGHER than 95% of benign flows (above the 95th percentile))
- The packets per second (pkts_per_sec) is high for benign traffic (between the 75th and 95th percentile), which may be indicative of a DoS or DDoS attack.
  - `OBS1.pkts_per_sec` pkts_per_sec = 107.9157 (high for benign traffic (between the 75th and 95th percentile))
- The src_bytes_per_pkt is high for benign traffic (between the 75th and 95th percentile), which may be associated with amplification attacks.
  - `OBS1.src_bytes_per_pkt` src_bytes_per_pkt = 76.5 (high for benign traffic (between the 75th and 95th percentile))
- The detector predicted the flow as benign, but the SHAP explanation indicates that the dst_port feature contributed heavily to this prediction, which is a known weakness of the model.
  - `DET2` predicted benign, scores {'benign': 1.0, 'bruteforce': 0.0, 'dos': 0.0, 'probe': 0.0}
  - `SHAP3.dst_port` dst_port = 9904: +0.5901 to P(benign) (supports)
- The closed_normally flag is rare in benign traffic (only 3.4% of benign flows have this value), but it is not typically associated with malicious behavior.
  - `OBS1.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)
- High port values are often used in port scans or custom protocols, which may be used to evade intrusion detection systems.
  - `KB5.1` [nmap-scan#p037] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p036] Nmap Reference Guide: Port Scanning Techniques

## Observed behaviour

The flow used TCP, had a short duration, and had a high number of packets per second. The src_bytes_per_pkt was high, and the dst_bytes_per_pkt was low. The dst_port was unusually high, and the closed_normally flag was set.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The model's prediction of 'benign' is heavily influenced by the dst_port feature, which is a known weakness of the model.

Supporting features:
- `SHAP3.dst_port` dst_port = 9904: +0.5901 to P(benign) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 107.9157: +0.1144 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.0764 to P(benign) (supports)
- `SHAP3.ports_60s` ports_60s = 0: +0.0492 to P(benign) (supports)

Opposing features:
- `SHAP3.closed_normally` closed_normally = 1: -0.1212 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The high dst_port value and high pkts_per_sec suggest a probe or scan, but the detector predicted benign and the closed_normally flag is rare in benign traffic.

## Security interpretation

- High destination port values are often used in port scans or custom protocols, which may be used to evade intrusion detection systems.
  - `KB5.1` [nmap-scan#p037] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p036] Nmap Reference Guide: Port Scanning Techniques
- High packets per second may be indicative of a DoS or DDoS attack.
  - `KB7.1` [zeek-conn#p012] Zeek connection log (conn.log): conn_state and history definitions
  - `KB7.2` [zeek-conn#p010] Zeek connection log (conn.log): conn_state and history definitions
  - `KB7.3` [rfc4732#p055] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
- High src_bytes_per_pkt may be associated with amplification attacks, such as SIP-based attacks.
  - `KB8.1` [rfc4732#p069] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB8.2` [rfc4732#p055] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB8.3` [cisa-dos#p007] Understanding Denial-of-Service Attacks

## Alternative explanations

- The high dst_port and high pkts_per_sec may be part of a probe or scan, but the closed_normally flag and other features are consistent with benign traffic.

## Limitations

- The detector may over-rely on the dst_port feature, which could lead to false negatives or false positives.
- The evidence is not conclusive enough to definitively classify the flow as benign or malicious.

## Recommended response

Further investigation is needed, including network traffic monitoring and analysis of the packets, to determine whether this is a probe, DoS, or benign flow. Correlating this flow with other flows may also help in making a more accurate determination.

## Sources cited

- `nmap-scan#p037`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p036`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `zeek-conn#p012`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `zeek-conn#p010`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
- `rfc4732#p055`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4732#p069`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `cisa-dos#p007`: Understanding Denial-of-Service Attacks, CISA (US Cybersecurity and Infrastructure Security Agency). https://www.cisa.gov/news-events/news/understanding-denial-service-attacks

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-3a571b"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-3a571b"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"target_class": "benign", "top_k": 6, "record_id": "rec-3a571b"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's alternative prediction of 'bruteforce' for the network flow record. | `{"top_k": 6, "record_id": "rec-3a571b", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the significance of the destination port (dst_port) in intrusion detection and whether a high value like 9904 is typical of benign or malicious traffic. | `{"query": "high destination port value in intrusion detection"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the significance of the 'closed_normally' feature in intrusion detection and whether a value of 1 is typical of benign or malicious traffic. | `{"query": "closed_normally feature in intrusion detection"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the significance of the 'pkts_per_sec' feature in intrusion detection and whether a high value like 107.9157 is typical of benign or malicious traffic. | `{"query": "high pkts_per_sec in intrusion detection"}` | ok | 1 | 3 |
| C8 | retrieve_knowledge | Find information about the significance of the 'src_bytes_per_pkt' feature in intrusion detection and whether a high value like 76.5 is typical of benign or malicious traffic. | `{"query": "high src_bytes_per_pkt in intrusion detection"}` | ok | 1 | 3 |
| C9 | retrieve_knowledge | Find information about the significance of the 'dst_bytes_per_pkt' feature in intrusion detection and whether a low value like 40 is typical of benign or malicious traffic. | `{"query": "low dst_bytes_per_pkt in intrusion detection"}` | ok | 1 | 3 |

LLM calls: 11, tool calls: 9, tokens in/out: 78513/2825, wall-clock: 90.23 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: cisa-dos#p007, nmap-scan#p036, nmap-scan#p037, rfc4732#p055, rfc4732#p069, zeek-conn#p010, zeek-conn#p012
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 10; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
- Whether each cited passage supports its claim is checked in the manual audit.
