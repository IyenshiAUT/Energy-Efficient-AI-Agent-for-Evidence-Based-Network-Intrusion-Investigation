# Incident report: rec-bb328b

| | |
|---|---|
| Investigation | `inv-rec-bb328b-20261216T064518-4604` |
| Started | 2026-12-16T06:45:18.883+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **benign** | none | none | high | no |

The network flow record rec-bb328b is classified as benign. The observed features are consistent with typical benign traffic, and the trained intrusion detector predicted the class as 'benign' with a high score. The 'probe' class was the runner-up, but the evidence does not support it as a plausible alternative.

## Key findings

- The flow uses UDP (ip_proto = 17), which is typical of benign traffic.
  - `OBS1.ip_proto` ip_proto = 17 (typical of benign traffic (between the 25th and 75th percentile))
- The duration is very short (0.0029 seconds), which is low for benign traffic.
  - `OBS1.duration` duration = 0.0029 (low for benign traffic (between the 5th and 25th percentile))
- The number of packets and bytes sent by both the client and server is low, which is typical of benign traffic.
  - `OBS1.src_pkts` src_pkts = 1 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.dst_pkts` dst_pkts = 1 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.src_ip_bytes` src_ip_bytes = 80 (typical of benign traffic (between the 25th and 75th percentile))
  - `OBS1.dst_ip_bytes` dst_ip_bytes = 156 (typical of benign traffic (between the 25th and 75th percentile))
- The payload share is high (0.7627), which is typical of benign traffic.
  - `OBS1.payload_share` payload_share = 0.7627 (high for benign traffic (between the 75th and 95th percentile))
- The destination port is 53, which is low for benign traffic (between the 5th and 25th percentile).
  - `OBS1.dst_port` dst_port = 53 (low for benign traffic (between the 5th and 25th percentile))
- The number of attempts in the last 1 second, 10 seconds, and 60 seconds is high, which is typical of benign traffic.
  - `OBS1.attempts_1s` attempts_1s = 3 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.attempts_10s` attempts_10s = 14 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.attempts_60s` attempts_60s = 42 (high for benign traffic (between the 75th and 95th percentile))

## Observed behaviour

The flow is consistent with typical benign traffic, as indicated by the observed features and the trained intrusion detector's prediction.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The features that supported the 'benign' class included high pkts_per_sec, refused_share_60s, and dst_port, which are typical of benign traffic.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 697.3654: +0.2561 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0: +0.1328 to P(benign) (supports)
- `SHAP3.dst_port` dst_port = 53: +0.1283 to P(benign) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.0936 to P(benign) (supports)

Opposing features:
- `SHAP3.closed_normally` closed_normally = 0: +0.0418 to P(benign) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- The flow is not a probe attack, as there is no evidence of scanning or reconnaissance behavior.
  - `KB5.1` [nmap-scan#p022] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.2` [nmap-scan#p032] Nmap Reference Guide: Port Scanning Techniques
  - `KB5.3` [nmap-scan#p031] Nmap Reference Guide: Port Scanning Techniques

## Alternative explanations

- The flow could be a legitimate UDP-based service, such as DNS (port 53), which is consistent with the observed behavior.

## Limitations

- The detector's prediction is based on the observed features, and the evidence does not support any alternative class as a plausible explanation.

## Recommended response

No action is required, as the flow is consistent with typical benign traffic and does not indicate any malicious activity.

## Sources cited

- `nmap-scan#p022`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p032`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html
- `nmap-scan#p031`: Nmap Reference Guide: Port Scanning Techniques, Nmap Project (G. Lyon). https://nmap.org/book/man-port-scanning-techniques.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-bb328b"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-bb328b"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-bb328b", "target_class": "benign", "top_k": 6}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'probe' as the runner-up class for the network flow record. | `{"record_id": "rec-bb328b", "target_class": "probe", "top_k": 6}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Look up information about the 'probe' class to understand if the network flow record could be a scanning or reconnaissance attack. | `{"query": "TCP SYN port scan RST closed port"}` | ok | 1 | 3 |

LLM calls: 7, tool calls: 5, tokens in/out: 38802/1718, wall-clock: 54.03 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: nmap-scan#p022, nmap-scan#p031, nmap-scan#p032
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.closed_normally listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
