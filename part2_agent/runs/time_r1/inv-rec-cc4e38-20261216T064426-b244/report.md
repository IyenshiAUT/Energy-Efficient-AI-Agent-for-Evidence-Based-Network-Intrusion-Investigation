# Incident report: rec-cc4e38

| | |
|---|---|
| Investigation | `inv-rec-cc4e38-20261216T064426-b244` |
| Started | 2026-12-16T06:44:26.220+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | high | high | no |

The network flow record rec-cc4e38 is likely a brute force attack. The observed behavior aligns with the characteristics of such attacks, including the use of port 22 (common for SSH), the high number of packets and bytes, and the flow being accepted and closed normally. The detector's prediction of 'bruteforce' is supported by the feature contributions and the knowledge retrieved about brute force attacks.

## Key findings

- The flow used TCP (ip_proto = 6), which is typical for SSH and FTP.
  - `OBS1.ip_proto` ip_proto = 6 (typical of benign traffic (between the 25th and 75th percentile))
- The duration of the flow was 26.085 seconds, which is higher than 75% of benign flows.
  - `OBS1.duration` duration = 26.085 (high for benign traffic (between the 75th and 95th percentile))
- The number of packets sent by the client (src_pkts = 31) and the server (dst_pkts = 35) were both higher than 95% of benign flows.
  - `OBS1.src_pkts` src_pkts = 31 (HIGHER than 95% of benign flows (above the 95th percentile))
  - `OBS1.dst_pkts` dst_pkts = 35 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of bytes sent by the client (src_bytes = 1819) and the server (dst_bytes = 2298) were both higher than 75% of benign flows.
  - `OBS1.src_bytes` src_bytes = 1819 (high for benign traffic (between the 75th and 95th percentile))
  - `OBS1.dst_bytes` dst_bytes = 2298 (high for benign traffic (between the 75th and 95th percentile))
- The destination port (dst_port = 22) is typical for SSH.
  - `OBS1.dst_port` dst_port = 22 (low for benign traffic (between the 5th and 25th percentile))
- The flow was accepted by the server (accepted = 1), and it was closed normally (closed_normally = 1).
  - `OBS1.accepted` accepted = 1 (43.5% of benign training flows have the value 1)
  - `OBS1.closed_normally` closed_normally = 1 (3.4% of benign training flows have the value 1)

## Observed behaviour

The flow used TCP on port 22, which is typical for SSH. The flow was accepted and closed normally, and the number of packets and bytes sent by both the client and the server were higher than 75% of benign flows.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The feature 'closed_normally' had the highest contribution (0.7006) to the prediction of 'bruteforce'. The destination port (dst_port = 22) also contributed positively (0.0307) to the prediction. Other features such as pkts_per_sec (2.5302) also contributed positively (0.0187) to the prediction.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 2.5302: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP3.ip_proto` ip_proto = 6: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.src_ip_bytes` src_ip_bytes = 3499: +0.0000 to P(bruteforce) (neutral)
- `SHAP3.dst_ip_bytes` dst_ip_bytes = 4162: +0.0000 to P(bruteforce) (neutral)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- none reported

## Security interpretation

- Bruteforce attacks often involve attempting to log in to remote machines using SSH or FTP with valid credentials.
  - `KB4.1` [mitre-attack#p001] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The destination port 22 is commonly used for SSH, which aligns with the observed behavior.
  - `KB4.1` [mitre-attack#p001] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The observed behavior could be a legitimate SSH session, but the high number of packets and bytes could indicate an attempt to guess passwords.

## Limitations

- The detector's prediction is based on the observed features and may not account for all possible scenarios.

## Recommended response

Investigate further to confirm the nature of the traffic and ensure that the server is protected against brute force attacks. Consider implementing additional security measures such as rate limiting and multi-factor authentication for SSH and FTP services.

## Sources cited

- `mitre-attack#p001`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1021/004

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-cc4e38"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-cc4e38"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-cc4e38", "target_class": "bruteforce"}` | ok | 3 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks, particularly focusing on SSH and FTP, to understand if the observed behavior aligns with such attacks. | `{"query": "bruteforce attack behavior SSH FTP"}` | ok | 1 | 3 |

LLM calls: 6, tool calls: 4, tokens in/out: 31725/1696, wall-clock: 52.64 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p001
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 22 is in the run's evidence but not in the cited items (claim: "The destination port 22 is commonly used for SSH, which aligns with the observed behavior.")
- Whether each cited passage supports its claim is checked in the manual audit.
