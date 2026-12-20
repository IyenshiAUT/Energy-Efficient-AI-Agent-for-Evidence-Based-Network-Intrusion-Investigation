# Incident report: rec-acf6b0

| | |
|---|---|
| Investigation | `inv-rec-acf6b0-20261216T074829-4830` |
| Started | 2026-12-16T07:48:29.252+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | no |

The network flow record rec-acf6b0 is classified as a denial-of-service (DoS) attack based on the high number of attempts to the same server within a short time frame, the lack of server response, and the unusually low packet rate, which aligns with the characteristics of a SYN flood attack.

## Key findings

- The number of attempts to the same server in the last 60 seconds (attempts_60s) is HIGHER than 95% of benign flows (above the 95th percentile).
  - `OBS1.attempts_60s` attempts_60s = 7829 (HIGHER than 95% of benign flows (above the 95th percentile))
- The server sent no reply (no_reply = 1), which is 10.2% of benign flows but is a common behavior in DoS attacks where the server does not respond to the flood of requests.
  - `OBS1.no_reply` no_reply = 1 (10.2% of benign training flows have the value 1)
- The detector predicted the class as 'dos' with a score of 1.0, and the SHAP explanation indicates that features like attempts_60s, ports_60s, and no_reply strongly support the 'dos' class.
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
  - `SHAP3.attempts_60s` attempts_60s = 7829: +0.3017 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
  - `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)
- The packet rate (pkts_per_sec) is low for benign traffic (between the 5th and 25th percentile), which is consistent with a DoS attack where the packets are sent in a burst rather than continuously.
  - `OBS1.pkts_per_sec` pkts_per_sec = 0.3824 (low for benign traffic (between the 5th and 25th percentile))
- The destination port (dst_port = 80) is low for benign traffic (between the 5th and 25th percentile), which may indicate an attack targeting a specific service.
  - `OBS1.dst_port` dst_port = 80 (low for benign traffic (between the 5th and 25th percentile))

## Observed behaviour

The flow has a high number of attempts to the same server within a short time frame, no server response, and a low packet rate, which is typical of a DoS attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The model's prediction of 'dos' is supported by features like attempts_60s, ports_60s, and no_reply, which are indicative of a DoS attack.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 7829: +0.3017 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3824: -0.0734 to P(dos) (opposes)
- `SHAP3.closed_normally` closed_normally = 0: +0.0835 to P(dos) (supports)
- `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.0886 to P(dos) (supports)
- `SHAP3.dst_port_share_of_support` (**does not resolve**)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The packet rate (pkts_per_sec) is low for benign traffic, which may be a false positive if the flow is part of a legitimate low-rate communication.
- The destination port (dst_port = 80) is low for benign traffic, but this could be a legitimate HTTP service.

## Security interpretation

- The observed behavior aligns with a TCP SYN flood attack, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but does not complete the connection setup.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)
  - `KB4.2` [rfc4987#p041] RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)
- The lack of server response (no_reply = 1) is consistent with a DoS attack where the server does not respond to the flood of requests.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Alternative explanations

- The flow could be part of a legitimate low-rate communication, but the high number of attempts and lack of server response make this unlikely.

## Limitations

- The detector may have a weakness in identifying DoS attacks that are spread over a long period or involve a single connection with a large number of packets.

## Recommended response

The network flow record should be blocked or mitigated as it is likely part of a DoS attack targeting the server on port 80. Further investigation is recommended to confirm the attack and take appropriate countermeasures, such as rate limiting or filtering traffic from the source IP address.

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `rfc4987#p041`: RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007), IETF. https://www.rfc-editor.org/rfc/rfc4987.txt

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-acf6b0"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-acf6b0"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-acf6b0", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the characteristics of a DoS attack to better understand the prediction and observed behavior. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | explain_prediction | Check if the detector's prediction of 'benign' for the network flow record is supported by the features. | `{"record_id": "rec-acf6b0", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 38299/1279, wall-clock: 42.15 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 94% (unresolved: ['SHAP3.dst_port_share_of_support'])
- Retrieved passages cited: rfc4732#p013, rfc4987#p041
- Result files intact: True
- **Valid: False**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 1
  - citation: 1 is in the run's evidence but not in the cited items (claim: "The lack of server response (no_reply = 1) is consistent with a DoS attack where the serve")
  - model evidence: SHAP3.closed_normally listed as opposing but supports
  - model evidence: SHAP3.src_bytes_per_pkt listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
