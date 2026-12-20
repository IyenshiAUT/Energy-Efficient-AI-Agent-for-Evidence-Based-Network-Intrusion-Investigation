# Incident report: rec-7906dc

| | |
|---|---|
| Investigation | `inv-rec-7906dc-20261216T073206-5f41` |
| Started | 2026-12-16T07:32:06.485+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | dos | high | high | yes |

The network flow record rec-7906dc is flagged as a denial-of-service (DoS) attack based on the evidence from the inspection of traffic features, the detector's prediction, and the SHAP explanation. The traffic features indicate a high number of attempts to the same server within a short time frame, and the server did not respond to the client's packets, which is consistent with a DoS attack. The detector predicted the class as 'dos' with a score of 1.0, and the SHAP explanation highlights features such as 'attempts_60s' and 'ports_60s' as significant contributors to the prediction. The traffic

## Key findings

- The number of attempts to the same server within the last 60 seconds is higher than 95% of benign flows (OBS1.attempts_60s).
  - `OBS1.attempts_60s` attempts_60s = 9796 (HIGHER than 95% of benign flows (above the 95th percentile))
- The number of different destination ports among those flows in the last 60 seconds is typical of benign traffic (OBS1.ports_60s).
  - `OBS1.ports_60s` ports_60s = 1 (typical of benign traffic (between the 25th and 75th percentile))
- The server did not respond to the client's packets (OBS1.no_reply).
  - `OBS1.no_reply` no_reply = 1 (10.2% of benign training flows have the value 1)
- The detector predicted the class as 'dos' with a score of 1.0 (DET2).
  - `DET2` predicted dos, scores {'benign': 0.0, 'bruteforce': 0.0, 'dos': 1.0, 'probe': 0.0}
- The SHAP explanation highlights features such as 'attempts_60s' and 'ports_60s' as significant contributors to the prediction of 'dos' (SHAP3.attempts_60s, SHAP3.ports_60s).
  - `SHAP3.attempts_60s` attempts_60s = 9796: +0.3017 to P(dos) (supports)
  - `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- The traffic is consistent with a TCP SYN flood attack, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but then does not complete the connection setup (KB4.1).
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Observed behaviour

The network flow record rec-7906dc shows a high number of attempts to the same server within a short time frame, and the server did not respond to the client's packets. The traffic is consistent with a denial-of-service (DoS) attack.

## Model evidence

Explained class: **dos**; output scale: probability of the target class.

The SHAP explanation highlights features such as 'attempts_60s' and 'ports_60s' as significant contributors to the prediction of 'dos'.

Supporting features:
- `SHAP3.attempts_60s` attempts_60s = 9796: +0.3017 to P(dos) (supports)
- `SHAP3.ports_60s` ports_60s = 1: +0.2247 to P(dos) (supports)
- `SHAP3.src_bytes_per_pkt` src_bytes_per_pkt = 28: +0.0886 to P(dos) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.0835 to P(dos) (supports)

Opposing features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 0.3864: -0.0734 to P(dos) (opposes)
- `SHAP3.no_reply` no_reply = 1: +0.0530 to P(dos) (supports)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The traffic is consistent with a normal establishment and termination of a connection (KB5.1).

## Security interpretation

- The traffic is consistent with a TCP SYN flood attack, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but then does not complete the connection setup.
  - `KB4.1` [rfc4732#p013] RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)

## Alternative explanations

- The traffic could be consistent with a normal establishment and termination of a connection (KB5.1).

## Limitations

- The detector's prediction is based on the features of the network flow record, and it may not account for all possible scenarios.

## Recommended response

The network flow record rec-7906dc is flagged as a denial-of-service (DoS) attack, and it is recommended to investigate further to confirm the attack and take appropriate measures to mitigate it. The traffic is consistent with a TCP SYN flood attack, where the attacker sends a flood of TCP SYN packets to the victim, requesting connection setup, but then does not complete the connection setup. The

## Sources cited

- `rfc4732#p013`: RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006), IETF/IAB. https://www.rfc-editor.org/rfc/rfc4732.txt
- `zeek-conn#p004`: Zeek connection log (conn.log): conn_state and history definitions, The Zeek Project. https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-7906dc"}` | ok | 0 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-7906dc"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand which features contributed to the detector's prediction of 'dos' for the network flow record. | `{"record_id": "rec-7906dc", "target_class": "dos"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the 'dos' class and its characteristics to better understand the prediction. | `{"query": "TCP SYN flood half-open connections"}` | ok | 1 | 3 |
| C5 | retrieve_knowledge | Find information about the 'benign' class and its characteristics to better understand the prediction. | `{"query": "Zeek conn_state SF normal establishment and termination"}` | ok | 1 | 3 |
| C6 | explain_prediction | Check if the detector's prediction of 'benign' for the network flow record is supported by the features. | `{"record_id": "rec-7906dc", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 8, tool calls: 6, tokens in/out: 46945/1316, wall-clock: 44.71 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: rfc4732#p013
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 8; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 0
  - model evidence: SHAP3.no_reply listed as opposing but supports
- Whether each cited passage supports its claim is checked in the manual audit.
