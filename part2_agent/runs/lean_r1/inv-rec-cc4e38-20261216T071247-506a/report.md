# Incident report: rec-cc4e38

| | |
|---|---|
| Investigation | `inv-rec-cc4e38-20261216T071247-506a` |
| Started | 2026-12-16T07:12:47.041+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record rec-cc4e38 was flagged as a potential brute force attack based on the detector's prediction and the observed features. The evidence supports this classification, although some features are typical of benign traffic.

## Key findings

- The detector predicted the class as 'bruteforce' with a score of 1.0, indicating a strong confidence in this classification.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The feature 'closed_normally' contributed positively to the 'bruteforce' prediction, suggesting that the connection was closed normally, which is consistent with a brute force attack.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The feature 'dst_port' (value 22) contributed slightly to the 'bruteforce' prediction, which is a common port for SSH brute force attacks.
  - `SHAP3.dst_port` dst_port = 22: +0.0307 to P(bruteforce) (supports)
- The feature 'pkts_per_sec' (value 2.53) contributed slightly to the 'bruteforce' prediction, indicating a moderate packet rate, which is typical for brute force attacks.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 2.5302: +0.0187 to P(bruteforce) (supports)
- The 'bruteforce' class is supported by the knowledge that brute force attacks often target common ports such as 22 (SSH) and involve repeated login attempts.
  - `KB4.1` [owasp-bruteforce#p001] OWASP: Brute Force Attack
  - `KB4.3` [mitre-attack#p003] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- The 'closed_normally' feature opposed the 'benign' class, suggesting that the connection was closed normally, which is more consistent with a brute force attack than with benign traffic.
  - `SHAP5.closed_normally` closed_normally = 1: -0.4804 to P(benign) (opposes)

## Observed behaviour

The network flow record rec-cc4e38 involved a connection to port 22 (SSH), which is a common target for brute force attacks. The connection was closed normally, and the packet rate was moderate. The number of packets and bytes sent by both the client and the server was higher than 95% of benign flows, which is typical of brute force attacks.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The 'bruteforce' class was supported by the 'closed_normally' feature and the 'dst_port' and 'pkts_per_sec' features. The 'ip_proto', 'src_ip_bytes', and 'dst_ip_bytes' features were neutral or opposing.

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

- The 'benign' class was supported by the 'pkts_per_sec' feature and the 'refused_share_60s', 'ports_60s', and 'attempts_60s' features, which are typical of benign traffic.

## Security interpretation

- Brute force attacks often target common ports such as 22 (SSH) and involve repeated login attempts.
  - `KB4.1` [owasp-bruteforce#p001] OWASP: Brute Force Attack
  - `KB4.3` [mitre-attack#p003] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- Brute force attacks may involve a moderate packet rate and may close the connection normally after a successful login.
  - `KB4.1` [owasp-bruteforce#p001] OWASP: Brute Force Attack
  - `KB4.3` [mitre-attack#p003] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The observed behavior could be attributed to a legitimate user attempting to log in to an SSH server, but the high number of packets and bytes sent by both the client and the server, as well as the moderate packet rate, are more consistent with a brute force attack than with benign traffic.

## Limitations

- The detector's prediction is based on the 'dst_port' feature, which is a common target for brute force attacks. However, the 'dst_port' feature alone is not sufficient to confirm a brute force attack.

## Recommended response

Monitor the network flow for further suspicious activity and consider implementing additional security measures such as rate limiting and multi-factor authentication to prevent brute force attacks on SSH servers.

## Sources cited

- `owasp-bruteforce#p001`: OWASP: Brute Force Attack, OWASP Foundation. https://owasp.org/www-community/attacks/Brute_force_attack
- `mitre-attack#p003`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record to determine if it aligns with benign or malicious behavior. | `{"record_id": "rec-cc4e38"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-cc4e38"}` | ok | 2 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"record_id": "rec-cc4e38", "target_class": "bruteforce"}` | ok | 2 | 7 |
| C4 | retrieve_knowledge | Find information about the behavior of brute force attacks and how they relate to the observed features in the network flow record. | `{"query": "brute force attack behavior and network flow characteristics"}` | ok | 1 | 3 |
| C5 | explain_prediction | Check the detector's prediction for an alternative class, 'benign', to ensure there is no conflicting evidence. | `{"record_id": "rec-cc4e38", "target_class": "benign"}` | ok | 2 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 38585/1294, wall-clock: 42.68 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p003, owasp-bruteforce#p001
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **0**; citation mismatches (true value, imprecise citation): 2
  - citation: 22 is in the run's evidence but not in the cited items (claim: "The 'bruteforce' class is supported by the knowledge that brute force attacks often target")
  - citation: 22 is in the run's evidence but not in the cited items (claim: "Brute force attacks often target common ports such as 22 (SSH) and involve repeated login ")
- Whether each cited passage supports its claim is checked in the manual audit.
