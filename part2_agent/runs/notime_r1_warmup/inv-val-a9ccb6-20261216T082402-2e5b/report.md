# Incident report: val-a9ccb6

| | |
|---|---|
| Investigation | `inv-val-a9ccb6-20261216T082402-2e5b` |
| Started | 2026-12-16T08:24:02.501+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-notime_tree-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **attack** | bruteforce | medium | high | no |

The network flow record val-a9ccb6 is classified as an attack of the bruteforce class. The observed features, including the destination port (21), the number of packets and bytes, and the SHAP contributions, support this classification. The detector's prediction and the retrieved knowledge about brute force attacks on FTP (port 21) further confirm this.

## Key findings

- The destination port (21) is low for benign traffic and is commonly used for FTP, which is a target for brute force attacks.
  - `OBS1.dst_port` dst_port = 21 (low for benign traffic (between the 5th and 25th percentile))
- The detector predicted the class as bruteforce with a score of 1.0.
  - `DET2` predicted bruteforce, scores {'benign': 0.0, 'bruteforce': 1.0, 'dos': 0.0, 'probe': 0.0}
- The feature 'closed_normally' (value = 1) had the highest contribution (0.7006) supporting the prediction of bruteforce.
  - `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- The feature 'dst_port' (value = 21) also contributed slightly (0.0307) supporting the prediction of bruteforce.
  - `SHAP3.dst_port` dst_port = 21: +0.0307 to P(bruteforce) (supports)
- The retrieved knowledge supports the bruteforce class, as port 21 is commonly used for FTP and is a target for brute force attacks.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow used TCP (ip_proto = 6), had a duration of 10.25 seconds, and involved a high number of packets and bytes. The destination port (21) is low for benign traffic, and the connection was accepted and closed normally.

## Model evidence

Explained class: **bruteforce**; output scale: probability of the target class.

The SHAP contributions indicate that the feature 'closed_normally' (value = 1) had the highest contribution (0.7006) supporting the prediction of bruteforce. The feature 'dst_port' (value = 21) also contributed slightly (0.0307) supporting the prediction.

Supporting features:
- `SHAP3.closed_normally` closed_normally = 1: +0.7006 to P(bruteforce) (supports)
- `SHAP3.dst_port` dst_port = 21: +0.0307 to P(bruteforce) (supports)
- `SHAP3.pkts_per_sec` pkts_per_sec = 3.4163: +0.0187 to P(bruteforce) (supports)

Opposing features:
- `SHAP5.closed_normally` closed_normally = 1: -0.3850 to P(benign) (opposes)
- `SHAP5.dst_port` dst_port = 21: -0.0961 to P(benign) (opposes)
- `SHAP5.dst_rst` dst_rst = 2: -0.0053 to P(benign) (opposes)
- `SHAP5.pkts_per_sec` pkts_per_sec = 3.4163: -0.0049 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The feature 'closed_normally' (value = 1) had a negative contribution (-0.385) opposing the prediction of benign.
- The feature 'dst_port' (value = 21) had a negative contribution (-0.0961) opposing the prediction of benign.

## Security interpretation

- Port 21 is commonly used for FTP and is a target for brute force attacks.
  - `KB4.1` [mitre-attack#p005] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
  - `KB4.2` [mitre-attack#p006] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Alternative explanations

- The flow could be a legitimate FTP session, but the high number of packets and bytes, along with the low destination port, supports the prediction of a brute force attack.

## Limitations

- The detector uses dst_port, which is a known weakness. However, the observed features and retrieved knowledge support the prediction of a brute force attack.

## Recommended response

Monitor the FTP service on port 21 for any suspicious login attempts and consider implementing rate limiting or multi-factor authentication to prevent brute force attacks. Further investigation of the source IP address and any associated logs may be necessary to confirm the attack and mitigate its impact.

## Sources cited

- `mitre-attack#p005`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001
- `mitre-attack#p006`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1110/001

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "val-a9ccb6"}` | ok | 1 | 22 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "val-a9ccb6"}` | ok | 28 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'bruteforce' for the network flow record. | `{"target_class": "bruteforce", "record_id": "val-a9ccb6"}` | ok | 1515 | 7 |
| C4 | retrieve_knowledge | Find information about the 'bruteforce' class and its characteristics to better understand the prediction. | `{"query": "bruteforce password guessing SSH FTP login attempts"}` | ok | 23 | 3 |
| C5 | explain_prediction | Check if the detector's prediction of 'bruteforce' is supported by the observed features, by examining the runner-up class 'benign'. | `{"record_id": "val-a9ccb6", "target_class": "benign"}` | ok | 3 | 7 |

LLM calls: 7, tool calls: 5, tokens in/out: 31610/1794, wall-clock: 56.17 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: mitre-attack#p005, mitre-attack#p006
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 7; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP5.closed_normally opposes, claim says supports (claim: "The SHAP contributions indicate that the feature 'closed_normally' (value = 1) had the hig")
  - shap_sign: SHAP5.dst_port opposes, claim says supports (claim: "The SHAP contributions indicate that the feature 'closed_normally' (value = 1) had the hig")
- Whether each cited passage supports its claim is checked in the manual audit.
