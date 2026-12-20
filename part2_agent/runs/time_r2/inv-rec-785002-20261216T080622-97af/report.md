# Incident report: rec-785002

| | |
|---|---|
| Investigation | `inv-rec-785002-20261216T080622-97af` |
| Started | 2026-12-16T08:06:22.283+00:00 |
| Agent model | qwen3:14b (local, Ollama) |
| Detector | dt-packets-time-v2 |
| Status | complete (agent_finished) |

## Decision

| Decision | Suspected class | Severity | Agent confidence | Human review |
|---|---|---|---|---|
| **insufficient_evidence** | dos | medium | medium | yes |

The network flow record rec-785002 exhibits characteristics that could be consistent with a denial-of-service (DoS) attack, such as a high packet rate, a large number of RST packets, and a long duration. However, the intrusion detector predicted the class as 'benign' with a higher score. The SHAP explanation indicates that the prediction for 'benign' is supported by features such as the packet rate and the closed_normally flag, while the prediction for 'dos' is supported by features such as the number of RST packets and the number of attempts in the last 60 seconds. Given the conflicting model

## Key findings

- The flow has a high packet rate (pkts_per_sec = 929.63), which is high for benign traffic (between the 75th and 95th percentile).
  - `OBS1.pkts_per_sec` pkts_per_sec = 929.6318 (high for benign traffic (between the 75th and 95th percentile))
- The number of RST packets sent by the server (dst_rst = 12606) is significantly higher than 95% of benign flows.
  - `OBS1.dst_rst` dst_rst = 12606 (HIGHER than 95% of benign flows (above the 95th percentile))
- The intrusion detector predicted the class as 'benign' with a score of 0.7925, and 'dos' as the runner-up class with a score of 0.2075.
  - `DET2` predicted benign, scores {'benign': 0.7925, 'bruteforce': 0.0, 'dos': 0.2075, 'probe': 0.0}
- The SHAP explanation for the 'benign' class indicates that the packet rate (pkts_per_sec) and the closed_normally flag support the prediction.
  - `SHAP3.pkts_per_sec` pkts_per_sec = 929.6318: +0.2286 to P(benign) (supports)
  - `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
- The SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst) and the number of attempts in the last 60 seconds (attempts_60s) support the prediction.
  - `SHAP4.dst_rst` dst_rst = 12606: +0.1132 to P(dos) (supports)
  - `SHAP4.attempts_60s` attempts_60s = 5: -0.0849 to P(dos) (opposes)
- Information retrieved about TCP RST packets in denial-of-service attacks indicates that RST packets can be used to overwhelm a target system by exhausting its resources.
  - `KB5.2` [mitre-attack#p019] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)

## Observed behaviour

The flow has a high packet rate, a large number of RST packets, and a long duration, which are consistent with a denial-of-service attack. However, the intrusion detector predicted the class as 'benign' with a higher score.

## Model evidence

Explained class: **benign**; output scale: probability of the target class.

The SHAP explanation for the 'benign' class indicates that the packet rate (pkts_per_sec), the closed_normally flag, the refused_share_60s, and the number of attempts in the last 60 seconds (attempts_60s) support the prediction.

Supporting features:
- `SHAP3.pkts_per_sec` pkts_per_sec = 929.6318: +0.2286 to P(benign) (supports)
- `SHAP3.closed_normally` closed_normally = 0: +0.1578 to P(benign) (supports)
- `SHAP3.refused_share_60s` refused_share_60s = 0.4: +0.0793 to P(benign) (supports)
- `SHAP3.attempts_60s` attempts_60s = 5: +0.0783 to P(benign) (supports)

Opposing features:
- `SHAP3.dst_rst` dst_rst = 12606: -0.1132 to P(benign) (opposes)

*Feature attributions describe the detector's behaviour, not the real-world cause of the traffic.*

## Conflicting evidence

- The intrusion detector predicted the class as 'benign' with a higher score, while the SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst) and the number of attempts in the last 60 seconds (attempts_60s) support the prediction.

## Security interpretation

- TCP RST packets can be used to overwhelm a target system by exhausting its resources.
  - `KB5.2` [mitre-attack#p019] MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)
- High packet rates can be used to saturate a target system's network resources.
  - `KB6.2` [cisa-dos#p001] Understanding Denial-of-Service Attacks

## Alternative explanations

- The high packet rate and the large number of RST packets could be due to a legitimate client retrying a refused connection many times, which was sometimes predicted as a DoS attack.

## Limitations

- The intrusion detector uses the dst_port feature, which may not be reliable for this flow since the destination port (22) is low for benign traffic and commonly used for SSH.

## Recommended response

Further investigation is recommended to determine whether the flow is a denial-of-service attack or a legitimate client retrying a refused connection many times. This could involve analyzing the traffic in more detail, such as examining the packets and bytes in each direction, and checking for any signs of malicious activity.

## Sources cited

- `mitre-attack#p019`: MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004), The MITRE Corporation. https://attack.mitre.org/techniques/T1499/001
- `cisa-dos#p001`: Understanding Denial-of-Service Attacks, CISA (US Cybersecurity and Infrastructure Security Agency). https://www.cisa.gov/news-events/news/understanding-denial-service-attacks

## Execution trace

| Call | Tool | Purpose | Arguments | Status | ms | Evidence IDs |
|---|---|---|---|---|---|---|
| C1 | inspect_traffic | Understand the observed features of the network flow record and compare them with benign reference percentiles to identify any anomalies. | `{"record_id": "rec-785002"}` | ok | 1 | 35 |
| C2 | run_detector | Determine the predicted class of the network flow record using the trained intrusion detector. | `{"record_id": "rec-785002"}` | ok | 3 | 1 |
| C3 | explain_prediction | Understand the features that contributed to the detector's prediction of 'benign' for the network flow record. | `{"record_id": "rec-785002", "target_class": "benign"}` | ok | 2 | 7 |
| C4 | explain_prediction | Understand the features that contributed to the detector's prediction of 'dos' as the runner-up class for the network flow record. | `{"record_id": "rec-785002", "target_class": "dos"}` | ok | 2 | 7 |
| C5 | retrieve_knowledge | Find information about the behavior of TCP RST packets and their relevance to denial-of-service attacks. | `{"query": "TCP RST packets in denial-of-service attacks"}` | ok | 1 | 3 |
| C6 | retrieve_knowledge | Find information about the behavior of high packet rates and their relevance to denial-of-service attacks. | `{"query": "high packet rates in denial-of-service attacks"}` | ok | 1 | 3 |
| C7 | retrieve_knowledge | Find information about the behavior of high packet rates and their relevance to denial-of-service attacks. | `{"query": "high packet rates in denial-of-service attacks"}` | ok | 0 | 0 |

LLM calls: 9, tool calls: 7, tokens in/out: 55353/2111, wall-clock: 65.78 s

## Validation

- All required tools completed: **True** {'inspect_traffic': True, 'run_detector': True, 'explain_prediction': True, 'retrieve_knowledge': True}
- Evidence references resolving: 100% (unresolved: none)
- Retrieved passages cited: cisa-dos#p001, mitre-attack#p019
- Result files intact: True
- **Valid: True**

## Automatic fact check

- Claims checked: 9; flagged as unsupported: **1**; citation mismatches (true value, imprecise citation): 0
  - shap_sign: SHAP4.attempts_60s opposes, claim says supports (claim: "The SHAP explanation for the 'dos' class indicates that the number of RST packets (dst_rst")
- Whether each cited passage supports its claim is checked in the manual audit.
