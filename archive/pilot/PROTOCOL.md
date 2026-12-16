# Experiment protocol

Written on 15 December 2026, before any model was trained and before any side-B recording was opened. Later changes are listed at the end with the reason.

## Question
Does information about recent activity improve the detection of attacks in recordings, and from tools, that the model has not seen?

## Why this experiment is needed
The earlier detector classifies single flows from `Network_Dataset.csv`. Two problems limit what its score shows:
1. **Copies.** The testbed recorded each packet at several points. One SYN packet sent by a phone appears five times under three source addresses (matched by its tunnel packet number and time). The earlier split grouped flows by source address, so copies of one connection could be in both training and test.
2. **No time.** The CSV has no timestamps. A single flood flow and a single scan flow look almost the same.

## Hypotheses
| ID | Hypothesis | Test |
|---|---|---|
| H1 (primary) | Adding 10-second history raises macro F1 on unseen recordings, without using the port | `flow+time` against `flow` |
| H2 | The port-based model loses much of its score when it moves from a random split to unseen recordings | `flow+port`, random split against unseen recordings |
| H3 | With history available, the port adds little | `flow+port+time` against `flow+time` |

A negative result is reported in the same way as a positive one.

## Data
- Original packet captures of NetsLab-5GORAN-IDD v4, listed in `src/recordings.csv`.
- **Split by recording:** side A is for training, side B for testing. No recording is on both sides. Where the dataset allows it, the attack tool differs too (nping/hping3, hydra/medusa, xprobe2/nmap).
- **One copy of each connection:** only packets at the network edge are used (after address translation, outside the GTP tunnel). Checked on two side-A files: the edge view has 248,993 packets for 248,993 tunnel packets (`syn_nping`) and 602,311 for 602,313 (`ack_nping`).
- **Labels** come from the traffic, not only from the recording name:
  - Brute force: flows to the attacked service on the target 192.168.0.10 (port 21 for FTP, 22 for SSH).
  - DoS and probe: flows sent to the target.
  - Everything else is benign, in attack recordings as well, so the model cannot use "which recording is this" as a shortcut.
  - Left out of training and scoring because the truth is unclear: port 6969 in DoS and probe recordings (telemetry or a scan of that port), logins already open when the capture began, and SSH flows without a SYN in SSH recordings (possibly the operator). They still count in the 10-second history.

## Flows and features
- A flow is a 5-tuple. It ends after 15 s without packets or after 60 s of activity. A new SYN after a RST or FIN starts a new flow.
- `flow`: protocol, duration, packets and bytes per direction, rates, TCP flag counts.
- `port`: destination port.
- `time`: for the same client and server, counted over the 10 s **before** the flow starts: connection attempts, distinct destination ports, attempts to the same port, share of attempts to the same port, seconds since the previous attempt; and the number of distinct servers contacted by the client. Nothing after the start of the flow is used for these.
- Addresses, source port, recording name and absolute time are never features.

## Models
- Primary: Decision Tree with the settings of the earlier detector (depth 8, at least 5 flows per leaf). Secondary: Random Forest (200 trees, at least 5 flows per leaf).
- No tuning, so no validation split is needed and side B influences no choice.
- Training weights: every class counts equally, and every recording counts equally within its class.

## Evaluation
- **Primary metric:** macro F1 on side B, with recordings weighted equally within each class, so that the largest flood does not decide the result.
- Also: recall per recording, false-positive rate, confusion matrix.
- **Uncertainty:** 95% interval from 1,000 bootstrap samples of 30-second blocks within recordings; differences are paired.
- **H2 comparison:** both models are scored on the same side-B flows, a random 30%. One is trained on side A, the other on the remaining 70% of all flows from both sides. The gap includes the fair benefit of having seen the same tool, not only leakage.
- **Secondary check:** sides swapped (train on B, test on A).
- Side B is scored once with the final code. Any repeat is reported.

## Known limits, stated in advance
- About ten recordings per side from one testbed. The interval covers variation within these recordings, not other networks.
- Before this protocol, `syn_nping`, `scan_tcp2` and `scan_tcp3` (side A) were examined to see whether counts over 10 s separate floods from scans. The swapped check is therefore not fully blind.
- Attack and normal traffic differ in destination: the target host receives almost no normal traffic.
- ICMP floods and UDP scans are not included.

## Second stage: all four parts with time (written 16 December, before any agent run)
The first stage had already been scored on side B, so the detector scores of this stage are not blind. The agent runs are new.

- **Part 1.** Two Decision Trees trained on side A with the settings above: `notime` (flow features and port, as in the submitted Part 1) and `time` (the same plus the five 10-second features without `prev_servers`). The port is kept in both because the submitted detector uses it.
- **Part 2.** The submitted agent (qwen3:14b, same harness, tools, budgets and knowledge) runs with each detector. Only the sentences of the prompt that describe the data and the detector's known weaknesses change. Side-A records are used to check that it runs; then the prompts are frozen.
- **Part 3.** The same trace, validator, fact check and replay are applied to every run.
- **Part 4.** 34 side-B cases (seed 2026): 3 flows from each of the 8 attack recordings and 1 benign flow from each of the 10 recordings. Both detectors get the same cases.
- **H4:** the agent makes more correct decisions with `time` than with `notime` (paired, exact McNemar test). An undecided case counts as wrong.
- Also reported: valid runs, unsupported claims, false alarms, missed attacks, energy and time per case, and the `time` agent without the closing summary (the "lean" setting of Part 4).
- Flows of one flood are almost identical, so the 34 cases hold less information than 34 independent alerts. Results per recording are shown.

## Changes after writing
1. **Label rule (15 December, before any side-B file was opened).** The first rule called all traffic between the edge and the target an attack. A code check on side A showed that this includes testbed traffic: in `ftp_hydra`, 1,026 of 1,449 "brute force" flows were radio telemetry on port 6969 (JSON messages with `ue_id` and `cellid`). The rule above replaces it.
2. **Minimum size (16 December, after looking at side-B flow counts and ports, before any model was scored on side B).** A class with fewer than 5 flows in a recording is left out for that recording. This removes `benign_3`, which has 3 flows (pings) at the network edge and would otherwise weigh as much as recordings with thousands.
3. **Extra check (16 December, after the results were seen).** `prev_servers` had the highest weight of the time features and may reveal the network path. `src/04_shortcut_check.py` repeats the comparison without it. The planned results are kept unchanged in `results/`.
4. **Robustness checks (16 December, after the detector results were seen).** `src/07_balance_check.py` tries equal class sizes in training and a validation split inside side A. The reported detectors are not changed by it.
5. **Prompts frozen (16 December).** The agent ran on 11 side-A cases (`dev_time`). No prompt was changed afterwards, and no side-B case had been run.
