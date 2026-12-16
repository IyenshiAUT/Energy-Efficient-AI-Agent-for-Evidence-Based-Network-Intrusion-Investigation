# Protocol

Written on 16 December 2026, before any test file was downloaded. This replaces the first experiment as the main temporal study; the first one is kept as the [pilot](archive/pilot/README.md).

## Split, by whole recording ([recordings.csv](part1_intrusion_detection/recordings.csv))
| Part | Recordings | Used for |
|---|---|---|
| Train | pilot side A, plus `icmp_nping` | data exploration, feature engineering, fitting |
| Validation | pilot side B, plus `icmp_hping3` | choosing features, class balancing, model and settings |
| Test | 10 recordings never opened before | one final score |

The pilot side B has already been scored, so it cannot be a clean test set. It becomes validation.

## Steps
1. **Clean:** one copy of each connection, labels from the traffic, unclear flows left out (the rules of the pilot protocol).
2. **Explore** the training part only: class sizes, duplicates, missing and constant values, correlations.
3. **Engineer features** from the flow itself and from the past only (1, 10 and 60 s before the flow). Not allowed: addresses, source port, recording name, absolute time, and `prev_servers` (shown in the pilot to reveal the network path).
4. **Select on validation:** feature set (with and without time, with and without port), class balancing (weights, or the same number of flows per class spread evenly over the attacks), model (Decision Tree, Random Forest, gradient boosting) and settings. The measure is macro F1 with recordings weighted equally within a class, averaged over "fit on train, score on validation" and the reverse. The smallest model within 0.02 of the best is chosen.
5. **Refit** the chosen setup on train + validation, then score the **test** part once. The best setup without time is scored next to it.
6. **Agent** (Parts 2 to 4) with the chosen detector, on cases from the test part.

## Known limits, stated in advance
- Only one unused brute-force recording exists (SSH, hydra), so the test says nothing new about FTP.
- `scan_udp` is the only UDP scan. It is in the test part as an attack type the model has never seen.
- All recordings come from one testbed. The test part contains distributed floods; behind the address translation they may look like one client.
- Feature ideas are influenced by the pilot results on the train and validation parts.

## Changes after writing
1. **Details fixed after exploring the training part, before any model was scored.** Five features that nearly repeat another one (Spearman above 0.95) are dropped; `c_bytes` is kept because scans and floods differ in packet size. For speed, at most 20,000 flows per class and recording are used for fitting with weights and for validation scores; recordings are weighted equally, so this does not favour any of them. Equal class sizes are averaged over 3 random draws.
2. **Data fix, before any selection score was seen.** 142 flows of `syn_nping` had a duration of about -1 microsecond, from packets stored slightly out of order. They are set to 0, and the model selection was restarted.
3. **Choice made on validation, and what the test will score (before any test file was converted).**
   - `time`: flow + port + time, Decision Tree, depth 6, at least 5 flows per leaf, class weights (validation mean 0.875; best of all 0.881).
   - `notime`: flow + port, gradient boosting, 7 leaves, rate 0.05, equal class sizes (validation mean 0.760), the best setup without time.
   - `notime_tree`, added: flow + port with the same tree settings as `time`. `notime` differs in model and balancing too, so only this one isolates the effect of time. The agent comparison uses `time` and `notime_tree`.
   - **Main question:** is macro F1 of `time` higher than `notime` on the test part? Intervals: 1,000 bootstrap samples of 30-second blocks within recordings, paired.
4. **Agent stage, fixed before the test part was scored.** The agent of the main project (qwen3:14b, same harness, tools, budgets and knowledge) runs with `time` and with `notime_tree` on the same test cases: 3 flows from each attack recording and 1 benign flow from each recording (seed 2026; fewer if a recording has too few). Only the prompt sentences about the data and the detector's known weaknesses change, and those weaknesses come from validation. Main comparison: correct decisions, paired, exact McNemar test; an undecided case counts as wrong. A third run uses `time` without the closing summary (the "lean" setting) to compare energy. Flows of one flood are nearly identical, so results per recording are shown as well.
5. **Found when checking labels, before scoring.** `ddos_icmp_hping3` contains no ICMP echo packets, so it adds only benign traffic and the test part has no ICMP flood. `benign_2` has 2 flows at the edge and falls under the 5-flow minimum.
6. **Prompts frozen.** The agent ran on 21 train and validation cases (`dev_time`, 21 of 21 valid). No prompt was changed afterwards. The detectors had been scored on the test part by then, but the prompts had been written before that.
7. **Label error found after the test and the agent runs.** Reading the agent's wrong decisions showed that one "TCP ACK flood" case (`rec-08deb6`) is an ordinary ping: 4 packets each way, 32-byte payload, about one per second. The label rule had called all traffic to the target in a DoS recording an attack. Nine ICMP flows in non-ICMP DoS recordings are affected: 6 in validation (`syn_hping3` 4, `ack_hping3` 2) and 3 in the test part (`ddos_ack_nping` 2 of its 14 attack flows, `ddos_slowloris` 1). The planned results are kept. A check scored the detectors again without these flows, with the saved models and with refitted ones (`part1_intrusion_detection/results/first_test/label_check_scores.csv`; its script was replaced by change 9). The agent comparison was also repeated without that case (the rows marked `corrected` in `part4_evaluation/results/first_fit/comparison.csv`; `compare.py` was rewritten for the runs of change 10). No conclusion changes. The selection on validation was not repeated. A few similar pings in the port scan recordings were left as they are, because scanners also send pings.
8. **Files moved, no results changed.** This study became the main work, and the earlier version moved to `archive/`. Afterwards all 111 saved agent runs replayed identically, and the detector scores and agent metrics were reproduced.
9. **Second fit and second test scoring, written before it was run (16 December 2026).** The exercise asks that preprocessing and benign reference statistics use training data only. The first fit used training + validation.
   - **What changes:** the three setups are fitted on the 11 usable training recordings only, and so is the benign reference. The nine mislabelled pings of change 7 are left out everywhere. Features, models, settings and class balancing stay as chosen on validation.
   - **What is reported:** this second scoring is the main result, whether it is better or worse. The first one is kept in `part1_intrusion_detection/results/first_test/`. The test part is therefore no longer untouched, and this must be stated wherever the result is used.
   - **Question with an expectation:** after the first test, the missing gain from history was explained by hping3 floods in the training data. In this fit hping3 is not in the training data. If the explanation is right, `time` should now beat `notime` and `notime_tree`. Because the first result is known, this is a check of an idea and not a new confirmation.
   - **Added measures:** accuracy, precision and recall, with recordings weighted equally and also counted per flow.
   - **Selection check:** the model selection is repeated without the pings, only to see whether the same setups are chosen.
   - **Outcome:** test macro F1 is 0.807 (`time`), 0.850 (`notime`) and 0.758 (`notime_tree`). The expectation was not confirmed: the intervals of both differences include zero. The repeated selection chose the same two setups (validation means 0.873 and 0.760, before 0.875 and 0.760; `results/selection_check.csv`).
10. **Agent runs with the second fit, written before they were started (16 December 2026).** The first agent runs used the first fit and are kept in `part4_evaluation/results/first_fit/`.
    - **Three changes:** (a) the agent uses the detector and benign reference fitted on training data only; (b) the mislabelled ping `rec-08deb6` is replaced by another attack flow of `ddos_ack_nping`, drawn at random (seed 2026), and the other 29 cases stay; (c) one prompt sentence about the training data is corrected, because SYN and ACK floods in the training part target port 123 only, not 80 and 123. Nothing learned from the test part was added to the prompt, not even the missed UDP scan.
    - **Runs on the 30 cases, in this order:** `time_r1`, `lean_r1`, `lean_r2`, `time_r2`, `notime_r1`. The order is mirrored so that a slow drift of the computer does not favour one setting.
    - **Comparisons:** lean against normal (main), and with against without history. Correct decisions and validity are tested on the first run of each setting (paired, exact McNemar). Energy and time use the mean of the two runs per case, with a bootstrap over cases. Results of every run are shown, and the difference between two runs of one setting is the run-to-run variation.
    - **Tool failure (diagnostic, kept apart):** the first two cases of each class in `cases.txt` (8 cases) run once with `explain_prediction` failing and once with `retrieve_knowledge` failing.
    - **Not changed after seeing results:** detector, settings, prompts and cases.
    - **Outcome:** lean uses 14.0% less energy (95% interval 7.5% to 19.9%), and valid investigations fall from 28 to 17 (p = 0.003). Correct decisions: 22 normal, 24 lean (p = 0.50), 20 without history (p = 0.75). Both runs of a setting gave identical reports (temperature 0, fixed seed, same order), so the repeats measure only the variation of the energy measurement. All 16 tool-failure runs ended as `insufficient_evidence`.
