# Temporal experiment: does recent activity help on unseen recordings?

**Archived.** The main study is in the [main folder](../../README.md), with separate training, validation and test recordings. Its test did not confirm the gain reported below.

This page describes the pilot that came before it. The pilot had no separate validation part, so its numbers are not the final result. Its agent runs were stopped when the main study replaced it, so `part2_agent/` and `part4_evaluation/` in this folder are incomplete.

## Pilot

A separate experiment beside Parts 1–4. It does not change the submitted detector or agent. The rules were written before any test result: see [PROTOCOL.md](PROTOCOL.md).

## Why
- The detector in Part 1 classifies single flows. The CSV has no timestamps, so it cannot see that a client opened 1,400 connections in 10 seconds.
- The testbed recorded each connection at several points, under different source addresses. The Part 1 split can place copies of one connection in both training and test.

Here, flows are rebuilt from the original packet captures with their start times, one copy of each connection is kept, and training and test use different recordings (and different attack tools where the dataset allows it).

## Results
Macro F1 of the Decision Tree (Part 1 settings, no tuning). Every recording counts equally within its class.

| Features | Train A, test B (primary) | Train B, test A |
|---|---|---|
| Single flow | 0.501 | 0.587 |
| Single flow + port | 0.717 | 0.795 |
| Single flow + time, as planned | 0.896 | 0.822 |
| **Single flow + time, without `prev_servers`** | **0.641** | **0.725** |

**1. Time helps, but less than the planned test suggests.** The planned gain is +0.395 (95% interval 0.350 to 0.442). Most of it depends on one feature, `prev_servers` (how many servers the client contacted). Attack traffic leaves this testbed as 192.168.0.1 and internet traffic as 172.18.139.27, so that feature can reveal the network path instead of behaviour. Adding it alone to the flow features already gives +0.320. Without it, the gain from time is **+0.140 (0.135 to 0.146)**, and +0.138 with the sides swapped. This is the number to rely on. The check was added after the planned results were seen.

**2. The remaining gain is in floods and scans.** Without `prev_servers`, F1 for DoS rises from 0.350 to 0.773 and for probe from 0.887 to 0.990. Brute force does not improve (0.203 and 0.202).

**3. A random split is far too optimistic.** On the same side-B flows, the port-based tree scores 0.997 after a random split and 0.713 when it was trained on other recordings. The gap includes the fair benefit of having seen the same tool, not only leakage.

**4. The port adds almost nothing once time is included** in the primary test (+0.004), and +0.044 with the sides swapped.

## Limits
- One testbed and about ten recordings per side. The intervals cover variation within these recordings, not other networks or tools.
- Attack and normal traffic go to different destinations, so other features may also carry some path information.
- With all time features, the tree still misses the UDP flood in the test side (9 flows) and finds 63% of Slowloris flows.
- Scores are not comparable with the Part 1 result (0.979): flows, features and weighting differ.

## Run
Run from `archive/pilot`; captures and flows are read from the main `data/` folder. Needs tshark (the path is at the top of `02_make_flows.py`) and about 28 GB for the captures.
```
python src/01_download.py           # captures from Kaggle, with size and SHA-256 in data/manifest.json
python src/02_make_flows.py A B     # packets to flows
python src/03_experiment.py         # planned experiment
python src/04_shortcut_check.py     # check added afterwards
```
