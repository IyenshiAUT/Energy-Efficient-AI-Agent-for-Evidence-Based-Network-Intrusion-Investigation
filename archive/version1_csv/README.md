# Version 1: the agent on the dataset's ready-made CSV

> **Archived.** The current work is in the [main folder](../../README.md). It is kept because it shows how the project came about. Its results are no longer changed.

Version 1 built the whole pipeline on `Network_Dataset.csv`, the flow table that ships with NetsLab-5GORAN-IDD: a detector, an agent that investigates one flow with four tools, a trace with evidence IDs and a validator, and an evaluation of quality and energy.

## What it found

- **Detector:** a decision tree reached test macro F1 **0.979**. Most of the gain came from removing background traffic that had been labelled as attack only because it was captured during an attack ([part1_intrusion_detection](part1_intrusion_detection/README.md)).
- **Agent:** 29 of 37 held-out cases correct, against 30 for the detector alone. It corrected none of the detector's errors ([part4_evaluation](part4_evaluation/README.md)).
- **Justifications:** numeric claims based on tool results were almost always supported. Claims citing retrieved knowledge were much weaker ([audit](part4_evaluation/audit/README.md)).
- **Efficiency:** dropping the closing summary saved 22.5% energy at similar accuracy, but valid runs fell from 35 to 25 of 37.

## Why it was replaced

- **No timestamps.** The CSV has no time column, so the detector cannot use what a client did just before a flow, and the split cannot follow time.
- **Leakage.** The testbed recorded each connection at several points under different source addresses, so copies of one connection can be in both training and test. The 0.979 is therefore optimistic.

Version 2 rebuilds flows from the original packet captures, with start times and one copy per connection, and splits by recording. Scores of the two versions cannot be compared directly.

## Folders

| Folder | Contents |
|---|---|
| [data/](data/README.md) | Dataset version, class selection and data-quality notes |
| [part1_intrusion_detection/](part1_intrusion_detection/README.md) | Data preparation and detector notebooks |
| [part2_agent/](part2_agent/README.md) | Agent harness, the four tools, prompts and knowledge corpus |
| [part3_justifications/](part3_justifications/README.md) | Trace, evidence IDs, validator, replay and a sample incident |
| [part4_evaluation/](part4_evaluation/README.md) | 37 test cases, audit, tool-failure diagnostic and energy comparison |

Run all commands from `archive/version1_csv`. Each folder's README lists its commands.
