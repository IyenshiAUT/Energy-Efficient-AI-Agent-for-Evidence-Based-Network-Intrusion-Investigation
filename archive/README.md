# Archive: earlier work

The current work is in the main folders. These two folders are kept because they explain how it came about, and their results are not changed any more.

| Folder | What it is | Why it was replaced |
|---|---|---|
| [version1_csv/](version1_csv/README.md) | All four parts on the dataset's ready-made CSV. Test macro F1 0.979; agent 29 of 37 correct | No timestamps, and copies of one connection can be in both training and test |
| [pilot/](pilot/README.md) | First experiment on the packet captures | No separate validation part; most of its planned gain came from one feature that reveals the network path |

Version 1 is complete and runs from its own folder: `cd archive/version1_csv`, then use the commands in its READMEs. The pilot reads the captures and flows in the main [data/](../data/) folder; its agent runs were stopped and are incomplete.

Scores of the three studies cannot be compared directly, because flows, features, splits and weighting differ.
