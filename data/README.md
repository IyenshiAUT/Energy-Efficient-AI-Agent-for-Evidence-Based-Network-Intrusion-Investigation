# Data

**Source:** [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) v4, original packet captures (`.pcap`). 33 recordings, about 56 GB (52.5 GiB).

| Path | Contents | In git |
|---|---|---|
| [manifest.json](manifest.json) | Path, size and SHA-256 of every capture | Yes |
| `raw/` | The captures | No: `part1_intrusion_detection/download.py` |
| `flows/` | One file of flows per recording | No: `part1_intrusion_detection/make_flows.py` |
| `features/` | Cached features | No: created on first use |
| `predictions/` | Prediction and class scores of every test flow | No: `part1_intrusion_detection/final_test.py` |

The recordings and their split are listed in [recordings.csv](../part1_intrusion_detection/recordings.csv). Figures for the report are in [part1_intrusion_detection/results/figures/](../part1_intrusion_detection/results/figures/).
