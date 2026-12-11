# Data: NetsLab-5GORAN-IDD

## Source

| | |
|---|---|
| Dataset | [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) |
| Kaggle version | **4** (last updated 2025-08-13) |
| Licence | CC BY 4.0 |
| Paper to cite | Civciss, A., Ravihansa, V., Abed Zadeh, F., Sandeepa, C. & Liyanage, M. (2025). *Silent Signals, Loud Threats: Using dApps for Radio Signal Intelligence-based Intrusion Detection in 5G O-RAN.* IEEE GLOBECOM 2025. |
| Testbed | OpenAirInterface 5G O-RAN: 1 O-CU, 2 O-DU, 1 O-RU, 2 physical UEs |

## Selected file

The full dataset is about 146 GB of raw pcaps and radio telemetry. Only the network-layer summary file is used:

| File | Size | SHA-256 |
|---|---:|---|
| `Network_Dataset.csv` | 227,184,406 B | `656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9` |

It contains flow records extracted with Zeek from O-CU captures (`conn.log`, `http.log`, `files.log`). There are 1,723,817 flows with 26 columns covering all six categories.

## Selected classes

| Category | Flows | Share of subset | Attack types (tools) |
|---|---:|---:|---|
| benign | 170,865 | 16.8% | YouTube, downloads, browsing, updates, iPerf3 |
| dos | 632,507 | 62.3% | SYN 332,364 · UDP 165,163 · Slowloris 76,238 · TCP-ACK 45,220 · ICMP 13,522 (hping3, nping, Slowloris.py) |
| probe | 183,293 | 18.1% | TCP port scan 100,000 · OS fingerprinting 62,957 · UDP port scan 20,336 (Nmap, Masscan, Xprobe2) |
| bruteforce | 28,566 | 2.8% | SSH 14,902 · FTP 13,664 (Hydra, Medusa) |
| **total** | **1,015,231** | | |

**Why these three attacks:** they represent three distinct mechanisms: resource exhaustion (DoS), reconnaissance (Probe, MITRE ATT&CK T1046) and credential access (BruteForce, T1110). That separation makes the agent's security interpretation clearer.

- **DDoS was not selected.** It uses the same flood types as DoS, launched from several UEs at once. A single flow record cannot show that coordination, so DoS and DDoS would be close to indistinguishable at flow level.
- **Web was not selected.** Most of it (254,314 of 288,304 flows) is HTTP flood, which overlaps with DoS. The genuine web attacks (SQL injection 1,763 and XSS 3,661) are too small to form a reliable class.

No sampling has been applied yet. The subset keeps every row of the four categories.

## Columns

| Role | Columns |
|---|---|
| Label (never a feature, never shown to the agent) | `attack_category`, `attack_type`, `traffic_type` (binary: 0 = benign, 1 = attack) |
| Identifier (excluded from features) | `uid`, `src_ip`, `dst_ip`, `src_port` |
| Candidate features (19) | `dst_port`, `proto`, `service`, `duration`, `src_bytes`, `dst_bytes`, `conn_state`, `missed_bytes`, `history`, `src_pkts`, `src_ip_bytes`, `dst_pkts`, `dst_ip_bytes`, `ip_proto`, `http_trans_depth`, `files_total_bytes`, `is_GET_mthd`, `http_status_error`, `is_file_transfered` |

## Data-quality notes for preprocessing

- **No NaN values**, but Zeek writes `-` for unknown values. In the full file `service` is `-` in 1,162,112 rows ("no service detected"; treat it as its own category) and `history` is `-` in 4,390 rows.
- **Duplicates:** 205,285 rows in the subset are exact duplicates once `uid` is ignored. Most are in DoS and benign. Remove duplicates, or group them, before splitting, so identical rows can't land in both train and test.
- **Label noise:** labels come from the capture a flow belongs to, not from each flow's content. Attack captures also contain background traffic. For example, only about 9,000 of the 28,566 BruteForce flows are FTP or SSH; the rest are DNS, SSL and similar. Expect some unavoidable confusion with benign traffic, and mention it in the report.
- **Host leakage:** the same IP addresses (for example `172.31.0.134`, `172.16.0.2`) appear in several categories with category-specific frequencies. IPs are therefore excluded from features so the model can't learn host identity.
- **No time or session information:** the file has no timestamp and no capture or session ID. `Network_Dataset.db` (SQLite, 211 MB) was checked on 2026-12-11 and is an exact copy of the CSV, row order included. Attack rows are shuffled (most label runs are 1 row long), so row order can't stand in for sessions either. A time-based or session-based split is therefore not possible from the published flow files. Remove duplicates before a stratified random split, and report this limitation.
- **Imbalance:** DoS is 22 times larger than BruteForce. Use class weights or resampling on the training split only.

## Reproduce

Download `Network_Dataset.csv` from Kaggle into `data/raw/`, then run [part1_intrusion_detection/01_data_preparation.ipynb](../part1_intrusion_detection/01_data_preparation.ipynb) from top to bottom. It selects the classes, removes duplicates and unused columns, runs the analysis, and saves the cleaned data and the figures.

| Output | Contents | In git |
|---|---|---|
| `data/raw/Network_Dataset.csv` | Original file from Kaggle | No (over 100 MB) |
| `data/processed/cleaned_dataset.csv` | The four classes, de-duplicated (809,946 flows), model features + `attack_category` + `attack_type` | No |
| `data/stats/*.csv` | Duplicates per class, feature relevance (effect size and mutual information), correlated pairs | Yes |
| `data/stats/figures/*.png` | Charts for the report | Yes |

Requirements: Python 3.10+, `pandas`, `matplotlib`, `seaborn`, `ipykernel`. Install `truststore` if you're behind antivirus HTTPS scanning such as Avast Web Shield; it lets Python use the Windows certificate store.
