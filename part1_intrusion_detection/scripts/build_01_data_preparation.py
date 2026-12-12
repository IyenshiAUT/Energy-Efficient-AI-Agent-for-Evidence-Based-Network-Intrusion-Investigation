"""Build part1_intrusion_detection/01_data_preparation.ipynb (cells only, no outputs).

Run:  python scripts/build_01_data_preparation.py  then  cd part1_intrusion_detection && python scripts/run_notebook.py 01_data_preparation.ipynb
"""
import os
import nbformat as nbf

cells = []
def md(s): cells.append(nbf.v4.new_markdown_cell(s.strip()))
def code(s): cells.append(nbf.v4.new_code_cell(s.strip("\n")))

# ---------------------------------------------------------------------------
md("""
# 01 · Data Preparation and Exploratory Data Analysis

**Part 1.1 of the exercise.** This notebook selects the classes, checks data quality, explores how each class behaves, and saves a cleaned dataset for training the intrusion detector.

| Item | Details |
|---|---|
| Dataset | [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd), Kaggle version 4 (2025-08-13), CC BY 4.0 |
| File | `Network_Dataset.csv`: Zeek flow records, 1,723,817 flows, 26 columns (SHA-256 `656ff0fe…20f9`) |
| Location | `data/raw/Network_Dataset.csv` |
| Classes used | benign, dos, probe, bruteforce |

#### Hypotheses
These expectations guide the analysis and are revisited in the findings (Section 19).

| ID | Hypothesis |
|---|---|
| H1 | DoS flows are short, one-sided and carry almost no payload |
| H2 | Probe flows are tiny, unanswered connections spread over many destination ports |
| H3 | BruteForce is the hardest class, because it looks like normal client–server traffic |
| H4 | Duplicates and capture-level labels would inflate accuracy if not handled before splitting |

> **Scope:** this notebook sees the whole subset, so it is used only for structural decisions (class choice, columns, de-duplication). Anything learned from data values, such as scalers or reference statistics, is fitted on the training split in the next notebook.
""")

code("""
# Core libraries
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import os
import json
import hashlib
import warnings

# Statistics and machine-learning utilities
from scipy.stats import kruskal, chi2_contingency
from sklearn.feature_selection import mutual_info_classif
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.manifold import TSNE
from sklearn.neighbors import NearestNeighbors
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

# Hide a harmless OpenMP notice printed by scikit-learn on Windows
warnings.filterwarnings("ignore", category=RuntimeWarning, module="threadpoolctl")

# Output folders for the cleaned data, tables and figures
os.makedirs("../data/processed", exist_ok=True)
os.makedirs("../data/stats/figures", exist_ok=True)
FIG = "../data/stats/figures/"

# Selected classes (also the display order) and a fixed seed for reproducibility
classes = ["benign", "dos", "probe", "bruteforce"]
SEED = 42
""")

# ---------------------------------------------------------------------------
md("""
## 1. Load the data
""")

code("""
# Verify the file is the documented version (SHA-256 checksum from Kaggle version 4)
RAW = "../data/raw/Network_Dataset.csv"
EXPECTED_SHA256 = "656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9"

sha = hashlib.sha256()
with open(RAW, "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
        sha.update(block)
assert sha.hexdigest() == EXPECTED_SHA256, "File differs from the documented dataset version"
print("Checksum OK")
""")

code("""
# Load the full flow file (about 1.7 million rows)
df = pd.read_csv(RAW, low_memory=False)
df.shape
""")

code("""
# Preview the first rows
df.head()
""")

# ---------------------------------------------------------------------------
md("""
## 2. Columns

The features were extracted with Zeek (`conn.log`, `http.log`, `files.log`). Each row is one network flow (connection).

| Group | Columns | Meaning |
|---|---|---|
| Identifiers | `uid`, `src_ip`, `src_port`, `dst_ip` | Connection ID and hosts; **not used** for training |
| Connection | `dst_port`, `proto`, `ip_proto`, `service`, `duration`, `conn_state`, `history` | Target service, protocol, connection outcome (S0 = no reply, SF = normal close, REJ = rejected) and TCP flag history |
| Volume | `src_bytes`, `dst_bytes`, `src_pkts`, `dst_pkts`, `src_ip_bytes`, `dst_ip_bytes`, `missed_bytes` | Bytes and packets in each direction (`src` = client, `dst` = server) |
| HTTP / files | `http_trans_depth`, `is_GET_mthd`, `http_status_error`, `files_total_bytes`, `is_file_transfered` | Application-level information |
| Labels | `attack_category`, `attack_type`, `traffic_type` | Class, attack sub-type, and 0/1 attack flag |
""")

code("""
# Data type and number of distinct values for each column
pd.DataFrame({"dtype": df.dtypes.astype(str), "unique": df.nunique()})
""")

# ---------------------------------------------------------------------------
md("""
## 3. All categories

Before selecting classes, look at every category and sub-type in the file.
""")

code("""
# 1. FLOWS PER CATEGORY
counts_all = df["attack_category"].value_counts()

plt.figure(figsize=(8,4))
counts_all.plot(kind="bar")
plt.title("Flows per Category (all data)")
plt.ylabel("Count")
plt.xticks(rotation=0)
plt.savefig(FIG + "01_all_categories.png", bbox_inches="tight")
plt.show()

counts_all
""")

code("""
# 2. SUB-TYPES INSIDE EACH CATEGORY
df.groupby("attack_category")["attack_type"].value_counts().to_frame("flows")
""")

md("""
**Observation:** the file is dominated by DoS (632,507) and DDoS (420,282) flows. BruteForce is the smallest category (28,566). DoS and DDoS contain the same sub-types (SYN, UDP, TCP-ACK, ICMP flood and Slowloris).
""")

# ---------------------------------------------------------------------------
md("""
## 4. Class selection

Selected classes: **benign, dos, probe, bruteforce.** Each attack class works differently, so each leaves different evidence in the flows and maps to a different MITRE ATT&CK technique.

| Class | Mechanism | Tools used in the testbed | MITRE ATT&CK |
|---|---|---|---|
| DoS | Flooding a target to exhaust its resources | hping3, nping, Slowloris.py | T1498 / T1499 |
| Probe | Port scanning and OS fingerprinting | Nmap, Masscan, Xprobe2 | T1046 |
| BruteForce | Password guessing on SSH and FTP | Hydra, Medusa | T1110 |

Excluded classes:
- **DDoS:** uses the same floods as DoS, launched from several hosts. A single flow cannot show that several hosts are involved, so DoS and DDoS flows look the same.
- **Web:** 88% is HTTP flood (another DoS). SQL injection (1,763 flows) and XSS (3,661 flows) are too small to learn from.
""")

code("""
# Keep only the four selected classes
sub = df[df["attack_category"].isin(classes)].copy()

# Ordered categorical, so tables and plots always follow the same class order
sub["attack_category"] = pd.Categorical(sub["attack_category"], categories=classes, ordered=True)

counts = sub["attack_category"].value_counts()
print("Flows kept:", len(sub))
print("Imbalance ratio (largest / smallest class):", round(counts.max() / counts.min(), 1))
counts
""")

code("""
# Split the columns by role
labels = ["attack_category", "attack_type", "traffic_type"]   # targets: never used as inputs
identifiers = ["uid", "src_ip", "dst_ip", "src_port"]          # identify hosts, not behaviour

features = [c for c in sub.columns if c not in labels + identifiers]
numeric = [c for c in features if pd.api.types.is_numeric_dtype(sub[c])]
categorical = [c for c in features if c not in numeric]

print("Numeric:", numeric)
print("Categorical:", categorical)
""")

# ---------------------------------------------------------------------------
md("""
## 5. Data quality

#### 5.1 Missing values
Zeek does not leave empty cells; it writes `-` when a value is unknown. Both cases are checked.
""")

code("""
# Empty (NaN) cells
print("NaN values:", sub.isna().sum().sum())

# '-' placeholders in the text columns
(sub[categorical] == "-").sum()
""")

code("""
# Share of flows with no recognised application protocol, per class
(sub["service"] == "-").groupby(sub["attack_category"], observed=True).mean().round(3)
""")

md("""
**Observation:** there are no NaN values. `service = '-'` means that no application protocol was recognised. This happens in 98% of Probe and 88% of DoS flows but only 11% of benign flows, because scans and floods rarely complete a connection. It is therefore **information, not missing data**, and is kept as its own category.

#### 5.2 Validity checks
Logical rules that every flow should satisfy.
""")

code("""
# Each line counts the flows that break one rule
print("Negative values:          ", (sub[numeric] < 0).any(axis=1).sum())
print("src_ip_bytes < src_bytes: ", (sub["src_ip_bytes"] < sub["src_bytes"]).sum())   # IP bytes include payload, so should be larger
print("dst_ip_bytes < dst_bytes: ", (sub["dst_ip_bytes"] < sub["dst_bytes"]).sum())
print("0 packets but bytes > 0:  ", ((sub["src_pkts"] == 0) & (sub["src_bytes"] > 0)).sum())
print("missed_bytes > 0:         ", (sub["missed_bytes"] > 0).sum())
""")

md("""
**Observation:** no negative values and no packet/byte contradictions. About 0.2% of flows report more payload bytes than IP bytes. Zeek estimates payload from TCP sequence numbers, so flows that were cut off can show this. They are genuine measurements, so they are kept and noted as a limitation.

#### 5.3 Redundant and near-constant columns
""")

code("""
# Compare the two protocol columns
pd.crosstab(sub["proto"], sub["ip_proto"])
""")

code("""
# Share of the most common value in each feature (close to 1 = almost constant)
top_share = sub[features].apply(lambda c: c.value_counts(normalize=True).iloc[0])
top_share.sort_values(ascending=False).head(6).round(4)
""")

md("""
**Observation:**
- `proto` and `ip_proto` carry the same information (tcp = 6, udp = 17, icmp = 1 or 58), so only `ip_proto` is kept.
- `missed_bytes` (99.999% zero) and `http_status_error` (99.8% zero) are almost constant and will be dropped.
""")

# ---------------------------------------------------------------------------
md("""
## 6. Duplicates and label problems (H4)

#### 6.1 Exact duplicates
If identical flows are left in, copies of the same row end up in both the training and the test set, and the test score partly measures memorisation rather than detection.
""")

code("""
# Duplicate = identical in every column except the unique connection ID
dup = sub.drop(columns="uid").duplicated()

dups = pd.DataFrame({"flows": counts,
                     "duplicates": sub[dup]["attack_category"].value_counts()})
dups["dup_share"] = (dups["duplicates"] / dups["flows"]).round(3)
dups["unique_flows"] = dups["flows"] - dups["duplicates"]
dups
""")

code("""
# Keep one copy of each flow
uniq = sub[~dup].reset_index(drop=True)
u_counts = uniq["attack_category"].value_counts()

print("Unique flows:", len(uniq))
print("Imbalance ratio after de-duplication:", round(u_counts.max() / u_counts.min(), 1))

# 3. CLASS SIZES BEFORE AND AFTER DE-DUPLICATION
dups[["flows", "unique_flows"]].plot(kind="bar", figsize=(8,4))
plt.title("Flows per Class: Before and After Removing Duplicates")
plt.ylabel("Count")
plt.xticks(rotation=0)
plt.savefig(FIG + "02_dedup_class_sizes.png", bbox_inches="tight")
plt.show()
""")

md("""
**Observation:** 205,285 flows are exact duplicates. Almost half of the benign flows (48.9%) and 19.2% of DoS flows are copies, while Probe and BruteForce have almost none. After de-duplication 809,946 flows remain and the imbalance ratio is 18:1.

#### 6.2 Same features, different label
If two flows have identical feature values but different classes, no model can classify both correctly. This sets a lower limit on the achievable error.
""")

code("""
# For every group of identical feature vectors, count how many different classes it has
n_labels = uniq.groupby(features, observed=True)["attack_category"].transform("nunique")
conflict = uniq[n_labels > 1]

print("Conflicting flows:", len(conflict), f"({len(conflict) / len(uniq):.2%})")

# Share of each class affected
(conflict["attack_category"].value_counts() / u_counts).round(3).to_frame("share_of_class")
""")

md("""
**Observation:** 4.78% of unique flows share their exact features with another class. BruteForce is the most affected (20.8% of its flows), followed by benign (11.5%).

#### 6.3 Label noise in BruteForce
Labels come from the capture file, not from each individual flow. An attack capture also records the host's background traffic (DNS, TLS), and those flows receive the attack label too.
""")

code("""
# BruteForce attacks target SSH (port 22) and FTP (port 21)
bf = uniq[uniq["attack_category"] == "bruteforce"]
ssh_ftp = bf["service"].isin(["ssh", "ftp"]) | bf["dst_port"].isin([21, 22])

print(f"BruteForce flows to SSH/FTP: {ssh_ftp.mean():.1%}")

# What the remaining BruteForce flows are
bf[~ssh_ftp]["service"].value_counts().head()
""")

md("""
**Observation:** only 31.9% of BruteForce flows go to SSH or FTP. The rest is background traffic (unrecognised protocols, DNS and TLS) that was labelled as BruteForce because it was in the same capture. This explains the overlap with benign found in 6.2.

#### 6.4 Host leakage
""")

code("""
# Number of flows per source IP and class
ip_tab = pd.crosstab(uniq["src_ip"], uniq["attack_category"])
shared = (ip_tab > 0).sum(axis=1)

print(shared.gt(1).sum(), "of", len(shared), "source IPs appear in more than one class")

# The eight busiest source IPs
ip_tab.loc[ip_tab.sum(axis=1).sort_values(ascending=False).head(8).index]
""")

md("""
**Observation:** 65 of 281 source IPs appear in more than one class, including `127.0.0.1` in all four. The same hosts act as normal users and as attackers. A model given IP addresses would learn *which host* rather than *what behaviour*, so `src_ip`, `dst_ip`, `src_port` and `uid` are not used as features.

#### 6.5 Background flows in attack captures
Section 6.3 showed that capture-level labels also mark background traffic as attack. This can be checked for every class. In the testbed all attacks target the **O-Cloud edge server (192.168.0.10)** ([dataset page](https://netslab.ucd.ie/netslab-5g-oran-idd/)). A flow that never involves this server cannot be part of the attack, even if it was recorded during an attack.
""")

code("""
# The documented attack target in the testbed
TARGET_IP = "192.168.0.10"
uniq["involves_target"] = (uniq["src_ip"] == TARGET_IP) | (uniq["dst_ip"] == TARGET_IP)

# How many flows of each class involve the attack target
target_tab = pd.crosstab(uniq["attack_category"], uniq["involves_target"])
target_tab.columns = ["not_target", "target"]
target_tab["not_target_share"] = (target_tab["not_target"] / target_tab.sum(axis=1)).round(3)
target_tab
""")

code("""
# What the attack-labelled flows that never touch the target are (most common services)
background = uniq[(uniq["attack_category"] != "benign") & ~uniq["involves_target"]]
background.groupby("attack_category", observed=True)["service"].value_counts().groupby(level=0).head(4).to_frame("flows")
""")

md("""
**Observation:**
- Almost no benign flow involves the target (46 of 87,365), which matches the dataset description: the attacks were aimed at the O-Cloud edge server.
- Every attack class contains flows that never touch the target: 17.2% of DoS (88,012), 15.0% of Probe (27,472) and **64.4% of BruteForce (18,279)**.
- These flows are ordinary background traffic captured during the attack recordings: unrecognised protocols (`-`), DNS and TLS. For BruteForce they are exactly the non-SSH/FTP flows found in Section 6.3.
- Keeping them would teach the model that normal DNS or TLS traffic is an attack, and it is the main reason BruteForce overlapped with benign.
""")

code("""
# Remove the background flows from the attack classes; benign flows are all kept
before = uniq["attack_category"].value_counts()
uniq = uniq[(uniq["attack_category"] == "benign") | uniq["involves_target"]].drop(columns="involves_target").reset_index(drop=True)
after = uniq["attack_category"].value_counts()

label_cleaning = pd.DataFrame({"before": before, "after": after, "removed": before - after})
label_cleaning["removed_share"] = (label_cleaning["removed"] / label_cleaning["before"]).round(3)
print("Flows after cleaning:", len(uniq))
label_cleaning
""")

md("""
**Decision:** attack-labelled flows that never involve the attack target are removed as background traffic. Benign flows are kept unchanged. The IP addresses are used **only to correct the labels**; they are still not model features (Section 6.4), so the detector must recognise attacks from behaviour.

**From here on, the analysis uses the de-duplicated and cleaned data (`uniq`).**
""")

# ---------------------------------------------------------------------------
md("""
## 7. Numeric features

How each numeric feature is distributed, and how its values differ between classes.
""")

code("""
# Separate continuous features from 0/1 flags
cont = [c for c in numeric if uniq[c].nunique() > 2]
binary = [c for c in numeric if uniq[c].nunique() <= 2]

# Summary statistics plus share of zeros and skewness
desc = uniq[cont].describe(percentiles=[.5, .99]).T
desc["zero_share"] = (uniq[cont] == 0).mean()
desc["skew"] = uniq[cont].skew()
desc.round(2)
""")

md("""
**Observation:** the volume features are mostly zero and very right-skewed: the maximum is several orders of magnitude above the 99th percentile. Tree-based models handle this without transformation. Outliers are **not** clipped, because extreme volume is exactly what floods produce.
""")

code("""
# 4. BOX PLOTS (KEY FEATURES)
# Balanced sample of 10,000 unique flows per class, so every class is equally visible
sample = uniq.groupby("attack_category", observed=True).sample(n=10000, random_state=SEED)

key_features = ["duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "dst_port"]

fig, axes = plt.subplots(2, 3, figsize=(15, 7))
for ax, feature in zip(axes.flat, key_features):
    sns.boxplot(x="attack_category", y=feature, data=sample, order=classes, showfliers=False, ax=ax)
    ax.set_yscale("symlog")      # log scale that can also show zero
    ax.set_ylim(bottom=0)
    ax.set_title(feature)
    ax.set_xlabel("")
plt.suptitle("Feature Distribution per Class (log scale, outliers hidden)")
plt.tight_layout()
plt.savefig(FIG + "03_numeric_boxplots.png", bbox_inches="tight")
plt.show()
""")

code("""
# Median and 90th percentile of each feature per class
med = uniq.groupby("attack_category", observed=True)[cont].median().T.add_prefix("median_")
p90 = uniq.groupby("attack_category", observed=True)[cont].quantile(0.9).T.add_prefix("p90_")
med.join(p90).round(3)
""")

md("""
**Observation:**
- **Benign:** long, two-way connections (median 33 packets sent, 3,443 bytes received, 16.5 s).
- **DoS:** short and one-sided: median 4 packets, and both `src_bytes` and `dst_bytes` are 0, so the target almost never sends data back (supports H1).
- **Probe:** the smallest flows: about 2 packets, no payload, and a duration of 0 (supports H2).
- **BruteForce:** short login attempts against port 21 (FTP): median 14 packets, 25 bytes sent and 76 bytes received in 3.3 s. After cleaning it no longer looks like general benign traffic.
""")

code("""
# 5. YES/NO FEATURES: SHARE OF FLOWS WHERE THE VALUE IS 1
flags = uniq.groupby("attack_category", observed=True)[binary].mean()

flags.T.plot(kind="bar", figsize=(9,4))
plt.title("Yes/No Features per Class")
plt.ylabel("Share of flows")
plt.xticks(rotation=0)
plt.savefig(FIG + "04_binary_flags.png", bbox_inches="tight")
plt.show()

flags.round(3)
""")

md("""
**Observation:** HTTP GET requests and file transfers appear in about 42% of benign flows. Among the attacks only DoS has GET requests (15%, from Slowloris), and file transfers are almost absent. They are strong indicators of normal traffic.
""")

# ---------------------------------------------------------------------------
md("""
## 8. Categorical features
""")

code("""
# Number of distinct values and how much of the data the 10 most common values cover
pd.DataFrame({"unique": uniq[categorical].nunique(),
              "top10_coverage": [uniq[c].value_counts(normalize=True).head(10).sum() for c in categorical]}).round(3)
""")

code("""
# 6. SHARE OF EACH CLASS PER VALUE (top 6 values of each column)
for i, col in enumerate(["proto", "conn_state", "service", "history"]):
    top = uniq[col].value_counts().head(6).index
    table = pd.crosstab(uniq["attack_category"], uniq[col], normalize="index")[top]   # each row sums to 100%

    plt.figure(figsize=(8,3))
    sns.heatmap(table, annot=True, fmt=".0%", cmap="Blues", vmin=0, vmax=1, cbar=False)
    plt.title(f"{col} per Class")
    plt.ylabel("")
    plt.savefig(FIG + f"05{'abcd'[i]}_{col}.png", bbox_inches="tight")
    plt.show()
""")

md("""
**Observation:**
- **`conn_state`** separates the classes clearly. Benign (83%) and BruteForce (89%) connections mostly close normally (SF). DoS is mostly rejected (REJ 47%), unanswered (S0 32%) or reset by the server (RSTR 14%); Probe is almost all REJ (85%) or S0 (13%).
- **`service`**: Probe has no recognised protocol at all (`-`), DoS mostly none (85%, the rest HTTP). BruteForce is FTP (72%) and SSH (18%). Benign is mixed: HTTP 42%, DNS 25%, none 20%, TLS 11%.
- **`history`** has 1,568 distinct values with a long tail. For training, the most common values are kept (chosen on the training split) and the rest are grouped as `other`.
""")

# ---------------------------------------------------------------------------
md("""
## 9. Statistical tests: which features separate the classes? (H1–H3)

Each feature is tested for a difference between the four classes:
- **Numeric features:** Kruskal–Wallis test. It makes no assumption of normality. Effect size ε²: 0.01 small, 0.08 medium, 0.26 or more large.
- **Categorical and 0/1 features:** chi-square test. Effect size Cramér's V: 0.1 small, 0.3 medium, 0.5 or more large.

With about 800,000 rows almost every p-value is close to 0, so features are ranked by **effect size**, which measures how strong the difference is.
""")

code("""
rows = []

# Numeric features: Kruskal-Wallis H test, effect size epsilon^2 = H / (n - 1)
for c in cont:
    groups = [uniq.loc[uniq["attack_category"] == k, c] for k in classes]
    H, p = kruskal(*groups)
    rows.append([c, "Kruskal-Wallis", p, H / (len(uniq) - 1), "epsilon^2"])

# Categorical and 0/1 features: chi-square test, effect size Cramer's V
for c in categorical + binary:
    table = pd.crosstab(uniq[c], uniq["attack_category"])
    chi2, p, _, _ = chi2_contingency(table, correction=False)
    v = np.sqrt(chi2 / (table.values.sum() * (min(table.shape) - 1)))
    rows.append([c, "chi-square", p, v, "Cramer's V"])

tests = pd.DataFrame(rows, columns=["feature", "test", "p_value", "effect", "measure"])
tests = tests.sort_values("effect", ascending=False).reset_index(drop=True)
tests.round(4)
""")

md("""
**Observation:** the strongest features are `history` (V = 0.81), `dst_bytes` (ε² = 0.80), `service` (V = 0.68), `is_file_transfered` (V = 0.61) and `conn_state` (V = 0.58). How a connection ends and whether the server sends data back carry most of the signal. `missed_bytes` and `http_status_error` have almost no effect.
""")

# ---------------------------------------------------------------------------
md("""
## 10. Mutual information

Mutual information measures any relationship between a feature and the class, including non-linear ones (0 = no information). It is computed on the balanced sample, so that DoS, the largest class, does not dominate the result.
""")

code("""
# Encode text columns as integer codes, as required by mutual_info_classif
X = sample[features].copy()
for c in categorical:
    X[c] = X[c].astype("category").cat.codes

# Tell the estimator which features are discrete (categories and 0/1 flags)
discrete = [c in categorical or c in binary for c in features]
mi = mutual_info_classif(X, sample["attack_category"].astype(str), discrete_features=discrete, random_state=SEED)
mi = pd.Series(mi, index=features).sort_values()

# 7. MUTUAL INFORMATION
plt.figure(figsize=(7,6))
mi.plot(kind="barh")
plt.title("Mutual Information with the Class")
plt.xlabel("Mutual information")
plt.savefig(FIG + "06_mutual_information.png", bbox_inches="tight")
plt.show()
""")

code("""
# Combine both rankings in one table (saved for the report)
relevance = tests.set_index("feature")[["test", "effect", "measure"]].join(mi.rename("mutual_info"))
relevance.sort_values("mutual_info", ascending=False).round(3)
""")

md("""
**Observation:** mutual information ranks `src_ip_bytes` (1.17), `dst_port` (1.09), `history` (0.96), `dst_ip_bytes` (0.92) and `duration` (0.92) highest. It agrees with Section 9 that connection outcome and traffic volume are the most informative features. Mutual information tends to favour features with many values, such as `history` and `dst_port`, so their scores should be read with some caution.
""")

# ---------------------------------------------------------------------------
md("""
## 11. Correlation between numeric features

Strongly correlated features carry the same information. This matters for interpretation: SHAP splits the importance between correlated features.
""")

code("""
# Spearman correlation (rank-based, suitable for skewed data) on a 200,000-row sample
corr_cols = [c for c in numeric if uniq[c].nunique() > 1]
rho = uniq[corr_cols].sample(200000, random_state=SEED).corr(method="spearman")

# 8. CORRELATION HEATMAP
plt.figure(figsize=(10,8))
sns.heatmap(rho, cmap="coolwarm", vmin=-1, vmax=1, annot=True, fmt=".1f", annot_kws={"size": 7})
plt.title("Feature Correlation (Spearman)")
plt.savefig(FIG + "07_correlation.png", bbox_inches="tight")
plt.show()
""")

code("""
# List the strongly correlated pairs (|rho| >= 0.9), each pair once
pairs = rho.where(np.tril(np.ones(rho.shape), k=-1).astype(bool)).stack().reset_index()
pairs.columns = ["feature_a", "feature_b", "rho"]
pairs = pairs[pairs["rho"].abs() >= 0.9].sort_values("rho", ascending=False)
pairs.round(3)
""")

md("""
**Observation:** four pairs are almost identical: `is_file_transfered`/`files_total_bytes`, `dst_ip_bytes`/`dst_pkts`, `src_ip_bytes`/`src_pkts` and `is_GET_mthd`/`http_trans_depth`. They are all kept for the tree model, but their SHAP values should be read together.
""")

# ---------------------------------------------------------------------------
md("""
## 12. Destination ports (H2)
""")

code("""
# Port behaviour per class
ports = uniq.groupby("attack_category", observed=True)["dst_port"].agg(
    distinct_ports="nunique",                                     # how many different ports
    well_known_share=lambda s: (s < 1024).mean(),                 # share to standard service ports
    top_port=lambda s: s.mode()[0],                               # most common port
    top_port_share=lambda s: s.value_counts(normalize=True).iloc[0])
ports.round(3)
""")

code("""
# 9. DISTINCT DESTINATION PORTS
plt.figure(figsize=(8,4))
ports["distinct_ports"].plot(kind="bar", logy=True)
plt.title("Distinct Destination Ports per Class")
plt.ylabel("Count (log scale)")
plt.xticks(rotation=0)
plt.savefig(FIG + "08_ports.png", bbox_inches="tight")
plt.show()
""")

md("""
**Observation:** Probe reaches 48,157 different ports, against 65 for benign, 13 for DoS and 5 for BruteForce. Only 7.8% of its flows go to well-known ports, and the most common port takes just 0.9% of them. BruteForce is the opposite: 72% of its flows go to one port (21, FTP). This is the typical pattern of a port scan (supports H2).
""")

# ---------------------------------------------------------------------------
md("""
## 13. Do the classes form separate groups? PCA and t-SNE (H3)

These projections show whether the classes form separate regions when all features are considered together.
- **Input:** 1,500 unique flows per class; numeric features (log scale) plus one-hot `proto`, `service` and `conn_state`, standardised.
- **Reading t-SNE:** only local neighbourhoods are meaningful; distances between far-apart groups are not.
""")

code("""
# Balanced sample of 1,500 flows per class
proj = uniq.groupby("attack_category", observed=True).sample(n=1500, random_state=SEED)

# Log-transform the numeric features, one-hot encode the main categories, then standardise
Z = pd.concat([np.log10(proj[numeric].clip(lower=0) + 1),
               pd.get_dummies(proj[["proto", "service", "conn_state"]], dtype=float)], axis=1)
Z = StandardScaler().fit_transform(Z)
y = proj["attack_category"].astype(str).to_numpy(dtype=object)

# PCA: how much variance a few linear components capture
pca = PCA(n_components=10, random_state=SEED).fit(Z)
print(f"PCA: 2 components explain {pca.explained_variance_ratio_[:2].sum():.1%}, "
      f"10 explain {pca.explained_variance_ratio_.sum():.1%} of the variance")

# t-SNE: non-linear 2-D map that keeps similar flows close together
T = TSNE(n_components=2, perplexity=40, init="pca", learning_rate="auto", random_state=SEED).fit_transform(Z)
""")

code("""
# 10. t-SNE: ONE PANEL PER CLASS (class in colour, all others in grey)
fig, axes = plt.subplots(1, 4, figsize=(16,4))
for ax, k in zip(axes, classes):
    ax.scatter(T[y != k, 0], T[y != k, 1], s=3, color="lightgrey")
    ax.scatter(T[y == k, 0], T[y == k, 1], s=4)
    ax.set_title(k)
    ax.set_xticks([])
    ax.set_yticks([])
plt.suptitle("t-SNE of 6,000 Flows")
plt.savefig(FIG + "09_tsne.png", bbox_inches="tight")
plt.show()
""")

code("""
# Neighbour purity: share of each point's 15 nearest neighbours that belong to the same class
# (1.0 = the class forms its own group, 0.25 = completely mixed with the others)
idx = NearestNeighbors(n_neighbors=16).fit(T).kneighbors(T, return_distance=False)[:, 1:]
purity = (y[idx] == y[:, None]).mean(axis=1)
pd.Series(purity, index=y).groupby(level=0).mean().reindex(classes).round(2).to_frame("neighbour_purity")
""")

md("""
**Observation:**
- Two PCA components explain only 37.6% of the variance (10 components: 70.7%), so no simple linear view separates the classes.
- In t-SNE every class forms its own clear group: benign 0.98, DoS 0.99, Probe 0.97 and BruteForce 0.99.
- Before cleaning, BruteForce overlapped with benign. That overlap came from the background flows removed in Section 6.5, not from the attack itself, so **H3 is not supported**. On single flows, the hard cases are now inside DoS and Probe (Section 14).
""")

# ---------------------------------------------------------------------------
md("""
## 14. Attack sub-types

Each class is made of several attack tools and techniques. Some sub-types behave differently from the rest of their class, and those are likely to be the difficult cases for the detector and the agent.
""")

code("""
# Sub-types after de-duplication, with their share of the class
subtypes = uniq.groupby("attack_category", observed=True)["attack_type"].value_counts().to_frame("flows")
subtypes["share_of_class"] = (subtypes["flows"] / subtypes.groupby(level=0)["flows"].transform("sum")).round(3)
subtypes
""")

code("""
# Typical behaviour of each sub-type (medians), plus its most common connection state
behaviour = uniq.groupby("attack_type")[["duration", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "dst_port"]].median()
behaviour["main_conn_state"] = uniq.groupby("attack_type")["conn_state"].agg(lambda s: s.mode()[0])
behaviour["main_state_share"] = uniq.groupby("attack_type")["conn_state"].agg(lambda s: s.value_counts(normalize=True).iloc[0]).round(2)
behaviour.round(3)
""")

md("""
**Observation:** - DoS is mostly SYN flood (47.0%), UDP flood (32.3%) and Slowloris (15.5%); ICMP flood is almost gone (9 flows). Probe is TCP port scans (49.5%), OS fingerprinting (37.4%) and UDP scans (13.0%). BruteForce is FTP (81.9%) and SSH (18.1%).
- **A SYN-flood flow and a TCP port-scan flow look the same.** Both have a median of 2 packets each way, no payload and zero duration, and both are mostly rejected (REJ). The difference, one port hit many times against many ports hit once, only shows across many flows, not in a single flow.
- Slowloris (long-held connections ending in a server reset, RSTR) and UDP flood (long flows with no reply, median 125 s) behave differently from the other DoS sub-types.
- SYN floods, TCP-ACK floods, Slowloris and SSH brute force (only 1,826 flows, all from one session group) are the natural **difficult cases** for the evaluation in Part 4.
""")

# ---------------------------------------------------------------------------
md("""
## 15. Session structure

The brief asks for a split that limits **session leakage**: related flows should not appear in both training and test data. The CSV has no session IDs or timestamps, so a session is approximated here as all flows with the same **source IP, destination IP, destination port and protocol**.

This approximation merges sessions that are really separate (for example repeated visits to the same web server). That makes groups too large, never too small, so it errs on the safe side for leakage.
""")

code("""
# Assign every flow to its session group
session_key = ["src_ip", "dst_ip", "dst_port", "ip_proto"]
uniq["group_id"] = uniq.groupby(session_key).ngroup()

size = uniq.groupby("group_id").size()
print("Session groups:          ", len(size))
print("Median flows per group:  ", int(size.median()))
print("Largest group:           ", size.max(), f"({size.max() / len(uniq):.1%} of all flows)")
print("10 largest groups hold:  ", f"{size.nlargest(10).sum() / len(uniq):.1%} of all flows")

# Groups that contain more than one class
n_classes = uniq.groupby("group_id")["attack_category"].nunique()
print("Groups with several classes:", f"{(n_classes > 1).mean():.1%}",
      f"(holding {size[n_classes > 1].sum() / len(uniq):.1%} of flows)")
""")

code("""
# Number of groups and size of the largest group, per class
per_class = uniq.groupby("attack_category", observed=True)["group_id"].agg(groups="nunique")
per_class["largest_group_share"] = uniq.groupby("attack_category", observed=True)["group_id"].agg(
    lambda s: s.value_counts(normalize=True).iloc[0]).round(3)
per_class
""")

md("""
**Observation:** - There are 88,576 groups, and most hold a single flow (median 1). But the 10 largest groups hold 51.1% of all flows, and the largest alone holds 9.5%.
- Probe spreads over 84,438 groups (one per scanned port). DoS sits in only 47 groups, and its largest group holds 15.1% of all DoS flows. BruteForce has only 9 groups; its largest holds 23.9%.
- Almost no group contains more than one class, but those few groups hold 32.4% of the flows: the same attacker, target and port appear in several captures.
- With so few DoS and BruteForce groups, any split can place a whole attack sub-type on one side (Section 17).
- With a random split, flows from these large groups would appear in both training and test. Section 17 measures how much this matters.
""")

# ---------------------------------------------------------------------------
md("""
## 16. Feature engineering

New features are built from the existing columns using network knowledge. Each one is computed from a **single row only** (no statistics are learned from the data), so it can be created before the split without any leakage.

| Feature | Formula | Why it can help |
|---|---|---|
| `byte_ratio` | `dst_bytes / (src_bytes + 1)` | How much the server answers. Floods and scans get almost nothing back |
| `pkts_per_sec` | `(src_pkts + dst_pkts) / duration` | Packet rate. Floods send packets very fast |
| `src_bytes_per_pkt`, `dst_bytes_per_pkt` | bytes / packets | Average payload size per packet in each direction |
| `hist_len` | length of `history` | Number of recorded events. Short = connection never really started |
| `handshake_done` | `history` has `S` and `h` | TCP handshake completed (client SYN and server SYN-ACK) |
| `hist_resp_data` | `history` has `d` | Server sent data |
| `hist_orig_fin` | `history` has `F` | Client closed the connection normally |
| `hist_resp_rst` | `history` has `r` | Server reset the connection (typical reply to a scan or flood) |

In Zeek's `history`, upper-case letters are events from the client and lower-case letters are events from the server. The flags turn the 2,574 distinct `history` strings into a few readable yes/no facts that the agent can quote as evidence.
""")

code("""
def add_features(d):
    \"\"\"Create the engineered features from one flow (row) at a time.\"\"\"
    h = d["history"].astype(str)
    out = pd.DataFrame(index=d.index)

    # Volume and rate features
    out["byte_ratio"] = d["dst_bytes"] / (d["src_bytes"] + 1)
    out["pkts_per_sec"] = np.where(d["duration"] > 0,
                                   (d["src_pkts"] + d["dst_pkts"]) / d["duration"].where(d["duration"] > 0, 1), 0)
    out["src_bytes_per_pkt"] = d["src_bytes"] / d["src_pkts"].clip(lower=1)
    out["dst_bytes_per_pkt"] = d["dst_bytes"] / d["dst_pkts"].clip(lower=1)

    # Connection-history features
    out["hist_len"] = h.where(h != "-", "").str.len()
    out["handshake_done"] = (h.str.contains("S", regex=False) & h.str.contains("h", regex=False)).astype(int)
    out["hist_resp_data"] = h.str.contains("d", regex=False).astype(int)
    out["hist_orig_fin"] = h.str.contains("F", regex=False).astype(int)
    out["hist_resp_rst"] = h.str.contains("r", regex=False).astype(int)
    return out

eng = add_features(uniq)
new_features = list(eng.columns)
uniq = pd.concat([uniq, eng], axis=1)
uniq[new_features].describe().T.round(2)
""")

code("""
# Medians of the numeric new features, and the share of flows where each flag is 1
new_cont = ["byte_ratio", "pkts_per_sec", "src_bytes_per_pkt", "dst_bytes_per_pkt", "hist_len"]
new_flags = ["handshake_done", "hist_resp_data", "hist_orig_fin", "hist_resp_rst"]

display(uniq.groupby("attack_category", observed=True)[new_cont].median().round(2))
uniq.groupby("attack_category", observed=True)[new_flags].mean().round(3)
""")

code("""
# 11. CONNECTION-HISTORY FLAGS PER CLASS
uniq.groupby("attack_category", observed=True)[new_flags].mean().T.plot(kind="bar", figsize=(9,4))
plt.title("Connection-History Flags per Class")
plt.ylabel("Share of flows")
plt.xticks(rotation=0)
plt.savefig(FIG + "10_history_flags.png", bbox_inches="tight")
plt.show()
""")

code("""
# How much new information do the features add?
# 1) Mutual information with the class (balanced sample)  2) strongest correlation with an original feature
sample = uniq.groupby("attack_category", observed=True).sample(n=10000, random_state=SEED)

mi_new = pd.Series(mutual_info_classif(sample[new_features], sample["attack_category"].astype(str),
                                       discrete_features=[c in new_flags for c in new_features], random_state=SEED),
                   index=new_features)
rho_new = sample[new_features + cont].corr(method="spearman").loc[new_features, cont].abs().max(axis=1)

pd.DataFrame({"mutual_info": mi_new, "max_corr_with_original": rho_new}).sort_values("mutual_info", ascending=False).round(3)
""")

md("""
**Observation:** - The new features separate the classes in plain terms. Benign and BruteForce usually complete the handshake (68% and 90%) and get data back from the server (88% and 90%). DoS and Probe almost never get data back (0.4% and 0.5%) and are mostly reset by the server (67% and 85%).
- Most new features repeat the information of an original feature (correlation of 0.85 or more). Only `pkts_per_sec` (0.74), `hist_resp_rst` (0.57) and `hist_orig_fin` (0.83) add clearly new information.
- Their main value is **interpretability**: SHAP and the agent can state "the handshake never completed and the server reset the connection" instead of quoting a raw `history` code.
""")

# ---------------------------------------------------------------------------
md("""
## 17. Split strategy: random or grouped?

Two ways to split the de-duplicated data are compared:
- **Random (stratified) split:** flows from the same session can land in both training and validation.
- **Grouped split:** every session group is kept entirely on one side (`StratifiedGroupKFold`), while class shares stay the same.

The final split is 60% train, 20% validation, 20% test. To compare the options, a quick Random Forest baseline is trained on the training part and scored on the **validation** part. The test part is not used here; it is kept for the final evaluation.
""")

code("""
y = uniq["attack_category"].astype(str)
groups = uniq["group_id"]

# Grouped split: 1 of 5 folds = test (20%), then 1 of 4 remaining folds = validation (20%)
rest, test_idx = next(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(uniq, y, groups))
tr_pos, va_pos = next(StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED).split(
    uniq.iloc[rest], y.iloc[rest], groups.iloc[rest]))
train_idx, val_idx = rest[tr_pos], rest[va_pos]

uniq["split"] = "train"
uniq.loc[val_idx, "split"] = "val"
uniq.loc[test_idx, "split"] = "test"

# Check: no session group appears in more than one part
shared = uniq.groupby("group_id")["split"].nunique().gt(1).sum()
print("Session groups in more than one part:", shared)

# Class shares in each part (should be almost equal)
pd.crosstab(uniq["attack_category"], uniq["split"], normalize="columns").round(3)[["train", "val", "test"]]
""")

code("""
# Sub-type shares in each part: large session groups cannot be split, so the mix is not identical
pd.crosstab(uniq["attack_type"], uniq["split"], normalize="columns").round(3)[["train", "val", "test"]]
""")

code("""
# Model inputs: original features without the dropped columns, plus or minus the engineered ones
base_features = [c for c in features if c not in ["proto", "missed_bytes", "http_status_error"]]
text_features = ["service", "conn_state", "history"]

def encode(d, train_rows, cols, k=20):
    \"\"\"Encode text columns as integers using the k most common values in the TRAINING rows only.\"\"\"
    X = d[cols].copy()
    for c in text_features:
        top = d.loc[train_rows, c].value_counts().index[:k]
        X[c] = d[c].map({v: i for i, v in enumerate(top)}).fillna(-1)    # unseen or rare values -> -1
    return X

def quick_rf(cols, tr, va):
    \"\"\"Train a small Random Forest on tr and return macro F1 and per-class F1 on va.\"\"\"
    X = encode(uniq, uniq.index[tr], cols)
    rf = RandomForestClassifier(n_estimators=100, min_samples_leaf=2, class_weight="balanced",
                                n_jobs=-1, random_state=SEED)
    rf.fit(X.iloc[tr], y.iloc[tr])
    pred = rf.predict(X.iloc[va])
    scores = dict(zip(classes, f1_score(y.iloc[va], pred, average=None, labels=classes).round(3)))
    return {"macro_f1": round(f1_score(y.iloc[va], pred, average="macro"), 3), **scores}, pred
""")

code("""
# Random split of the same train + validation rows (same 60 / 20 proportions)
r_tr, r_va = train_test_split(rest, test_size=0.25, stratify=y.iloc[rest], random_state=SEED)

results = {}
results["random split, original features"], _ = quick_rf(base_features, r_tr, r_va)
results["grouped split, original features"], pred_grouped = quick_rf(base_features, train_idx, val_idx)
results["grouped split, original + engineered"], _ = quick_rf(base_features + new_features, train_idx, val_idx)

pd.DataFrame(results).T
""")

code("""
# Where does the grouped split go wrong? True sub-type against predicted class (validation part)
pd.crosstab(uniq.loc[val_idx, "attack_type"], pred_grouped, rownames=["true sub-type"], colnames=["predicted"])
""")

code("""
# Is the result stable? Repeat the grouped split with other random seeds
rows = []
for seed in [1, 2, 3]:
    r, _ = next(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed).split(uniq, y, groups))
    a, b = next(StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=seed).split(uniq.iloc[r], y.iloc[r], groups.iloc[r]))
    score, _ = quick_rf(base_features, r[a], r[b])
    rows.append({"seed": seed, **score})
pd.DataFrame(rows).set_index("seed")
""")

md("""
**Observation:** - The grouped split keeps every session group in one part (0 shared groups), and the class shares are identical in train, validation and test. The sub-type mix is uneven, because the largest groups cannot be divided: SYN flood is 21% of train but 43% of validation and test, Slowloris is 15% of train but 1–2% of validation and test, and **SSH brute force is only in train**.
- **The random split is almost perfect (macro F1 0.999) and therefore meaningless.** The grouped split gives 0.694: benign 0.946 and BruteForce 0.974, but DoS 0.353 and Probe 0.501.
- **Why:** 56,382 SYN-flood flows and 5,439 TCP-ACK-flood flows in validation are predicted as Probe. As Section 14 showed, a single SYN-flood flow looks like a scan. With a random split the model recognises a flood from other flows of the same session (same target and port). With a grouped split the target is new, and the single flow is all it has. UDP floods (almost all correct) are not affected.
- After label cleaning, BruteForce is easy (0.97) and benign improves (0.95). The remaining error is almost entirely the DoS/Probe confusion.
- The engineered features do not change accuracy (0.693 against 0.694). They are kept for interpretability.
- Other seeds give 0.699 to 0.741: the score depends on which large groups land in validation, so one split is not enough to compare models. Notebook 02 therefore selects models with grouped cross-validation.

**Decision:** use the **grouped split**. Its scores are lower but honest: they measure how well the detector recognises attacks against targets it has not seen. The random-split score is reported only as an optimistic reference. The SYN-flood/scan confusion is a known limit of single-flow detection: the agent should treat a *probe* prediction for a lone SYN without a reply as possibly a flood.
""")

# ---------------------------------------------------------------------------
md("""
## 18. Clean and save

The decisions from the analysis above are applied here:
1. Drop the identifiers (`uid`, `src_ip`, `dst_ip`, `src_port`) and the 0/1 label `traffic_type`.
2. Drop `proto` (same information as `ip_proto`), plus `missed_bytes` and `http_status_error` (almost always 0).
3. Add the engineered features from Section 16.
4. Keep `attack_type` (extra information for the agent), `group_id` and `split`. None of these are model features.

The saved data is already de-duplicated and has the background flows removed (Section 6.5), and a description of every model feature is saved to `features.json` for the agent's tools.
""")

code("""
# Apply the column decisions to the de-duplicated data
cleaned = uniq.drop(columns=["uid", "src_ip", "dst_ip", "src_port", "traffic_type",
                             "proto", "missed_bytes", "http_status_error"])
cleaned.to_csv("../data/processed/cleaned_dataset.csv", index=False)

# Save the summary tables for the report
dups.to_csv("../data/stats/duplicates.csv")
label_cleaning.to_csv("../data/stats/label_cleaning.csv")
relevance.to_csv("../data/stats/feature_relevance.csv")
pairs.to_csv("../data/stats/correlated_pairs.csv", index=False)
pd.DataFrame(results).T.to_csv("../data/stats/split_comparison.csv")

print(cleaned.shape)
cleaned["split"].value_counts()
""")

code("""
# Plain-language description of every model feature (used by the agent to explain evidence)
descriptions = {
    "dst_port": "Destination port (targeted service)",
    "duration": "Connection duration in seconds",
    "src_bytes": "Payload bytes sent by the client",
    "dst_bytes": "Payload bytes sent back by the server",
    "src_pkts": "Packets sent by the client",
    "src_ip_bytes": "IP-level bytes sent by the client (including headers)",
    "dst_pkts": "Packets sent by the server",
    "dst_ip_bytes": "IP-level bytes sent by the server (including headers)",
    "ip_proto": "IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP)",
    "http_trans_depth": "Number of HTTP requests in the connection",
    "files_total_bytes": "Bytes of files transferred",
    "is_GET_mthd": "An HTTP GET request was seen (0/1)",
    "is_file_transfered": "A file was transferred (0/1)",
    "service": "Application protocol recognised by Zeek ('-' = none)",
    "conn_state": "Zeek connection state (S0 = no reply, SF = normal close, REJ = rejected)",
    "history": "Zeek connection history (upper case = client events, lower case = server events)",
    "byte_ratio": "Server bytes per client byte (how much the server answered)",
    "pkts_per_sec": "Packets per second in the connection",
    "src_bytes_per_pkt": "Average payload bytes per client packet",
    "dst_bytes_per_pkt": "Average payload bytes per server packet",
    "hist_len": "Number of events in the connection history",
    "handshake_done": "TCP handshake completed (0/1)",
    "hist_resp_data": "Server sent data (0/1)",
    "hist_orig_fin": "Client closed the connection normally (0/1)",
    "hist_resp_rst": "Server reset the connection (0/1)",
}

model_features = base_features + new_features
feature_info = {
    "model_features": model_features,
    "text_features": text_features,
    "label": "attack_category",
    "classes": classes,
    "not_features": ["attack_type", "group_id", "split"],
    "descriptions": {c: descriptions[c] for c in model_features},
}
with open("../data/processed/features.json", "w") as f:
    json.dump(feature_info, f, indent=2)

print(len(model_features), "model features saved to data/processed/features.json")
""")

# ---------------------------------------------------------------------------
md("""
## 19. Findings

#### Hypotheses
| ID | Result | Evidence |
|---|---|---|
| **H1** | Supported | DoS median `src_bytes` and `dst_bytes` = 0: the target almost never replies with data. Median 4 packets against 33 for benign; 85% of flows have no recognised service. The long `duration` tail comes from Slowloris holding connections open. |
| **H2** | Supported | Probe reaches 48,157 distinct ports (benign 65, DoS 13) and only 7.8% go to well-known ports. Median 2 packets with no payload and zero duration. |
| **H3** | Not supported | Before cleaning, BruteForce overlapped with benign, but 64.4% of its flows never touched the attack target (Section 6.5). After removing them it has the highest t-SNE purity (0.99) and a validation F1 of 0.97. The hard cases are SYN and TCP-ACK floods, which look like scans. |
| **H4** | Supported | 205,285 exact duplicates (48.9% of benign). 4.78% of unique flows share their features with another class, and 15–64% of each attack class was background traffic labelled by capture. A random split scores 0.999 macro F1 against 0.694 for a session-grouped split, so ignoring sessions would inflate the results. |

#### Summary of the data
- **After de-duplication and label cleaning:** 676,183 unique flows: benign 87,365, DoS 423,025, Probe 155,702, BruteForce 10,091 (imbalance 42:1).
- **Most informative features:** `history`, `dst_bytes`, `service`, `is_file_transfered` and `conn_state` (effect size); `src_ip_bytes`, `dst_port` and `duration` (mutual information).
- **Uninformative features:** `missed_bytes` and `http_status_error`, which are dropped.
- **Correlated pairs:** `src_pkts`/`src_ip_bytes`, `dst_pkts`/`dst_ip_bytes`, `files_total_bytes`/`is_file_transfered`, `is_GET_mthd`/`http_trans_depth`.
- **Sub-types:** a single SYN-flood flow looks the same as a SYN port-scan flow. This is the main source of error under an honest split.
- **Sessions:** 10 groups hold 51.1% of the flows; DoS has 47 groups and BruteForce 9. The grouped split keeps each group in one part, so SSH brute force appears only in train.
- **Engineered features:** 9 readable features (handshake, server reply, reset, rate, ratios). They do not change accuracy but make explanations clearer.

#### Decisions for training (`02_detector_training`)
1. Load `cleaned_dataset.csv` and use its `split` column (grouped, 60 / 20 / 20). Report random-split scores only as an optimistic reference.
2. Encode `service`, `conn_state` and the most common `history` values using the training rows only; unseen values become `other`.
3. Use the 25 features listed in `features.json` (16 original + 9 engineered). Tree models need no scaling.
4. Use macro F1 as the main metric, because of the 42:1 imbalance. Treat class balancing as a tuning option, not a fixed choice.
5. Select and tune all candidate models with the same budget using **grouped cross-validation on train + validation**, because single-split scores vary by up to 0.04 with the seed. The test split is used once, for the final model.
6. Expect DoS/Probe confusion from SYN and TCP-ACK floods, and report it as a limitation together with the label cleaning (Section 6.5).
7. When explaining predictions with SHAP, read correlated features together (e.g. `src_pkts` with `src_ip_bytes`, `byte_ratio` with `dst_bytes`).
8. Compute the benign reference values for the agent's *inspect traffic* tool from the **training split only**.
9. Use SYN floods, TCP-ACK floods, Slowloris and SSH brute force (never seen in test) as difficult cases in the Part 4 evaluation.
""")

nb = nbf.v4.new_notebook()
nb.cells = cells
nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
nbf.write(nb, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "01_data_preparation.ipynb"))
