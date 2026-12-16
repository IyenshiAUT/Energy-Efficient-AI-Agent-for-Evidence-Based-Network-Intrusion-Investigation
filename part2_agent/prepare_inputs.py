"""Part 2 inputs: detector cards, records without labels, and the cases. Run after Part 1 (final_test.py).

    python part2_agent/prepare_inputs.py
"""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "part1_intrusion_detection"))
import scoring  # noqa: E402
from features import load  # noqa: E402

MODELS, P4 = ROOT / "part1_intrusion_detection/models", ROOT / "part4_evaluation"
# Seed, and the two detectors that the agent can use
SEED, ARMS = 2026, ("time", "notime_tree")
# Short name in Part 1 -> name and description that the agent sees
DESCRIBE = {
    "dport": ("dst_port", "destination port (0 for ICMP)"), "proto": ("ip_proto", "IP protocol number (1 ICMP, 6 TCP, 17 UDP)"),
    "duration": ("duration", "seconds from first to last packet; flows are cut after 60 s"),
    "c_pkts": ("src_pkts", "packets sent by the client"), "s_pkts": ("dst_pkts", "packets sent by the server"),
    "c_bytes": ("src_ip_bytes", "bytes sent by the client, with IP headers"),
    "s_bytes": ("dst_ip_bytes", "bytes sent by the server, with IP headers"),
    "c_payload": ("src_bytes", "payload bytes sent by the client"), "s_payload": ("dst_bytes", "payload bytes sent by the server"),
    "c_syn": ("src_syn", "SYN packets sent by the client"), "c_rst": ("src_rst", "RST packets sent by the client"),
    "s_rst": ("dst_rst", "RST packets sent by the server"),
    "pkts_per_s": ("pkts_per_sec", "packets per second, both directions"),
    "c_bytes_per_pkt": ("src_bytes_per_pkt", "mean size of a client packet"),
    "s_bytes_per_pkt": ("dst_bytes_per_pkt", "mean size of a server packet"),
    "c_pkt_share": ("src_pkt_share", "share of the packets sent by the client (0 to 1)"),
    "c_byte_share": ("src_byte_share", "share of the bytes sent by the client (0 to 1)"),
    "payload_share": ("payload_share", "share of the bytes that is payload (0 to 1)"),
    "no_reply": ("no_reply", "1 if the server sent nothing back"),
    "accepted": ("accepted", "1 if the server accepted the TCP connection (SYN-ACK seen)"),
    "refused": ("refused", "1 if the server refused the TCP connection (RST, no SYN-ACK)"),
    "closed_normally": ("closed_normally", "1 if both sides ended the TCP connection with FIN"),
    "since_prev": ("since_prev", "seconds since the previous flow to this server (60 = none in the last 60 s)"),
    "burst": ("burst", "share of the last 60 s of attempts that came in the last second (0 to 1)")}
for w in (1, 10, 60):
    DESCRIBE |= {f"attempts_{w}s": (f"attempts_{w}s", f"flows from the same client to the same server in the {w} s before this flow"),
                 f"ports_{w}s": (f"ports_{w}s", f"different destination ports among those flows ({w} s)"),
                 f"same_port_share_{w}s": (f"same_port_share_{w}s", f"share of those flows to the same port as this flow ({w} s)"),
                 f"refused_share_{w}s": (f"refused_share_{w}s", f"share of finished flows that the server refused ({w} s)")}
# Short name -> name that the agent sees
RENAME = {k: v[0] for k, v in DESCRIBE.items()}

# The cases were drawn with the labels of the first scoring, so keep_pings=True repeats the same draw
seen, test = pd.concat([load("train", True), load("val", True)], ignore_index=True), load("test", True)
FITS = ((MODELS / "first_fit", "v1", seen), (MODELS, "v2", load("train")))       # folder, version, data of the reference
# Write one card per detector: its features and what is normal for benign traffic
for folder, version, data in FITS:
    for arm in ARMS:
        saved = joblib.load(folder / f"{arm}.joblib")
        cols = saved["columns"]
        ben = data.loc[data.label == "benign", cols].astype(float)
        ref = {RENAME[c]: {"mean": ben[c].mean(), **{f"{q}%": ben[c].quantile(q / 100) for q in (5, 25, 50, 75, 95)}} for c in cols}
        json.dump({"model_id": f"dt-packets-{arm}-{version}", "algorithm": "DecisionTreeClassifier", "setup": saved["setup"],
                   "features": [RENAME[c] for c in cols], "descriptions": {RENAME[c]: DESCRIBE[c][1] for c in cols},
                   "reference": {"flows": len(ben), "numeric": ref, "text": {}}},
                  open(folder / f"card_{arm}.json", "w"), indent=1)
for arm in ARMS:
    saved = joblib.load(MODELS / f"{arm}.joblib")
    # Add the prediction of each detector
    test[f"pred_{arm}"], seen[f"pred_{arm}"] = (saved["model"].predict(d[saved["columns"]]) for d in (test, seen))


def pick(d, n_attack, n_benign, prefix, seed):
    """Draw a fixed number of flows per recording at random and give them new record IDs."""
    rng, out = np.random.default_rng(seed), []
    for (label, _), g in d.groupby(["label", "recording"]):
        n = min(len(g), n_benign if label == "benign" else n_attack)
        if n:
            out.append(g.iloc[np.sort(rng.choice(len(g), n, replace=False))])
    out = pd.concat(out)
    out = out.iloc[rng.permutation(len(out))]
    # Random IDs, so that an ID says nothing about the label
    ids = rng.choice(16 ** 6, len(out), replace=False)
    return out.assign(record_id=[f"{prefix}-{i:06x}" for i in ids])


# Test cases: 3 attack flows and 1 benign flow per recording
cases = pick(test, 3, 1, "rec", SEED)
for i in cases.index[scoring.pings(cases)]:                       # a ping is not an attack: draw another flow of that recording
    g = test[(test.recording == cases.recording[i]) & (test.label == "dos") & ~scoring.pings(test)]
    new = g[~g.index.isin(cases.index)].sample(1, random_state=SEED).assign(record_id="rec-0a7e51")
    print("replaced", cases.record_id[i], "by", new.record_id.iloc[0])
    cases = pd.concat([new if k == i else cases.loc[[k]] for k in cases.index])
# Development cases from training and validation, in random order
dev = pd.concat([pick(seen, 1, 0, "val", SEED), pick(seen[seen.recording.isin(["benign_1", "benign_6", "ftp_hydra"])], 0, 1, "val", SEED + 1)])
dev = dev.iloc[np.random.default_rng(SEED).permutation(len(dev))]
assert not set(cases.record_id) & set(dev.record_id) and dev.record_id.is_unique
# Records for the agent: features only, no labels
keep = [c for c in DESCRIBE if c in test]
pd.concat([cases, dev])[["record_id", *keep]].rename(columns=RENAME).to_csv(ROOT / "part2_agent/records.csv", index=False)
# Case lists for the agent, and separate files with the labels for scoring
for name, x in (("cases", cases), ("dev_cases", dev)):
    (P4 / f"{name}.txt").write_text("\n".join(x.record_id) + "\n")
    x.assign(attack_category=x.label, attack_type=x.recording, slice=x.label)[
        ["record_id", "attack_category", "attack_type", "slice", *[f"pred_{a}" for a in ARMS]]].to_csv(
        P4 / f"{name}_with_labels.csv", index=False)
print(cases.groupby(["label", "recording"])[[f"pred_{a}" for a in ARMS]].agg(list).to_string())
print(len(cases), "test cases,", len(dev), "development cases")
