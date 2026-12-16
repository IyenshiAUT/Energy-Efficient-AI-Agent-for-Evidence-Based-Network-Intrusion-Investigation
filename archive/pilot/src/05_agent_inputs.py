"""Part 1 of the second stage: train the two detectors on side A, score them on side B, and write what the agent needs.

    python src/05_agent_inputs.py
Writes part1_detector/ (models, benign reference, scores), part2_agent/records.csv (no labels) and
part4_evaluation/cases*.csv|txt. The labels are stored only in part4_evaluation/cases_with_labels.csv.
"""
import importlib.util
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("experiment", ROOT / "src/03_experiment.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
CASE_SEED = 2026

# name in 03_experiment.py -> (name shown to the agent, description); names follow the submitted detector where possible
FLOW = {
    "dport": ("dst_port", "destination port"),
    "proto": ("ip_proto", "IP protocol number (1 ICMP, 6 TCP, 17 UDP)"),
    "duration": ("duration", "seconds from first to last packet of the flow"),
    "c_pkts": ("src_pkts", "packets sent by the client"), "s_pkts": ("dst_pkts", "packets sent by the server"),
    "c_bytes": ("src_ip_bytes", "bytes sent by the client, with IP headers"),
    "s_bytes": ("dst_ip_bytes", "bytes sent by the server, with IP headers"),
    "c_payload": ("src_bytes", "payload bytes sent by the client"),
    "s_payload": ("dst_bytes", "payload bytes sent by the server"),
    "pkts_per_s": ("pkts_per_sec", "packets per second in both directions"),
    "bytes_per_s": ("bytes_per_sec", "bytes per second in both directions"),
    "c_syn": ("src_syn", "SYN packets sent by the client"), "c_rst": ("src_rst", "RST packets sent by the client"),
    "s_rst": ("dst_rst", "RST packets sent by the server"), "c_fin": ("src_fin", "FIN packets sent by the client"),
    "s_fin": ("dst_fin", "FIN packets sent by the server"),
    "s_synack": ("dst_synack", "SYN-ACK packets sent by the server (the server accepted the connection)")}
TIME = {
    "prev_attempts": ("prev_attempts", "earlier flows from the same client to the same server, 10 s before this flow"),
    "prev_ports": ("prev_ports", "different destination ports among those earlier flows"),
    "prev_same_port": ("prev_same_port", "earlier flows to the same port as this flow"),
    "prev_same_port_share": ("prev_same_port_share", "share of the earlier flows that went to the same port (0 to 1)"),
    "since_prev": ("since_prev", "seconds since the previous flow to this server (10 = none in the last 10 s)")}
ARMS = {"notime": FLOW, "time": {**FLOW, **TIME}}
names = {k: v[0] for k, v in ARMS["time"].items()}

recs = pd.read_csv(ROOT / "src/recordings.csv").set_index("name")
a, b = (e.load(recs.index[recs.side == s]).rename(columns=names) for s in "AB")
classes = sorted(a.label.unique())
p1, p2, p4 = (ROOT / d for d in ("part1_detector", "part2_agent", "part4_evaluation"))
for d in (p1, p2, p4):
    d.mkdir(exist_ok=True)

scores, cs, pred, recall = [], [], {}, []
for arm, feats in ARMS.items():
    cols = [v[0] for v in feats.values()]
    m = e.models()["tree"].fit(a[cols], a.label, sample_weight=e.weights(a))
    ben = a.loc[a.label == "benign", cols].astype(float)
    ref = {c: {"mean": ben[c].mean(), **{f"{q}%": ben[c].quantile(q / 100) for q in (5, 25, 50, 75, 95)}} for c in cols}
    joblib.dump(m, p1 / f"detector_{arm}.joblib")
    json.dump({"model_id": f"dt-temporal-{arm}-v1", "algorithm": "DecisionTreeClassifier", "features": cols,
               "descriptions": dict(feats.values()), "trained_on": recs.index[recs.side == "A"].tolist(),
               "reference": {"flows": len(ben), "numeric": ref, "text": {}}},
              open(p1 / f"card_{arm}.json", "w"), indent=1)
    pred[arm] = m.predict(b[cols])
    c, rec = e.cells(b, pred[arm], classes)
    cs.append(c)
    f, per, conf = e.macro_f1(c, rec)
    scores.append({"detector": arm, "macro_f1": f, **{f"f1_{k}": v for k, v in zip(classes, per)},
                   "benign_flagged": 1 - conf[0, 0]})
    ok = (pred[arm] == b.label).groupby([b.label, b.recording]).agg(["mean", "size"]).reset_index()
    ok.columns = ["label", "recording", "recall", "flows"]
    recall.append(ok.assign(detector=arm))
boot = e.bootstrap(cs, rec)
for s, col in zip(scores, boot.T):
    s["ci_low"], s["ci_high"] = np.percentile(col, [2.5, 97.5])
d = np.percentile(boot[:, 1] - boot[:, 0], [2.5, 97.5])
scores = pd.DataFrame(scores)
scores.to_csv(p1 / "scores.csv", index=False, float_format="%.4f")
recall = pd.concat(recall).pivot(index=["label", "recording", "flows"], columns="detector", values="recall")
recall.to_csv(p1 / "recall_by_recording.csv", float_format="%.4f")
print(scores.round(3).to_string(), f"\ntime minus notime: {scores.macro_f1[1] - scores.macro_f1[0]:+.3f} ({d[0]:.3f} to {d[1]:.3f})")
print(recall.round(3).to_string())


def pick(x, n_attack, n_benign, prefix):
    rng, out = np.random.default_rng(CASE_SEED), []
    for (label, _), g in x.groupby(["label", "recording"]):
        n = n_benign if label == "benign" else n_attack
        out.append(g.iloc[np.sort(rng.choice(len(g), min(n, len(g)), replace=False))])
    out = pd.concat(out)
    out = out.iloc[rng.permutation(len(out))]
    ids = rng.choice(16 ** 6, len(out), replace=False)
    return out.assign(record_id=[f"{prefix}-{i:06x}" for i in ids])


for arm in ARMS:
    b[f"pred_{arm}"] = pred[arm]
test, dev = pick(b, 3, 1, "rec"), pick(a, 1, 0, "val")
dev = pd.concat([dev, pick(a[(a.label == "benign") & a.recording.isin(["benign_1", "ftp_hydra"])], 0, 1, "val")
                 .assign(record_id=["val-00be01", "val-00be02"])])
pd.concat([test, dev])[["record_id", *names.values()]].to_csv(p2 / "records.csv", index=False)
for name, x in (("cases", test), ("dev_cases", dev)):
    (p4 / f"{name}.txt").write_text("\n".join(x.record_id) + "\n")
    y = x.assign(attack_category=x.label, attack_type=x.recording, slice=x.recording)
    y[["record_id", "attack_category", "attack_type", "slice"] + [c for c in y if c.startswith("pred_")]].to_csv(
        p4 / f"{name}_with_labels.csv", index=False)
print(test.groupby(["label", "recording"]).size().to_string(), "\n", len(test), "cases,", len(dev), "development cases")
