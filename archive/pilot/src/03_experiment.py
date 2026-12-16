"""Train on one side, test on the other, following PROTOCOL.md.

    python src/03_experiment.py --dry-run     code check on side A only, does not read side B
    python src/03_experiment.py               the real run; writes results/
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT.parents[1] / "data"                        # shared with the main project
WINDOW, BLOCK, N_BOOT, SEED, MIN_FLOWS = 10.0, 30.0, 1000, 42, 5
FLOW = ["proto", "duration", "c_pkts", "s_pkts", "c_bytes", "s_bytes", "c_payload", "s_payload", "pkts_per_s",
        "bytes_per_s", "c_syn", "c_rst", "s_rst", "c_fin", "s_fin", "s_synack"]
TIME = ["prev_attempts", "prev_ports", "prev_same_port", "prev_same_port_share", "since_prev", "prev_servers"]
SETS = {"flow": FLOW, "flow+port": FLOW + ["dport"], "flow+time": FLOW + TIME,
        "flow+port+time": FLOW + ["dport"] + TIME, "time": TIME}


TARGET, TELEMETRY, SERVICE = "192.168.0.10", 6969, {"ftp": 21, "ssh": 22}


def label(d, kind, subtype):
    """Labels from the traffic itself (PROTOCOL.md). "unclear" flows are left out of training and scoring."""
    y = pd.Series("benign", index=d.index)
    if kind == "benign":
        return y
    to_target, no_syn = d.server == TARGET, (d.proto == 6) & (d.c_syn == 0)
    if kind == "bruteforce":
        port = SERVICE[subtype]
        y[to_target & (d.dport == port)] = kind
        y[(d.client == TARGET) & (d.sport == port)] = "unclear"          # login already open when the capture began
        if subtype == "ssh":
            y[to_target & (d.dport == port) & no_syn] = "unclear"        # could be the operator's own SSH session
    else:
        y[to_target] = kind
        y[to_target & (d.dport == TELEMETRY)] = "unclear"                # telemetry or a scan of that port
        y[to_target & (d.dport == 22) & no_syn & (d.c_payload > 0)] = "benign"      # operator's open SSH session
    return y


def history(d):
    """Counts over the WINDOW seconds before each flow starts. d holds one recording, sorted by start time."""
    out = np.zeros((len(d), len(TIME)))
    for keys, pair in ((["client", "server"], True), (["client"], False)):
        for idx in d.groupby(keys, sort=False).indices.values():
            t = d.t.values[idx]
            item = (d.dport if pair else d.server).values[idx]
            count, lo, hi, distinct = {}, 0, 0, 0
            for i in range(len(idx)):
                while t[hi] < t[i]:                      # only flows that started strictly earlier
                    count[item[hi]] = count.get(item[hi], 0) + 1
                    distinct += count[item[hi]] == 1
                    hi += 1
                while lo < hi and t[lo] < t[i] - WINDOW:
                    count[item[lo]] -= 1
                    distinct -= count[item[lo]] == 0
                    lo += 1
                row = out[idx[i]]
                if pair:
                    n, same = hi - lo, count.get(item[i], 0)
                    row[:5] = n, distinct, same, same / n if n else 0, t[i] - t[hi - 1] if n else WINDOW
                else:
                    row[5] = distinct
    return out


def load(names):
    recs, parts = pd.read_csv(ROOT / "src/recordings.csv").set_index("name"), []
    for name in names:
        d = pd.read_csv(DATA / f"flows/{name}.csv.gz").sort_values("t", kind="stable").reset_index(drop=True)
        d["duration"] = d.end - d.t
        d["pkts_per_s"] = (d.c_pkts + d.s_pkts) / d.duration.clip(lower=0.001)
        d["bytes_per_s"] = (d.c_bytes + d.s_bytes) / d.duration.clip(lower=0.001)
        d[TIME] = history(d)
        d["label"] = label(d, recs.label[name], recs.subtype[name])
        d["block"] = ((d.t - d.t.min()) // BLOCK).astype(int)
        d = d[d.label != "unclear"]                        # removed only after the history was counted
        parts.append(d[d.groupby("label").t.transform("size") >= MIN_FLOWS])
    return pd.concat(parts, ignore_index=True)


def weights(d):
    """Equal total weight per class, and per recording within each class."""
    size = d.groupby(["label", "recording"]).t.transform("size")
    return 1 / size / d.groupby("label").recording.transform("nunique")


def models():
    return {"tree": DecisionTreeClassifier(max_depth=8, min_samples_leaf=5, random_state=SEED),
            "forest": RandomForestClassifier(200, min_samples_leaf=5, n_jobs=-1, random_state=SEED)}


def cells(d, pred, classes):
    """Counts per (recording, block): rows = true class, columns = predicted class."""
    unit = d.recording + "|" + d.block.astype(str)
    codes, units = pd.factorize(unit)
    y, p = (pd.Categorical(x, classes).codes for x in (d.label, pred))
    k = len(classes)
    c = np.bincount(codes * k * k + y * k + p, minlength=len(units) * k * k).reshape(-1, k, k)
    return c, np.array([u.split("|")[0] for u in units])


def macro_f1(c, rec):
    """Each recording's row for a class is a share, averaged over recordings that contain the class."""
    k = c.shape[1]
    m = np.zeros((k, k))
    per_rec = np.stack([c[rec == r].sum(0) for r in np.unique(rec)]).astype(float)
    for i in range(k):
        n = per_rec[:, i].sum(1)
        if (n > 0).any():
            m[i] = (per_rec[n > 0, i] / n[n > 0, None]).mean(0)
    tp = np.diag(m)
    f1 = 2 * tp / np.maximum(m.sum(0) + m.sum(1), 1e-12)
    return f1.mean(), f1, m


def bootstrap(cs, rec):
    """Same resampled blocks for every model, so differences are paired."""
    rng, groups = np.random.default_rng(SEED), [np.flatnonzero(rec == r) for r in np.unique(rec)]
    out = np.zeros((N_BOOT, len(cs)))
    for b in range(N_BOOT):
        pick = np.concatenate([rng.choice(g, len(g)) for g in groups])
        out[b] = [macro_f1(c[pick], rec[pick])[0] for c in cs]
    return out


def evaluate(train, test, classes, tag, res):
    keep, names, recall = [], [], []
    for mname in models():
        for sname, cols in SETS.items():
            m = models()[mname].fit(train[cols], train.label, sample_weight=weights(train))
            pred = m.predict(test[cols])
            c, rec = cells(test, pred, classes)
            f, per, conf = macro_f1(c, rec)
            keep.append(c); names.append((mname, sname))
            res.append({"run": tag, "model": mname, "features": sname, "macro_f1": f,
                        **{f"f1_{k}": v for k, v in zip(classes, per)},
                        "benign_flagged": 1 - conf[classes.index("benign"), classes.index("benign")]})
            ok = (pred == test.label).groupby([test.label, test.recording]).agg(["mean", "size"]).reset_index()
            recall.append(ok.assign(run=tag, model=mname, features=sname))
            if mname == "tree":
                res[-1]["top_features"] = ", ".join(f"{a} {v:.2f}" for v, a in
                                                    sorted(zip(m.feature_importances_, cols), reverse=True)[:4])
    boot = bootstrap(keep, rec)
    for r, col in zip(res[-len(names):], boot.T):
        r["ci_low"], r["ci_high"] = np.percentile(col, [2.5, 97.5])
    diffs = []
    for mname in models():
        for a, b, h in (("flow+time", "flow", "H1"), ("flow+port+time", "flow+time", "H3")):
            i, j = names.index((mname, a)), names.index((mname, b))
            d = boot[:, i] - boot[:, j]
            diffs.append({"run": tag, "hypothesis": h, "model": mname, "comparison": f"{a} minus {b}",
                          "difference": res[-len(names) + i]["macro_f1"] - res[-len(names) + j]["macro_f1"],
                          "ci_low": np.percentile(d, 2.5), "ci_high": np.percentile(d, 97.5)})
    return diffs, recall


def h2(a, b, classes):
    rng = np.random.default_rng(SEED)
    both = pd.concat([a, b], ignore_index=True)
    held = rng.random(len(both)) < 0.3
    test = both[held & (np.arange(len(both)) >= len(a))]
    rows, cs = [], []
    for how, train in (("random split", both[~held]), ("unseen recordings", a)):
        for s in ("flow+port", "flow+time"):
            m = models()["tree"].fit(train[SETS[s]], train.label, sample_weight=weights(train))
            c, rec = cells(test, m.predict(test[SETS[s]]), classes)
            cs.append(c); rows.append({"trained_on": how, "features": s, "macro_f1": macro_f1(c, rec)[0]})
    boot = bootstrap(cs, rec)
    for r, col in zip(rows, boot.T):
        r["ci_low"], r["ci_high"] = np.percentile(col, [2.5, 97.5])
    return rows


if __name__ == "__main__":
    recs = pd.read_csv(ROOT / "src/recordings.csv")
    side = {s: recs.name[recs.side == s].tolist() for s in "AB"}
    pd.set_option("display.width", 220, "display.max_columns", 30, "display.precision", 3)
    if "--dry-run" in sys.argv:
        have = [n for n in side["A"] if (DATA / f"flows/{n}.csv.gz").exists()]
        d = load(have)
        print(d.groupby(["recording", "label"]).size().unstack(fill_value=0))
        print(d.groupby(["recording", "label"])[TIME + ["duration", "c_pkts"]].median())
        half = d.block % 2 == 0
        res = []
        evaluate(d[half], d[~half], sorted(d.label.unique()), "dry run", res)
        print("Code check only: both halves come from the same side-A recordings, so these are not results.")
        print(pd.DataFrame(res).drop(columns="run"))
        sys.exit()
    a, b = load(side["A"]), load(side["B"])
    classes = sorted(a.label.unique())
    assert classes == sorted(b.label.unique())
    res, diffs, recall = [], [], []
    for tag, tr, te in (("primary: train A, test B", a, b), ("swapped: train B, test A", b, a)):
        x, y = evaluate(tr, te, classes, tag, res)
        diffs += x; recall += y
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    tables = {"scores": pd.DataFrame(res), "differences": pd.DataFrame(diffs),
              "recall_by_recording": pd.concat(recall), "h2_random_vs_unseen": pd.DataFrame(h2(a, b, classes))}
    for n, t in tables.items():
        t.to_csv(out / f"{n}.csv", index=False, float_format="%.4f")
        if n != "recall_by_recording":
            print(f"\n{n}\n{t}")
    (out / "data_summary.json").write_text(json.dumps(
        {s: d.groupby(["recording", "label"]).size().unstack(fill_value=0).to_dict("index")
         for s, d in (("A", a), ("B", b))}, indent=1))
