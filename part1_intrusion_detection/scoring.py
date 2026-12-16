"""Label rules, class weights, the metric and its confidence intervals (the same code as in the pilot)."""
import numpy as np
import pandas as pd

# Block length in seconds, bootstrap rounds, seed, and fewest flows a recording needs per class
BLOCK, N_BOOT, SEED, MIN_FLOWS = 30.0, 1000, 42, 5
# The attacked server, the telemetry port, and the login ports
TARGET, TELEMETRY, SERVICE = "192.168.0.10", 6969, {"ftp": 21, "ssh": 22}


def label(d, kind, subtype):
    """Labels from the traffic itself (PROTOCOL.md). "unclear" flows are left out of training and scoring."""
    y = pd.Series("benign", index=d.index)
    if kind == "benign":
        return y
    # Only flows to the attacked server can be attacks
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


def pings(d):
    """Operator pings inside DoS recordings of another protocol. label() calls them dos (PROTOCOL.md, change 7)."""
    return (d.label == "dos") & (d.proto == 1) & (d.subtype != "icmp")


def weights(d):
    """Equal total weight per class, and per recording within each class."""
    # Number of flows with the same class and recording
    size = d.groupby(["label", "recording"]).t.transform("size")
    return 1 / size / d.groupby("label").recording.transform("nunique")


def cells(d, pred, classes):
    """Counts per (recording, block): rows = true class, columns = predicted class."""
    # One unit = 30 seconds of one recording
    unit = d.recording + "|" + d.block.astype(str)
    codes, units = pd.factorize(unit)
    y, p = (pd.Categorical(x, classes).codes for x in (d.label, pred))
    k = len(classes)
    # Count every pair of true and predicted class in each unit
    c = np.bincount(codes * k * k + y * k + p, minlength=len(units) * k * k).reshape(-1, k, k)
    return c, np.array([u.split("|")[0] for u in units])


def macro_f1(c, rec):
    """Each recording's row for a class is a share, averaged over recordings that contain the class."""
    k = c.shape[1]
    m = np.zeros((k, k))
    per_rec = np.stack([c[rec == r].sum(0) for r in np.unique(rec)]).astype(float)
    # Average the shares over the recordings, so that large recordings do not dominate
    for i in range(k):
        n = per_rec[:, i].sum(1)
        if (n > 0).any():
            m[i] = (per_rec[n > 0, i] / n[n > 0, None]).mean(0)
    # F1 for each class from the averaged matrix
    tp = np.diag(m)
    f1 = 2 * tp / np.maximum(m.sum(0) + m.sum(1), 1e-12)
    return f1.mean(), f1, m


def bootstrap(cs, rec):
    """Same resampled blocks for every model, so differences are paired."""
    rng, groups = np.random.default_rng(SEED), [np.flatnonzero(rec == r) for r in np.unique(rec)]
    out = np.zeros((N_BOOT, len(cs)))
    for b in range(N_BOOT):
        # Draw blocks again within each recording and calculate macro F1
        pick = np.concatenate([rng.choice(g, len(g)) for g in groups])
        out[b] = [macro_f1(c[pick], rec[pick])[0] for c in cs]
    return out
