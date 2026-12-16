"""Cleaning, labels and features. Every feature is known from the flow itself or from flows before it."""
from pathlib import Path

import numpy as np
import pandas as pd

import scoring

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RECS = pd.read_csv(HERE / "recordings.csv").set_index("name")
# Length of the time windows in seconds
WINDOWS = (1, 10, 60)

# Features counted directly in the flow
RAW = ["proto", "duration", "c_pkts", "s_pkts", "c_bytes", "s_bytes", "c_payload", "s_payload", "c_syn", "c_rst",
       "s_rst", "c_fin", "s_fin", "s_synack"]
# Features calculated from the counts
BUILT = ["pkts_per_s", "bytes_per_s", "c_bytes_per_pkt", "s_bytes_per_pkt", "c_pkt_share", "c_byte_share",
         "payload_share", "no_reply", "accepted", "refused", "closed_normally"]
# Features about the time before the flow
TIME = [f"{n}_{w}s" for w in WINDOWS for n in ("attempts", "ports", "same_port_share", "refused_share")] + [
    "since_prev", "burst"]


def div(a, b):
    """Divide a by b; the result is 0 where b is 0."""
    return np.divide(a, b, out=np.zeros(len(a)), where=np.asarray(b) > 0)


def flow_features(d):
    """Add the features that come from the flow itself."""
    # Total packets and bytes in both directions
    pkts, size = (d.c_pkts + d.s_pkts).values, (d.c_bytes + d.s_bytes).values
    d["duration"] = (d.end - d.t).clip(lower=0)       # two packets can be stored about 1 microsecond out of order
    # At least 1 ms, so that very short flows do not give huge rates
    secs = d.duration.clip(lower=0.001).values
    d["pkts_per_s"], d["bytes_per_s"] = pkts / secs, size / secs
    d["c_bytes_per_pkt"], d["s_bytes_per_pkt"] = div(d.c_bytes.values, d.c_pkts.values), div(d.s_bytes.values, d.s_pkts.values)
    d["c_pkt_share"], d["c_byte_share"] = div(d.c_pkts.values, pkts), div(d.c_bytes.values, size)
    d["payload_share"] = div((d.c_payload + d.s_payload).values, size)
    # 0/1 features about how the connection went
    d["no_reply"] = (d.s_pkts == 0).astype(int)
    d["accepted"] = (d.s_synack > 0).astype(int)
    d["refused"] = ((d.s_rst > 0) & (d.s_synack == 0)).astype(int)
    d["closed_normally"] = ((d.c_fin > 0) & (d.s_fin > 0)).astype(int)


def distinct_in_window(item, lo, hi):
    """Number of different items in item[lo:hi] for sliding windows (lo and hi never decrease)."""
    out, count, a, b, n = np.zeros(len(lo)), {}, 0, 0, 0
    for i, (l, h) in enumerate(zip(lo.tolist(), hi.tolist())):
        # Add the items that enter the window
        while b < h:
            count[item[b]] = count.get(item[b], 0) + 1
            n += count[item[b]] == 1
            b += 1
        # Remove the items that leave the window
        while a < l:
            count[item[a]] -= 1
            n -= count[item[a]] == 0
            a += 1
        out[i] = n
    return out


def time_features(d):
    """Earlier flows of the same client to the same server. An outcome counts only if that flow had already ended."""
    t, end, refused, port = d.t.values, d.end.values, d.refused.values, d.dport.values
    out = {c: np.zeros(len(d)) for c in TIME}
    out["since_prev"][:] = max(WINDOWS)
    # Go through each pair of client and server
    for idx in d.groupby(["client", "server"], sort=False).indices.values():
        s, p = t[idx], port[idx].tolist()
        # hi: number of flows that started before this one
        hi = np.searchsorted(s, s, "left")
        seen = hi > 0
        out["since_prev"][idx[seen]] = np.minimum(s[seen] - s[hi[seen] - 1], max(WINDOWS))
        # Sort by end time, to count only refusals that had already happened
        order = np.argsort(end[idx], kind="stable")
        e, bad = end[idx][order], np.r_[0, np.cumsum(refused[idx][order])]
        e_hi = np.searchsorted(e, s, "left")
        # Count earlier flows, ports and refusals in each window
        for w in WINDOWS:
            lo = np.searchsorted(s, s - w, "left")
            out[f"attempts_{w}s"][idx] = hi - lo
            out[f"ports_{w}s"][idx] = distinct_in_window(p, lo, hi)
            e_lo = np.searchsorted(e, s - w, "left")
            out[f"refused_share_{w}s"][idx] = div((bad[e_hi] - bad[e_lo]).astype(float), e_hi - e_lo)
    # The same again per port, to count earlier flows to the same port
    for idx in d.groupby(["client", "server", "dport"], sort=False).indices.values():
        s = t[idx]
        hi = np.searchsorted(s, s, "left")
        for w in WINDOWS:
            out[f"same_port_share_{w}s"][idx] = hi - np.searchsorted(s, s - w, "left")
    # Turn the number of same-port flows into a share
    for w in WINDOWS:
        out[f"same_port_share_{w}s"] = div(out[f"same_port_share_{w}s"], out[f"attempts_{w}s"])
    out["burst"] = div(out["attempts_1s"], out["attempts_60s"])          # 1 = all recent attempts came in the last second
    for c in TIME:
        d[c] = out[c]


def load(side, keep_pings=False):
    """All flows of one part. keep_pings=True gives the labels as they were in the first test scoring."""
    parts, cache = [], ROOT / "data/features"
    cache.mkdir(parents=True, exist_ok=True)
    for name, r in RECS[RECS.side == side].iterrows():
        f = cache / f"{name}.pkl"
        # Calculate the features once and keep them on disk
        if not f.exists():
            d = pd.read_csv(ROOT / f"data/flows/{name}.csv.gz").sort_values("t", kind="stable").reset_index(drop=True)
            flow_features(d)
            time_features(d)
            d["label"] = scoring.label(d, r.label, r.subtype)
            d["block"] = ((d.t - d.t.min()) // scoring.BLOCK).astype(int)
            # Leave out unclear flows and classes with too few flows in a recording
            d = d[d.label != "unclear"]
            d = d[d.groupby("label").t.transform("size") >= scoring.MIN_FLOWS]
            d.to_pickle(f)
        parts.append(pd.read_pickle(f))
    d = pd.concat(parts, ignore_index=True)
    return d if keep_pings else d[~scoring.pings(d)].reset_index(drop=True)
