"""Turn each capture into flows with start times, using only packets seen at the network edge.

    python src/02_make_flows.py A        (or B, or recording names; a .csv argument replaces src/recordings.csv)
Writes data/flows/<name>.csv.gz and prints a short summary. Labels are added in 03_experiment.py.
"""
import csv
import subprocess
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT.parents[1] / "data"                        # shared with the main project
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
TARGET, EDGE_LAN, EDGE_WAN = "192.168.0.10", "192.168.0.1", "172.18.139.27"
FILTER = (f"!gtp && !icmp.type==3 && (tcp || udp || icmp) && "
          f"((ip.addr=={TARGET} && ip.addr=={EDGE_LAN}) || ip.addr=={EDGE_WAN})")
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "tcp.srcport", "tcp.dstport", "udp.srcport",
          "udp.dstport", "tcp.flags", "ip.len", "tcp.len", "udp.length"]
IDLE, ACTIVE = 15.0, 60.0
COLS = ["t", "end", "client", "server", "sport", "dport", "proto", "c_pkts", "s_pkts", "c_bytes", "s_bytes", "c_payload",
        "s_payload", "c_syn", "c_rst", "s_rst", "c_fin", "s_fin", "s_synack"]


def flows(pcap):
    cmd = [TSHARK, "-n", "-r", str(pcap), "-Y", FILTER, "-T", "fields", "-E", "separator=,", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1 << 20)
    live, done, n = {}, [], 0
    for line in proc.stdout:
        t, src, dst, proto, ts, td, us, ud, fl, iplen, tl, ul = line.rstrip("\n").split(",")
        n += 1
        t = float(t)
        sp, dp = int(ts or us or 0), int(td or ud or 0)
        flag = int(fl, 16) if fl else 0
        size = int(iplen)
        pay = int(tl) if tl else (int(ul) - 8 if ul else size - 28)
        key = (src, sp, dst, dp, proto)
        f = live.get(key)
        fwd = True
        if f is None:
            back = (dst, dp, src, sp, proto)
            f = live.get(back)
            if f is not None:
                key, fwd = back, False
        new_syn = flag & 0x12 == 0x02
        if f is not None and (t - f[1] > IDLE or t - f[0] > ACTIVE or
                              (new_syn and (f[14] or f[15] or f[16] or f[17]))):
            done.append(f)
            del live[key]
            # after a timeout the client stays the client; a new SYN makes its sender the client
            f, (key, fwd) = None, (((src, sp, dst, dp, proto), True) if new_syn or fwd else (key, False))
        if f is None:
            c = key
            f = live[key] = [t, t, c[0], c[2], c[1], c[3], int(proto)] + [0] * 12
        f[1] = t
        if fwd:
            f[7] += 1; f[9] += size; f[11] += pay
            f[13] += new_syn; f[14] += bool(flag & 4); f[16] += flag & 1
        else:
            f[8] += 1; f[10] += size; f[12] += pay
            f[18] += flag & 0x12 == 0x12; f[15] += bool(flag & 4); f[17] += flag & 1
    proc.wait()
    return pd.DataFrame(done + list(live.values()), columns=COLS).sort_values("t", kind="stable"), n


if __name__ == "__main__":
    lists = [x for x in sys.argv[1:] if x.endswith(".csv")]
    LIST = lists[0] if lists else ROOT / "src/recordings.csv"
    out = DATA / "flows"
    out.mkdir(exist_ok=True)
    for r in csv.DictReader(open(LIST)):
        pcap, dest = DATA / "raw" / f"{r['name']}.pcap", out / f"{r['name']}.csv.gz"
        if not (r["side"] in sys.argv[1:] or r["name"] in sys.argv[1:]) or dest.exists():
            continue
        if not pcap.exists():
            print(r["name"], "not downloaded yet"); continue
        d, n = flows(pcap)
        hit = (d.client == TARGET) | (d.server == TARGET)
        d["recording"], d["subtype"] = r["name"], r["subtype"]
        tmp = out / f"{r['name']}.part"                  # renamed when complete, so a stopped run leaves no half file
        d.to_csv(tmp, index=False, compression="gzip")
        tmp.replace(dest)
        print(f"{r['name']}: {n} edge packets, {len(d)} flows, {d.t.max() - d.t.min():.0f} s, "
              f"target flows {int(hit.sum())}", flush=True)
