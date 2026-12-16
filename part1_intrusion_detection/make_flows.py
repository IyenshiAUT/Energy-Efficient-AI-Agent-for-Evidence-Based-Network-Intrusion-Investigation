"""Turn each capture into flows with start times, using only packets seen at the network edge.

    python part1_intrusion_detection/make_flows.py train val test     (or recording names; a .csv argument replaces recordings.csv)
Writes data/flows/<name>.csv.gz and prints a short summary. Labels are added in features.py.
"""
import csv
import subprocess
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
# The attacked server, and the two addresses at the network edge
TARGET, EDGE_LAN, EDGE_WAN = "192.168.0.10", "192.168.0.1", "172.18.139.27"
# tshark filter: keeps one copy of each packet and leaves out tunnel copies
FILTER = (f"!gtp && !icmp.type==3 && (tcp || udp || icmp) && "
          f"((ip.addr=={TARGET} && ip.addr=={EDGE_LAN}) || ip.addr=={EDGE_WAN})")
# Packet fields that tshark prints
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "tcp.srcport", "tcp.dstport", "udp.srcport",
          "udp.dstport", "tcp.flags", "ip.len", "tcp.len", "udp.length"]
# A flow ends after 15 s of silence or 60 s in total
IDLE, ACTIVE = 15.0, 60.0
# Columns of the flow table (c = client, s = server)
COLS = ["t", "end", "client", "server", "sport", "dport", "proto", "c_pkts", "s_pkts", "c_bytes", "s_bytes", "c_payload",
        "s_payload", "c_syn", "c_rst", "s_rst", "c_fin", "s_fin", "s_synack"]


def flows(pcap):
    """Read one capture with tshark and group its packets into flows. Returns the flows and the number of packets."""
    # Start tshark and read its output line by line
    cmd = [TSHARK, "-n", "-r", str(pcap), "-Y", FILTER, "-T", "fields", "-E", "separator=,", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1 << 20)
    # live: open flows. done: finished flows. n: number of packets
    live, done, n = {}, [], 0
    for line in proc.stdout:
        t, src, dst, proto, ts, td, us, ud, fl, iplen, tl, ul = line.rstrip("\n").split(",")
        n += 1
        t = float(t)
        # Ports, TCP flags, packet size and payload size of this packet
        sp, dp = int(ts or us or 0), int(td or ud or 0)
        flag = int(fl, 16) if fl else 0
        size = int(iplen)
        pay = int(tl) if tl else (int(ul) - 8 if ul else size - 28)
        # Look for an open flow in this direction, then in the other direction
        key = (src, sp, dst, dp, proto)
        f = live.get(key)
        fwd = True
        if f is None:
            back = (dst, dp, src, sp, proto)
            f = live.get(back)
            if f is not None:
                key, fwd = back, False
        # A SYN without ACK starts a new TCP connection
        new_syn = flag & 0x12 == 0x02
        # Close the old flow after a timeout, or if a new connection starts
        if f is not None and (t - f[1] > IDLE or t - f[0] > ACTIVE or
                              (new_syn and (f[14] or f[15] or f[16] or f[17]))):
            done.append(f)
            del live[key]
            # after a timeout the client stays the client; a new SYN makes its sender the client
            f, (key, fwd) = None, (((src, sp, dst, dp, proto), True) if new_syn or fwd else (key, False))
        if f is None:
            # Start a new flow: times, addresses, ports, protocol and 12 counters at zero
            c = key
            f = live[key] = [t, t, c[0], c[2], c[1], c[3], int(proto)] + [0] * 12
        # Update the end time and the counters of the sender (fwd = sent by the client)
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
    # Read the list of recordings
    lists = [x for x in sys.argv[1:] if x.endswith(".csv")]
    LIST = lists[0] if lists else Path(__file__).with_name("recordings.csv")
    out = ROOT / "data/flows"
    out.mkdir(parents=True, exist_ok=True)
    for r in csv.DictReader(open(LIST)):
        pcap, dest = ROOT / "data/raw" / f"{r['name']}.pcap", out / f"{r['name']}.csv.gz"
        # Skip recordings that were not asked for or are already done
        if not (r["side"] in sys.argv[1:] or r["name"] in sys.argv[1:]) or dest.exists():
            continue
        if not pcap.exists():
            print(r["name"], "not downloaded yet"); continue
        d, n = flows(pcap)
        # Flows from or to the attacked server, for the summary
        hit = (d.client == TARGET) | (d.server == TARGET)
        d["recording"], d["subtype"] = r["name"], r["subtype"]
        tmp = out / f"{r['name']}.part"                  # renamed when complete, so a stopped run leaves no half file
        d.to_csv(tmp, index=False, compression="gzip")
        tmp.replace(dest)
        print(f"{r['name']}: {n} edge packets, {len(d)} flows, {d.t.max() - d.t.min():.0f} s, "
              f"target flows {int(hit.sum())}", flush=True)
