"""Download the packet captures listed in recordings.csv from Kaggle (no login needed) and record size and SHA-256.

    python part1_intrusion_detection/download.py [list.csv]          default: recordings.csv in this folder
Files already complete are skipped, so the script can be restarted.
"""
import csv
import hashlib
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Download address of the dataset; the file path is added at the end
URL = "https://www.kaggle.com/api/v1/datasets/download/netslabdemo/netslab-5g-oran-idd?fileName="
# First bytes of a real capture file, to notice error pages
MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a")      # pcap / pcapng
LIST = sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("recordings.csv")
manifest = ROOT / "data/manifest.json"
# Files that were already downloaded, from an earlier run
done = json.load(open(manifest)) if manifest.exists() else {}
(ROOT / "data/raw").mkdir(parents=True, exist_ok=True)

for r in csv.DictReader(open(LIST)):
    out = ROOT / "data/raw" / f"{r['name']}.pcap"
    if r["name"] in done:
        continue
    # Try up to four times, because large downloads can break
    for attempt in range(4):
        try:
            t, h, n = time.time(), hashlib.sha256(), 0
            req = urllib.request.Request(URL + urllib.parse.quote(r["path"], safe=""), headers={"User-Agent": "Mozilla/5.0"})
            part = out.with_suffix(".part")
            with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as f:
                expected = int(resp.headers.get("Content-Length") or 0)
                # Read 1 MB at a time and update the checksum
                while block := resp.read(1 << 20):
                    if n == 0 and not block.startswith(MAGIC):
                        raise ValueError(f"not a capture file: {block[:8]!r}")
                    f.write(block); h.update(block); n += len(block)
            # Stop if a part of the file is missing
            if expected and n != expected:
                raise ValueError(f"incomplete: {n} of {expected}")
            # Complete: give the file its final name and note its size and checksum
            part.replace(out)
            done[r["name"]] = {"path": r["path"], "bytes": n, "sha256": h.hexdigest()}
            json.dump(done, open(manifest, "w"), indent=2)
            print(f"{r['name']} {n / 1e6:.0f} MB in {time.time() - t:.0f}s", flush=True)
            break
        except Exception as e:
            print(f"{r['name']} attempt {attempt + 1}: {type(e).__name__}: {e}", flush=True)
            time.sleep(20)
print("finished", len(done), "files")
