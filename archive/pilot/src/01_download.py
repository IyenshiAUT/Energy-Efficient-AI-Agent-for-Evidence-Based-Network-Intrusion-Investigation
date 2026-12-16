"""Download the packet captures listed in recordings.csv from Kaggle (no login needed) and record size and SHA-256.

    python src/01_download.py [list.csv]          default: src/recordings.csv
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
DATA = ROOT.parents[1] / "data"                        # shared with the main project
URL = "https://www.kaggle.com/api/v1/datasets/download/netslabdemo/netslab-5g-oran-idd?fileName="
MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a")      # pcap / pcapng
LIST = sys.argv[1] if len(sys.argv) > 1 else ROOT / "src/recordings.csv"
manifest = DATA / "manifest.json"
done = json.load(open(manifest)) if manifest.exists() else {}
(DATA / "raw").mkdir(parents=True, exist_ok=True)

for r in csv.DictReader(open(LIST)):
    out = DATA / "raw" / f"{r['name']}.pcap"
    if r["name"] in done:
        continue
    for attempt in range(4):
        try:
            t, h, n = time.time(), hashlib.sha256(), 0
            req = urllib.request.Request(URL + urllib.parse.quote(r["path"], safe=""), headers={"User-Agent": "Mozilla/5.0"})
            part = out.with_suffix(".part")
            with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as f:
                expected = int(resp.headers.get("Content-Length") or 0)
                while block := resp.read(1 << 20):
                    if n == 0 and not block.startswith(MAGIC):
                        raise ValueError(f"not a capture file: {block[:8]!r}")
                    f.write(block); h.update(block); n += len(block)
            if expected and n != expected:
                raise ValueError(f"incomplete: {n} of {expected}")
            part.replace(out)
            done[r["name"]] = {"path": r["path"], "bytes": n, "sha256": h.hexdigest()}
            json.dump(done, open(manifest, "w"), indent=2)
            print(f"{r['name']} {n / 1e6:.0f} MB in {time.time() - t:.0f}s", flush=True)
            break
        except Exception as e:
            print(f"{r['name']} attempt {attempt + 1}: {type(e).__name__}: {e}", flush=True)
            time.sleep(20)
print("finished", len(done), "files")
