"""Run several investigations in a row and write a summary table (no labels are read here).

    python part2_agent/run_batch.py val-a9ccb6 val-d48e72 --label dev_batch1
    python part2_agent/run_batch.py --cases part4_evaluation/cases.txt --label baseline --model qwen3:14b
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent.harness import REPO, Investigation, load_config  # noqa: E402
from agent.tools import Resources  # noqa: E402


def main():
    """Read the options, investigate every case and save a summary table."""
    ap = argparse.ArgumentParser()
    ap.add_argument("record_ids", nargs="*")
    ap.add_argument("--cases", help="text file with one record ID per line")
    ap.add_argument("--label", required=True)
    ap.add_argument("--config")
    ap.add_argument("--model")
    ap.add_argument("--detector", choices=["time", "notime_tree"])
    ap.add_argument("--compact", action="store_true")
    ap.add_argument("--fail-tool", action="append")
    a = ap.parse_args()
    # Record IDs from the command line or from a file
    ids = list(a.record_ids)
    if a.cases:
        ids += [l.strip() for l in open(a.cases) if l.strip() and not l.startswith("#")]
    cfg = load_config(a.config, **{"llm.model": a.model, "detector": a.detector, "tools.compact_results": True if a.compact else None,
                                   "tools.fail_tools": a.fail_tool})
    resources = Resources(cfg["detector"])           # load data and model once for the whole batch
    rows = []
    # Run one investigation per record and keep the main results
    for i, rid in enumerate(ids, 1):
        out = Investigation(rid, cfg, resources=resources, label=a.label).run()
        s, v = out["assessment"], out["validation"]
        row = {"record_id": rid, "decision": s["decision"], "suspected_class": s["suspected_class"],
               "severity": s["severity"], "confidence": s["confidence"], "status": s["investigation_status"],
               "valid": v["valid"], "evidence_resolution": v["evidence_resolution_rate"],
               **out["stats"], "run_dir": os.path.relpath(out["run_dir"], REPO)}
        rows.append(row)
        print(f"{i}/{len(ids)} {rid} {s['decision']}/{s['suspected_class']} valid={v['valid']} "
              f"{out['stats']['seconds']}s", flush=True)
    # Write the summary table
    path = os.path.join(REPO, cfg["output_dir"], a.label, "summary.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("summary:", path)


if __name__ == "__main__":
    main()
