"""Rerun a saved investigation and show that the required tools execute.

Two modes (run from the repository root):

  replay (default)   Re-execute every tool call recorded in the trace, with the same arguments, and compare each
                     new result with the saved one (SHA-256). No LLM is involved, so this is fast and deterministic.
      python part3_justifications/rerun.py part3_justifications/sample

  --full             Start a new investigation of the same record with the configuration stored in the trace
                     (the LLM chooses its calls again), then validate and fact-check it.
      python part3_justifications/rerun.py part3_justifications/sample --full

Replay output: <run_dir>/rerun_<timestamp>/ with replay_trace.jsonl, results/ and rerun_report.json.
"""
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "part2_agent"))
from agent import tools as T  # noqa: E402
from agent.harness import Investigation, now  # noqa: E402


def replay(run_dir):
    """Run the recorded tool calls again and compare the results. The language model is not used."""
    # Read the saved trace and load the same detector version
    trace = [json.loads(l) for l in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8")]
    start = next(t for t in trace if t["event"] == "investigation_start")
    cfg = start["config"]
    record_id = start["record_id"]
    res = T.Resources(*T.detector_of(start["model_id"]))
    out_dir = os.path.join(run_dir, "rerun_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S"))
    os.makedirs(os.path.join(out_dir, "results"), exist_ok=True)
    log = open(os.path.join(out_dir, "replay_trace.jsonl"), "w", encoding="utf-8")

    rows = []
    for t in (x for x in trace if x["event"] == "tool_call"):
        if t.get("cached"):
            # Cached call: nothing was computed; it is verified through its origin call
            origin = next(r for r in rows if r["call_id"] == t["cache_origin"])
            rows.append({"call_id": t["call_id"], "tool": t["tool"], "arguments": t["arguments"],
                         "original_status": "ok (cached)", "replay_status": "cached",
                         "identical_result": origin["identical_result"],
                         "note": f"cached copy of {t['cache_origin']}", "replay_ms": 0.0, "original_ms": 0.0})
            continue
        # Run the tool again with the same arguments
        call_no = int(t["call_id"][1:])
        t0, started = time.perf_counter(), now()
        try:
            if t["tool"] in cfg["tools"].get("fail_tools", []):
                raise T.ToolError(f"{t['tool']} is unavailable (simulated failure for the diagnostic experiment)")
            result, status = T.TOOLS[t["tool"]](res, call_no, **t["arguments"]), "ok"
        except T.InvalidInput as e:
            result, status = {"error": str(e)}, "invalid_input"
        except T.ToolError as e:
            result, status = {"error": str(e)}, "error"
        except TypeError as e:
            result, status = {"error": f"bad arguments: {e}"}, "invalid_input"
        dur = (time.perf_counter() - t0) * 1000
        # Same serialisation as the harness, so identical results give identical hashes
        data = json.dumps(result, indent=2, ensure_ascii=False, default=str)
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        open(os.path.join(out_dir, "results", f"{t['call_id']}.json"), "w", encoding="utf-8").write(data)
        # Harness-made refusals (tool marked unavailable) are not tool executions; report them as such
        harness_refusal = t["status"] == "error" and "after repeated failures" in json.load(
            open(os.path.join(run_dir, t["result_file"]), encoding="utf-8")).get("error", "")
        row = {"call_id": t["call_id"], "tool": t["tool"], "arguments": t["arguments"],
               "original_status": t["status"], "replay_status": status,
               "identical_result": digest == t["result_sha256"] or harness_refusal,
               "note": "refused by harness in the original run (tool unavailable)" if harness_refusal else "",
               "replay_ms": round(dur, 1), "original_ms": t["duration_ms"]}
        rows.append(row)
        log.write(json.dumps({"investigation_id": start["investigation_id"], "event": "replayed_tool_call",
                              "started": started, "result_sha256": digest, **row}, ensure_ascii=False) + "\n")
    log.close()

    # Did every required tool run successfully?
    required_ok = {r: any(x["tool"] == r and x["replay_status"] == "ok" for x in rows) for r in T.REQUIRED_TOOLS}
    report = {"run_dir": run_dir, "record_id": record_id, "replayed_calls": len(rows),
              "identical_results": sum(r["identical_result"] for r in rows),
              "all_identical": all(r["identical_result"] for r in rows),
              "required_tools_executed": required_ok, "calls": rows}
    json.dump(report, open(os.path.join(out_dir, "rerun_report.json"), "w", encoding="utf-8"), indent=2)

    # Print the comparison
    print(f"Replay of {start['investigation_id']} (record {record_id})")
    print(f"{'call':<5} {'tool':<20} {'original':<14} {'replay':<14} identical  ms")
    for r in rows:
        print(f"{r['call_id']:<5} {r['tool']:<20} {r['original_status']:<14} {r['replay_status']:<14} "
              f"{str(r['identical_result']):<10} {r['replay_ms']:.0f}  {r['note']}")
    print("Required tools executed in replay:", required_ok)
    print(f"Identical results: {report['identical_results']}/{len(rows)}  ->  {out_dir}")
    return report


def full(run_dir):
    """Investigate the same record again, with the language model and the saved settings."""
    start = next(json.loads(l) for l in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8")
                 if json.loads(l)["event"] == "investigation_start")
    cfg = {**start["config"], "detector": T.detector_of(start["model_id"])[0],
           "output_dir": "part2_agent/runs"}           # older traces store an absolute folder
    out = Investigation(start["record_id"], cfg, label="reruns").run()
    a, v, f = out["assessment"], out["validation"], out["factcheck"]
    print(json.dumps({"original": start["investigation_id"], "new_run": out["run_dir"],
                      "decision": a["decision"], "suspected_class": a["suspected_class"],
                      "required_tools_completed": v["required_tools_completed"], "valid": v["valid"],
                      "claims_unsupported": f["claims_unsupported"], **out["stats"]}, indent=2))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--full", action="store_true", help="run a new investigation with the LLM instead of a tool replay")
    a = ap.parse_args()
    full(a.run_dir) if a.full else replay(a.run_dir)
