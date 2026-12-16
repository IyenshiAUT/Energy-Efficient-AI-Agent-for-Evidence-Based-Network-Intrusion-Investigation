"""Run one investigation from the command line.

Examples (from the repository root):
    python part2_agent/run_investigation.py rec-7906dc
    python part2_agent/run_investigation.py rec-7906dc --model qwen3:8b --compact
    python part2_agent/run_investigation.py val-a9ccb6 --fail-tool explain_prediction     # diagnostic run
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent.harness import Investigation, load_config  # noqa: E402


def main():
    """Read the options, run one investigation and print the result."""
    ap = argparse.ArgumentParser()
    ap.add_argument("record_id")
    ap.add_argument("--config")
    ap.add_argument("--model")
    ap.add_argument("--detector", choices=["time", "notime_tree"])
    ap.add_argument("--compact", action="store_true", help="send shorter tool results to the model")
    ap.add_argument("--fail-tool", action="append", help="make this tool fail (diagnostic experiment)")
    ap.add_argument("--label", help="sub-folder of runs/ for this run")
    a = ap.parse_args()
    # Settings from config.yaml, changed by the options above
    cfg = load_config(a.config, **{"llm.model": a.model, "detector": a.detector,
                                   "tools.compact_results": True if a.compact else None,
                                   "tools.fail_tools": a.fail_tool})
    out = Investigation(a.record_id, cfg, label=a.label).run()     # full loop: tools -> assessment -> validation -> report
    print(json.dumps({"run_dir": out["run_dir"], "decision": out["assessment"]["decision"],
                      "suspected_class": out["assessment"]["suspected_class"],
                      "status": out["assessment"]["investigation_status"],
                      "valid": out["validation"]["valid"], **out["stats"]}, indent=2))


if __name__ == "__main__":
    main()
