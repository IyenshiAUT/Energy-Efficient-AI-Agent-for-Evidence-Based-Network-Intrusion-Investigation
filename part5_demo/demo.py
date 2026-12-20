"""Live demonstration of one investigation, for the demo video.

    python part5_demo/demo.py                       investigate rec-7906dc with the local model, step by step
    python part5_demo/demo.py rec-785002            another test case
    python part5_demo/demo.py --replay part3_justifications/sample      show a saved run (no GPU needed)
    python part5_demo/demo.py --no-pause            do not wait for Enter between the six steps

Six steps: environment, held-out event, live tool calls, final assessment, validation, resource comparison.
The tool calls are printed while they happen, read from the trace that the harness writes.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import textwrap
import threading
import time

import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "part2_agent"))
from agent.harness import Investigation, load_config  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
PAUSE = True
WIDTH = 100


def step(n, title):
    """Print a step heading, after waiting for Enter so the narration can keep pace."""
    if PAUSE and n > 1:
        input("\n[Enter] next step ")
    print("\n" + "=" * WIDTH + f"\n STEP {n}: {title}\n" + "=" * WIDTH)


def short(text, n=WIDTH - 12):
    """Cut a text to one line."""
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n - 3] + "..."


def wrap(text, indent):
    """Wrap a long text over several lines."""
    return textwrap.fill(" ".join(str(text).split()), WIDTH, initial_indent=indent, subsequent_indent=" " * len(indent))


def rel(path):
    """Path relative to the repository, with forward slashes."""
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def cpu_name():
    """Readable processor name (Windows registry, else platform)."""
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except Exception:
        return platform.processor() or platform.machine()


def environment(cfg):
    """Step 1: the open model and the local machine."""
    step(1, "Open model and local execution environment")
    model = cfg["llm"]["model"]
    digest = "?"
    try:
        from ollama import Client
        for m in Client(host=cfg["llm"]["host"]).list().models:
            if m.model == model:
                digest = m.digest[:12]
    except Exception as e:
        digest = f"Ollama not reachable ({type(e).__name__})"
    try:
        gpu = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        gpu = "not found"
    o = cfg["llm"]["options"]
    rows = [("Agent model", f"{model}  (Qwen3-14B, Apache 2.0, Q4_K_M, digest {digest})"),
            ("Served by", f"Ollama on {cfg['llm']['host']}  (local, no cloud API)"),
            ("Settings", f"temperature {o['temperature']}, seed {o['seed']}, thinking off"),
            ("Detector", f"{cfg['detector']}: decision tree, depth 6, 7 KB"),
            ("Machine", f"{platform.system()} {platform.release()}, {cpu_name()}"),
            ("GPU", gpu),
            ("Python", platform.python_version())]
    for k, v in rows:
        print(f" {k:<12} {v}")
    b = cfg["budgets"]
    print(f" {'Limits':<12} {b['max_tool_calls']} tool calls, {b['max_llm_calls']} model calls, "
          f"{b['max_total_tokens']:,} tokens, {b['max_seconds']} s")


def held_out_event(record_id):
    """Step 2: the event comes from the test recordings, and the agent sees no label."""
    step(2, f"Held-out event {record_id} and investigation request")
    cases = open(os.path.join(ROOT, "part4_evaluation/cases.txt")).read().split()
    part = "test recordings (held out)" if record_id.startswith("rec-") else "training/validation (development)"
    print(f" Record {record_id} comes from the {part}.")
    if record_id in cases:
        print(f" It is case {cases.index(record_id) + 1} of the {len(cases)} fixed evaluation cases.")
    rec = pd.read_csv(os.path.join(ROOT, "part2_agent/records.csv")).set_index("record_id")
    print(f" The record has {rec.shape[1]} feature columns and no label, recording name or address.")
    print(" Some values:", ", ".join(f"{c} = {rec.loc[record_id, c]:,.4g}" for c in
                                     ("ip_proto", "dst_port", "duration", "src_pkts", "dst_pkts", "attempts_60s")))
    from agent.prompts import USER_TEMPLATE
    print("\n Request sent to the agent:\n   " + USER_TEMPLATE.format(record_id=record_id).replace("\n", "\n   "))


def show_result(run_dir, e):
    """Print the most useful evidence of one tool call."""
    path = os.path.join(run_dir, e["result_file"])
    if e.get("status") != "ok" or not os.path.exists(path):
        print(f"      result: {e.get('status')} {short(e.get('error', ''))}")
        return
    ev = json.load(open(path, encoding="utf-8"))["evidence"]
    tool = e["tool"]
    if tool == "inspect_traffic":
        unusual = [x for x in ev if not str(x.get("comparison", "")).startswith("typical")]
        print(f"      {len(ev)} feature values, {len(unusual)} unusual for benign traffic, e.g.:")
        for x in unusual[:5]:
            print(f"        {x['evidence_id']:<26} = {x['value']:<10,} {short(x['comparison'], 55)}")
    elif tool == "run_detector":
        x = ev[0]
        scores = ", ".join(f"{k} {v:.2f}" for k, v in x["class_scores"].items())
        print(f"        {x['evidence_id']:<26} predicted {x['predicted_class'].upper()}  ({scores})")
    elif tool == "explain_prediction":
        s, *f = ev
        print(f"        {s['evidence_id']:<26} class {s['target_class']}: base {s['base_value']} -> score {s['target_score']}")
        for x in f[:5]:
            print(f"        {x['evidence_id']:<26} = {x['value']:<10,} {x['contribution']:+.3f}  ({x['direction']})")
    elif tool == "retrieve_knowledge":
        for x in ev:
            print(f"        {x['evidence_id']:<6} {x['passage_id']:<20} {short(x['source_title'], 60)}")
            print(f"               \"{short(x['text'], 80)}\"")


def show_event(run_dir, e):
    """Print one trace event as it happens."""
    kind = e["event"]
    if kind == "llm_call":
        asked = ", ".join(c["name"] for c in e.get("tool_calls") or []) or (
            "structured final assessment" if e["purpose"] == "final_assessment" else "summary text")
        print(f"\n  {e['call_id']:<4} model call ({e['duration_ms'] / 1000:.1f} s, {e['output_tokens']} tokens out)"
              f" -> {asked}")
    elif kind == "tool_call":
        print(f"  {e['call_id']:<4} TOOL {e['tool']}({', '.join(f'{k}={v!r}' for k, v in e['arguments'].items())})"
              f"  status={e['status']}  {e['duration_ms']} ms")
        if e.get("purpose"):
            print(f"      purpose given by the model: {short(e['purpose'], 70)}")
        print(f"      evidence IDs: {', '.join(e['evidence_ids'][:6])}{' ...' if len(e['evidence_ids']) > 6 else ''}")
        show_result(run_dir, e)
    elif kind in ("tool_call_refused", "harness_reminder", "llm_error"):
        print(f"  HARNESS {kind}: {short(json.dumps({k: v for k, v in e.items() if k not in ('investigation_id', 'timestamp')}))}")
    elif kind == "investigation_end":
        print(f"\n  Finished: {e['status']} ({e['stop_reason']}), {e['seconds']} s, "
              f"{e['llm_calls']} model calls, {e['tool_calls']} tool calls, "
              f"{e['prompt_tokens']:,} tokens in, {e['output_tokens']:,} out")


def follow(run_dir, done):
    """Print new trace lines until the investigation has ended."""
    path, pos = os.path.join(run_dir, "trace.jsonl"), 0
    while True:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                f.seek(pos)
                while (line := f.readline()).endswith("\n"):
                    pos = f.tell()
                    e = json.loads(line)
                    show_event(run_dir, e)
                    if e["event"] == "investigation_end":
                        return
        if done.is_set() and not os.path.exists(path):
            return
        time.sleep(0.2)


def live_run(record_id, cfg):
    """Step 3: run the investigation and print each call while it happens."""
    step(3, "Live investigation: the model chooses the tools, the harness runs and records them")
    inv = Investigation(record_id, cfg, label="demo")
    print(f" Investigation {inv.id}\n Trace: {rel(inv.dir)}/trace.jsonl")
    out, done = {}, threading.Event()

    def work():
        try:
            out.update(inv.run())
        finally:
            done.set()
    threading.Thread(target=work, daemon=True).start()
    follow(inv.dir, done)
    done.wait()
    if "run_dir" not in out:
        sys.exit("The investigation failed; see the trace.")
    return inv.dir


def replay(run_dir):
    """Step 3 for a saved run: print its trace without calling the model."""
    step(3, "Saved investigation (replay of the recorded trace, no model call)")
    print(f" Trace: {rel(run_dir)}/trace.jsonl")
    for line in open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8"):
        show_event(run_dir, json.loads(line))
        time.sleep(0.3 if not PAUSE else 0.8)


def assessment(run_dir):
    """Step 4: the final assessment with its evidence citations."""
    step(4, "Final assessment (structured JSON, every finding cites evidence IDs)")
    a = json.load(open(os.path.join(run_dir, "assessment.json"), encoding="utf-8"))
    print(f" Decision: {a['decision'].upper()}   class: {a['suspected_class']}   severity: {a['severity']}   "
          f"confidence: {a['confidence']}   human review: {'yes' if a['human_review_recommended'] else 'no'}")
    print("\n Key findings:")
    for f in a["key_findings"]:
        print(wrap(f['finding'], "  - ") + f"\n      cites {', '.join(f['evidence_ids'])}")
    m = a["model_evidence"]
    print()
    print(wrap(f"Explanation of the detector: supports {', '.join(m['supporting_features'])}; "
               f"opposes {', '.join(m['opposing_features']) or 'none'}", " "))
    for title, key in (("Security interpretation", "security_interpretation"),
                       ("Alternative explanations", "alternative_explanations"),
                       ("Conflicting evidence", "conflicting_evidence"), ("Limitations", "limitations")):
        items = a.get(key) or []
        print(f"\n {title}:" + ("" if items else " none stated"))
        for x in items[:3]:
            if isinstance(x, dict):
                ids = x.get("evidence_ids") or x.get("passage_ids") or []
                x = " ".join(str(v) for k, v in x.items() if isinstance(v, str)) + (f"  [cites {', '.join(ids)}]" if ids else "")
            print(wrap(x, "  - "))
    print("\n Recommended response:")
    print(wrap(a["recommended_response"], "  "))
    print(f"\n Full report: {rel(os.path.join(run_dir, 'report.md'))}")


def validation(run_dir):
    """Step 5: structural validation and the automatic fact check."""
    step(5, "Execution validation")
    v = json.load(open(os.path.join(run_dir, "validation.json"), encoding="utf-8"))
    f = json.load(open(os.path.join(run_dir, "factcheck.json"), encoding="utf-8"))
    for tool, ok in v["required_tools_completed"].items():
        print(f"  {'OK ' if ok else 'NO '} {tool} succeeded")
    print(f"  {v['cited_evidence_ids']} evidence IDs cited, {len(v['unresolved_evidence_ids'])} do not exist "
          f"(resolution rate {v['evidence_resolution_rate']:.0%})")
    print(f"  {v['findings_without_evidence']} findings without evidence; knowledge passage cited: "
          f"{', '.join(v['cited_passages']) or 'none'}")
    print(f"  Fact check: {f['claims_checked']} claims compared with the tool results, "
          f"{f['claims_unsupported']} flagged")
    print(f"\n  VALID: {v['valid']}")


def comparison():
    """Step 6: baseline (normal) against the improved (lean) configuration, from Part 4."""
    step(6, "Resource use: baseline (normal) vs improved (lean), 30 test cases, 2 runs each")
    c = pd.read_csv(os.path.join(ROOT, "part4_evaluation/results/comparison.csv"))
    p = json.load(open(os.path.join(ROOT, "part4_evaluation/results/comparison_paired.json")))["lean_vs_normal"]
    rows = []
    for name, runs in (("Normal (baseline)", ["time_r1", "time_r2"]), ("Lean (no free-text summary)", ["lean_r1", "lean_r2"])):
        g = c[c.run.isin(runs)]
        r1 = g.iloc[0]
        rows.append({"setting": name, "correct": f"{r1.agent_correct}/30", "valid": f"{r1.valid}/30",
                     "s / case": f"{g.seconds.mean():.1f}", "Wh / case": f"{g.total_wh.mean():.2f}"})
    print(pd.DataFrame(rows).set_index("setting").to_string())
    e = p["total_wh"]
    print(f"\n  Energy: {e['change_percent']:+.1f}% (95% interval {e['ci95'][0]} to {e['ci95'][1]})")
    print(f"  Correct decisions: {p['agent_correct']['first']} -> {p['agent_correct']['second']} "
          f"(p = {p['agent_correct']['p_exact']}, not significant)")
    print(f"  Valid investigations: {p['valid']['first']} -> {p['valid']['second']} (p = {p['valid']['p_exact']})")
    print("\n  Conclusion: lean saves energy but cites evidence IDs that do not exist more often,"
          "\n  so the normal setting is kept when evidence quality matters.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("record_id", nargs="?", default="rec-7906dc")
    ap.add_argument("--replay", help="folder of a saved investigation, shown instead of a live run")
    ap.add_argument("--no-pause", action="store_true")
    a = ap.parse_args()
    PAUSE = not a.no_pause
    cfg = load_config()
    if a.replay:
        run_dir = os.path.abspath(a.replay)
        record = json.load(open(os.path.join(run_dir, "assessment.json"), encoding="utf-8"))["case_id"]
    else:
        record = a.record_id
    environment(cfg)
    held_out_event(record)
    if a.replay:
        replay(run_dir)
    else:
        run_dir = live_run(record, cfg)
    assessment(run_dir)
    validation(run_dir)
    comparison()
    print()
