"""Agent harness: runs one investigation with a local Ollama model.

Responsibilities
- registers the tools and offers their schemas to the model; the model chooses tools, order and arguments
- keeps the investigation state (messages, evidence registry, counters)
- enforces budgets (tool calls, LLM calls, tokens, wall-clock time)
- records every LLM call and tool call in a JSONL trace as it happens, with full results saved to files
- asks for a structured final assessment, then validates it and renders an incident report
"""
import copy
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone

import yaml
from ollama import Client

from . import tools as T
from .prompts import (ASSESSMENT_SCHEMA, FINAL_TEMPLATE, REMINDER_TEMPLATE, SYSTEM_PROMPT, USER_TEMPLATE)
from .report import render_report
from .validate import validate_run

REPO = T.REPO


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def load_config(path=None, **overrides):
    cfg = yaml.safe_load(open(path or os.path.join(REPO, "part2_agent/config.yaml")))
    for dotted, value in overrides.items():          # e.g. {"llm.model": "qwen3:8b"}
        if value is None:
            continue
        node = cfg
        *parents, leaf = dotted.split(".")
        for p in parents:
            node = node[p]
        node[leaf] = value
    return cfg


class Trace:
    """Append-only JSONL trace; every line is written and flushed when the event happens."""

    def __init__(self, run_dir, investigation_id):
        self.dir = run_dir
        self.inv = investigation_id
        os.makedirs(os.path.join(run_dir, "results"), exist_ok=True)
        self.f = open(os.path.join(run_dir, "trace.jsonl"), "a", encoding="utf-8")

    def write(self, event, **fields):
        rec = {"investigation_id": self.inv, "event": event, "timestamp": now(), **fields}
        self.f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        self.f.flush()
        return rec

    def save_result(self, call_id, result):
        path = os.path.join("results", f"{call_id}.json")
        data = json.dumps(result, indent=2, ensure_ascii=False, default=str)
        open(os.path.join(self.dir, path), "w", encoding="utf-8").write(data)
        return path.replace(os.sep, "/"), hashlib.sha256(data.encode("utf-8")).hexdigest()

    def close(self):
        self.f.close()


def llm_view(result, compact):
    """What the model sees of a tool result (the full result is always saved to the trace)."""
    r = copy.deepcopy(result)
    for ev in r.get("evidence", []):
        ev.pop("record_id", None)
        if compact:
            ev.pop("benign_reference", None)
            ev.pop("description", None)
            if "text" in ev:
                words = ev["text"].split()
                ev["text"] = " ".join(words[:70]) + (" ..." if len(words) > 70 else "")
    return json.dumps(r, ensure_ascii=False, separators=(",", ":"), default=str)


class Investigation:
    def __init__(self, record_id, cfg, resources=None, label=None):
        self.cfg = cfg
        self.record_id = record_id
        self.res = resources or T.Resources("dev" if record_id.startswith("val-") else "test")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        self.id = f"inv-{record_id}-{stamp}-{uuid.uuid4().hex[:4]}"
        out = os.path.join(REPO, cfg["output_dir"], label or "", self.id)
        self.dir = out
        self.trace = Trace(out, self.id)
        self.client = Client(host=cfg["llm"]["host"])
        self.messages = [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": USER_TEMPLATE.format(record_id=record_id)}]
        self.evidence = {}             # evidence_id -> {"call_id", "tool", "item"}
        self.tool_status = {t: [] for t in T.REQUIRED_TOOLS}
        self.n_tool_calls = self.n_llm_calls = self.tokens_in = self.tokens_out = 0
        self.stop_reason = None
        self.unavailable = set()       # tools that failed max_tool_failures times (not retried again)

    # -- budgets ----------------------------------------------------------------------------------
    def budget_exceeded(self):
        b = self.cfg["budgets"]
        if time.perf_counter() - self.t0 > b["max_seconds"]:
            return "max_seconds"
        if self.n_llm_calls >= b["max_llm_calls"]:
            return "max_llm_calls"
        if self.tokens_in + self.tokens_out >= b["max_total_tokens"]:
            return "max_total_tokens"
        return None

    # -- one LLM call -----------------------------------------------------------------------------
    def chat(self, purpose, **kw):
        llm = self.cfg["llm"]
        t = time.perf_counter()
        start = now()
        resp = self.client.chat(model=llm["model"], messages=self.messages, options=llm["options"],
                                think=llm.get("think", False), **kw)
        dur = time.perf_counter() - t
        self.n_llm_calls += 1
        tin, tout = resp.prompt_eval_count or 0, resp.eval_count or 0
        self.tokens_in += tin
        self.tokens_out += tout
        msg = resp.message
        self.trace.write("llm_call", call_id=f"L{self.n_llm_calls}", purpose=purpose, model=llm["model"],
                         started=start, duration_ms=round(dur * 1000, 1), prompt_tokens=tin, output_tokens=tout,
                         content=msg.content,
                         tool_calls=[{"name": c.function.name, "arguments": c.function.arguments}
                                     for c in (msg.tool_calls or [])])
        return msg

    # -- one tool call ----------------------------------------------------------------------------
    def call_tool(self, name, args):
        self.n_tool_calls += 1
        call_id = f"C{self.n_tool_calls}"
        start, t = now(), time.perf_counter()
        status, result = "ok", None
        try:
            if name in self.unavailable:
                raise T.ToolError(f"{name} is unavailable after repeated failures; do not call it again. "
                                  "Conclude with the evidence you have and state the missing evidence as a limitation.")
            if name not in T.TOOLS:
                raise T.InvalidInput(f"unknown tool {name!r}; available: {list(T.TOOLS)}")
            if name in self.cfg["tools"].get("fail_tools", []):
                raise T.ToolError(f"{name} is unavailable (simulated failure for the diagnostic experiment)")
            args = dict(args or {})
            result = T.TOOLS[name](self.res, self.n_tool_calls, **args)
        except T.InvalidInput as e:
            status, result = "invalid_input", {"error": str(e)}
        except TypeError as e:                        # wrong argument names
            status, result = "invalid_input", {"error": f"bad arguments: {e}"}
        except T.ToolError as e:
            status, result = "error", {"error": str(e)}
        except Exception as e:                        # unexpected failure inside a tool
            status, result = "error", {"error": f"{type(e).__name__}: {e}"}
        dur = time.perf_counter() - t
        path, digest = self.trace.save_result(call_id, result)
        ev_ids = [ev["evidence_id"] for ev in result.get("evidence", [])] if status == "ok" else []
        for ev in result.get("evidence", []) if status == "ok" else []:
            self.evidence[ev["evidence_id"]] = {"call_id": call_id, "tool": name, "item": ev}
        if name in self.tool_status:
            self.tool_status[name].append(status)
            if self.tool_status[name].count("error") >= self.cfg["budgets"].get("max_tool_failures", 2):
                self.unavailable.add(name)
        self.trace.write("tool_call", call_id=call_id, tool=name, arguments=args, started=start, status=status,
                         duration_ms=round(dur * 1000, 1), result_file=path, result_sha256=digest,
                         evidence_ids=ev_ids, cached=False)
        content = llm_view(result, self.cfg["tools"].get("compact_results", False)) if status == "ok" \
            else json.dumps({"status": status, **result})
        self.messages.append({"role": "tool", "tool_name": name, "content": f"[{call_id} {status}] {content}"})

    def evidence_summary(self):
        """Compact list of the available evidence IDs, grouped by tool call (avoids priming long ID lists)."""
        by_call = {}
        for eid, e in self.evidence.items():
            by_call.setdefault((e["call_id"], e["tool"]), []).append(eid)
        parts = []
        for (call, tool), ids in by_call.items():
            if len(ids) > 8 and "." in ids[0]:
                prefix = ids[0].split(".")[0]
                parts.append(f"{tool} ({call}): {prefix}.<feature> for {len(ids)} features")
            else:
                parts.append(f"{tool} ({call}): {', '.join(ids)}")
        return "; ".join(parts) or "(none)"

    def missing_tools(self):
        return [t for t, s in self.tool_status.items() if "ok" not in s]

    # -- main loop --------------------------------------------------------------------------------
    def run(self):
        self.t0 = time.perf_counter()
        b = self.cfg["budgets"]
        self.trace.write("investigation_start", record_id=self.record_id, config=self.cfg,
                         required_tools=T.REQUIRED_TOOLS, model_id=self.res.model_id)
        reminders = 0
        while True:
            reason = self.budget_exceeded()
            if reason:
                self.stop_reason = f"budget_exhausted:{reason}"
                break
            msg = self.chat("investigate", tools=T.TOOL_SCHEMAS)
            self.messages.append(msg)
            if msg.tool_calls:
                for c in msg.tool_calls:
                    if self.n_tool_calls >= b["max_tool_calls"]:
                        self.messages.append({"role": "tool", "tool_name": c.function.name,
                                              "content": "[refused] tool-call budget exhausted"})
                        self.trace.write("tool_call_refused", tool=c.function.name,
                                         arguments=c.function.arguments, reason="max_tool_calls")
                        self.stop_reason = "budget_exhausted:max_tool_calls"
                        continue
                    self.call_tool(c.function.name, c.function.arguments)
                if self.stop_reason:
                    break
                continue
            missing = self.missing_tools()
            retryable = [t for t in missing if t not in self.unavailable]
            if retryable and reminders < b["max_reminders"]:
                reminders += 1
                note = REMINDER_TEMPLATE.format(missing=", ".join(retryable))
                self.messages.append({"role": "user", "content": note})
                self.trace.write("harness_reminder", missing=retryable)
                continue
            self.stop_reason = "agent_finished" if not missing else "agent_finished_incomplete"
            break
        return self.finish()

    def finish(self):
        missing = self.missing_tools()
        complete = not missing
        status_note = ""
        if not complete:
            status_note = (f"IMPORTANT: required evidence is missing ({', '.join(missing)} did not succeed). "
                           "The investigation is incomplete, so the decision must be insufficient_evidence; "
                           "state what is missing under limitations.")
        if self.stop_reason and self.stop_reason.startswith("budget"):
            status_note += f" The investigation stopped because a budget was exhausted ({self.stop_reason})."
        self.messages.append({"role": "user", "content": FINAL_TEMPLATE.format(
            evidence_ids=self.evidence_summary(), status_note=status_note)})
        assessment, parse_error = None, None
        try:
            msg = self.chat("final_assessment", format=ASSESSMENT_SCHEMA)
            assessment = json.loads(msg.content)
        except Exception as e:
            parse_error = f"{type(e).__name__}: {e}"
        if assessment is None:
            assessment = {"decision": "insufficient_evidence", "suspected_class": "none", "severity": "none",
                          "confidence": "low", "summary": "The final assessment could not be produced.",
                          "key_findings": [], "observed_behaviour": "", "model_evidence": "",
                          "security_interpretation": [], "alternative_explanations": [],
                          "limitations": [f"Final assessment generation failed: {parse_error}"],
                          "recommended_response": "Human review.", "human_review_recommended": True}
        overrides = []
        if not complete and assessment["decision"] != "insufficient_evidence":
            overrides.append(f"decision {assessment['decision']!r} -> 'insufficient_evidence' (required tools missing: {missing})")
            assessment["decision"] = "insufficient_evidence"
            assessment["human_review_recommended"] = True
        elapsed = time.perf_counter() - self.t0
        assessment = {"case_id": self.record_id, "investigation_id": self.id, **assessment,
                      "investigation_status": "complete" if complete else "incomplete",
                      "missing_required_tools": missing, "stop_reason": self.stop_reason,
                      "harness_overrides": overrides, "model": self.cfg["llm"]["model"],
                      "detector_model_id": self.res.model_id}
        json.dump(assessment, open(os.path.join(self.dir, "assessment.json"), "w", encoding="utf-8"), indent=2)
        stats = {"seconds": round(elapsed, 2), "llm_calls": self.n_llm_calls, "tool_calls": self.n_tool_calls,
                 "prompt_tokens": self.tokens_in, "output_tokens": self.tokens_out}
        self.trace.write("final_assessment", assessment_file="assessment.json", parse_error=parse_error,
                         overrides=overrides, **stats)
        self.trace.write("investigation_end", status=assessment["investigation_status"], stop_reason=self.stop_reason, **stats)
        self.trace.close()
        json.dump([m if isinstance(m, dict) else m.model_dump(exclude_none=True) for m in self.messages],
                  open(os.path.join(self.dir, "messages.json"), "w", encoding="utf-8"), indent=2, default=str)
        validation = validate_run(self.dir)
        open(os.path.join(self.dir, "report.md"), "w", encoding="utf-8").write(render_report(self.dir))
        return {"run_dir": self.dir, "assessment": assessment, "validation": validation, "stats": stats}
