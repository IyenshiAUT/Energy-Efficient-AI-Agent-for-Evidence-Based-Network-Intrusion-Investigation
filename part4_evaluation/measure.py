"""Run a batch of investigations and record latency, tokens, calls, peak memory and energy for each one.

    python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label time_r1
    python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label lean_r1 --no-closing-summary

The agent harness is not changed: Investigation.run() is wrapped from outside, so the LLM, all tools, retrieval,
validation and report writing are inside the measured boundary.

Energy
- gpu_wh       MEASURED: difference of the GPU's own energy counter (NVML), whole card including its idle power
- cpu_wh       MODELLED by CodeCarbon (no CPU power sensor is readable on this Windows/AMD machine)
- ram_wh       MODELLED by CodeCarbon
- cc_gpu_wh    CodeCarbon's GPU figure, kept as a cross-check of gpu_wh
Not included: display, disk, network, power-supply losses, model download.
Emissions are not reported: they would be the energy multiplied by an assumed grid factor.

Memory
- peak_vram_mb whole-card memory in use (sampled)
- peak_ram_mb  resident memory of this Python process plus all Ollama processes (sampled)

Before measuring, the model is unloaded and loaded again (cold-load cost, reported as setup), one development case
is run as an unmeasured warm-up, and the GPU's idle power with the model loaded is recorded.
"""
import argparse
import csv
import json
import logging
import os
import platform
import sys
import threading
import time
from pathlib import Path

import psutil
import pynvml
from ollama import Client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "part2_agent"))
from agent.harness import Investigation, load_config  # noqa: E402
from agent.tools import Resources  # noqa: E402

logging.getLogger("codecarbon").disabled = True
from codecarbon import OfflineEmissionsTracker  # noqa: E402

WARMUP_CASE = (ROOT / "part4_evaluation/dev_cases.txt").read_text().split()[0]


class Meter:
    """Energy counter plus a background thread that samples memory and power five times per second."""

    def __init__(self):
        """Connect to the first GPU and to this process."""
        pynvml.nvmlInit()
        self.gpu = pynvml.nvmlDeviceGetHandleByIndex(0)
        self.me = psutil.Process()

    def gpu_wh(self):
        """Energy counter of the GPU in Wh."""
        return pynvml.nvmlDeviceGetTotalEnergyConsumption(self.gpu) / 3.6e6      # mJ -> Wh

    def ram_mb(self):
        """Memory used now by this process and by Ollama, in MB."""
        total = self.me.memory_info().rss
        for p in self.procs:
            try:
                total += p.memory_info().rss
            except psutil.Error:
                pass
        return total / 2**20

    def _sample(self):
        """Background loop: note memory and GPU power every 0.2 seconds."""
        while not self.stop_flag.is_set():
            self.vram.append(pynvml.nvmlDeviceGetMemoryInfo(self.gpu).used / 2**20)
            self.power.append(pynvml.nvmlDeviceGetPowerUsage(self.gpu) / 1000)
            self.ram.append(self.ram_mb())
            self.stop_flag.wait(0.2)

    def start(self):
        """Start a measurement."""
        self.procs = [p for p in psutil.process_iter(["name"])
                      if any(s in (p.info["name"] or "").lower() for s in ("ollama", "llama-server"))]
        self.vram, self.power, self.ram = [], [], []
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._sample, daemon=True)
        self.e0, self.t0 = self.gpu_wh(), time.perf_counter()
        self.thread.start()

    def stop(self):
        """End the measurement and return time, energy and peak memory."""
        secs, wh = time.perf_counter() - self.t0, self.gpu_wh() - self.e0
        self.stop_flag.set()
        self.thread.join()
        return {"wall_s": round(secs, 2), "gpu_wh": round(wh, 5),
                "gpu_wh_from_power": round(sum(self.power) / len(self.power) * secs / 3600, 5),
                "mean_gpu_w": round(sum(self.power) / len(self.power), 1),
                "peak_vram_mb": round(max(self.vram)), "peak_ram_mb": round(max(self.ram))}


def main():
    """Measure the setup first, then every case, and save the results after each case."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--config")
    ap.add_argument("--model")
    ap.add_argument("--detector", choices=["time", "notime_tree"])
    ap.add_argument("--compact", action="store_true")
    ap.add_argument("--no-closing-summary", action="store_true")
    ap.add_argument("--concise", action="store_true")
    a = ap.parse_args()
    # The cases, and the settings from config.yaml changed by the options above
    ids = [l.strip() for l in open(a.cases) if l.strip() and not l.startswith("#")]
    cfg = load_config(a.config, **{"llm.model": a.model, "detector": a.detector, "tools.compact_results": True if a.compact else None,
                                   "agent.closing_summary": False if a.no_closing_summary else None,
                                   "agent.concise_assessment": True if a.concise else None})
    out = ROOT / "part4_evaluation/results/energy"
    out.mkdir(parents=True, exist_ok=True)
    runs = ROOT / cfg["output_dir"] / a.label
    if (runs / "summary.csv").exists():
        sys.exit(f"label {a.label} already used; choose another")       # never mix two batches

    # Meter: GPU energy and memory. Tracker: CPU and memory energy (modelled)
    meter = Meter()
    tracker = OfflineEmissionsTracker(country_iso_code="IRL", measure_power_secs=1, save_to_file=False,
                                      log_level="critical", allow_multiple_runs=True)
    client = Client(host=cfg["llm"]["host"])

    # Setup costs (once per session, not part of an investigation)
    for m in client.ps().models:
        client.generate(model=m.model, keep_alive=0)                    # unload, so the load below is cold
    time.sleep(5)
    meter.start()
    client.generate(model=cfg["llm"]["model"], keep_alive="60m", options=cfg["llm"]["options"])
    load = meter.stop()
    meter.start()
    resources = Resources(cfg["detector"])
    res_load = meter.stop()
    # One warm-up case, then 30 seconds of idle power
    warm = Investigation(WARMUP_CASE, cfg, resources=resources, label=a.label + "_warmup").run()
    time.sleep(10)
    meter.start()
    time.sleep(30)
    idle = meter.stop()

    rows, t_batch, e_batch = [], time.perf_counter(), meter.gpu_wh()
    # Measure each investigation on its own
    for i, rid in enumerate(ids, 1):
        tracker.start_task(f"{i}-{rid}")
        meter.start()
        error, res = "", None
        try:
            res = Investigation(rid, cfg, resources=resources, label=a.label).run()
        except Exception as e:                                          # keep the failed case in the table
            error = f"{type(e).__name__}: {e}"
        m = meter.stop()
        cc = tracker.stop_task()
        # Default values, kept if the run failed
        row = {"record_id": rid, "decision": "run_error", "suspected_class": "none", "severity": "none",
               "confidence": "none", "status": "error", "valid": False, "evidence_resolution": 0.0, "seconds": m["wall_s"],
               "llm_calls": 0, "tool_calls": 0, "prompt_tokens": 0, "output_tokens": 0, "run_dir": ""}
        # Fill in the results of the run
        if res:
            s, v = res["assessment"], res["validation"]
            row.update(decision=s["decision"], suspected_class=s["suspected_class"], severity=s["severity"],
                       confidence=s["confidence"], status=s["investigation_status"], valid=v["valid"],
                       evidence_resolution=v["evidence_resolution_rate"], **res["stats"],
                       run_dir=os.path.relpath(res["run_dir"], ROOT))
        row.update(m, cc_gpu_wh=round(cc.gpu_energy * 1000, 5), cpu_wh=round(cc.cpu_energy * 1000, 5),
                   ram_wh=round(cc.ram_energy * 1000, 5), error=error)
        # Total energy = GPU + CPU + memory
        row["total_wh"] = round(row["gpu_wh"] + row["cpu_wh"] + row["ram_wh"], 5)
        rows.append(row)
        for path in (out / f"{a.label}.csv", runs / "summary.csv"):     # rewritten after every case
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
        print(f"{i}/{len(ids)} {rid} {row['decision']}/{row['suspected_class']} valid={row['valid']} "
              f"{m['wall_s']}s {m['gpu_wh']:.3f} Wh GPU {error}", flush=True)

    # Save settings, hardware and setup cost
    meta = {"label": a.label, "config": cfg, "n_cases": len(ids),
            "hardware": {"gpu": pynvml.nvmlDeviceGetName(meter.gpu), "driver": pynvml.nvmlSystemGetDriverVersion(),
                         "cpu": platform.processor(), "cpu_codecarbon": cc.cpu_model,
                         "ram_gb": round(psutil.virtual_memory().total / 2**30, 1), "os": platform.platform()},
            "codecarbon": {"version": cc.codecarbon_version, "cpu_power_w_last": cc.cpu_power, "ram_power_w_last": cc.ram_power},
            "setup": {"model_cold_load": load, "resources_load": res_load, "warmup_case": warm["stats"]},
            "idle_gpu_w_model_loaded": idle["mean_gpu_w"],
            "batch_seconds": round(time.perf_counter() - t_batch, 1),
            "batch_gpu_wh": round(meter.gpu_wh() - e_batch, 4),
            "models_loaded": [{"model": x.model, "size": x.size, "size_vram": x.size_vram} for x in client.ps().models]}
    json.dump(meta, open(out / f"{a.label}_meta.json", "w"), indent=2, default=str)
    n = len(rows)
    print(f"mean per case: {sum(r['wall_s'] for r in rows)/n:.1f}s  GPU {sum(r['gpu_wh'] for r in rows)/n:.3f} Wh  "
          f"total {sum(r['total_wh'] for r in rows)/n:.3f} Wh")


if __name__ == "__main__":
    main()
