"""Run several measured batches one after another, in a process that outlives the terminal.

    python part4_evaluation/run_queue.py "<cases file>|<label>|<extra measure.py options>" ...

Each batch writes part4_evaluation/logs/<label>.log. A failed batch is noted and the queue continues.
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for job in sys.argv[1:]:
    cases, label, extra = (job.split("|") + [""])[:3]
    with open(HERE / "logs" / f"{label}.log", "w", encoding="utf-8") as log:
        code = subprocess.run([sys.executable, "-W", "ignore", str(HERE / "measure.py"), "--cases", cases, "--label", label,
                               *extra.split()], cwd=HERE.parent, stdout=log, stderr=subprocess.STDOUT).returncode
        log.write(f"EXIT {code}\n")
