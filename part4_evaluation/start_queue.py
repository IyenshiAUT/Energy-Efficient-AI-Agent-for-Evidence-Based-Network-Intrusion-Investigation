"""Start run_queue.py detached from the terminal (same arguments). Run it with the project environment active,
so the detached process inherits the correct library paths."""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW | subprocess.CREATE_BREAKAWAY_FROM_JOB
args = [sys.executable, str(HERE / "run_queue.py"), *sys.argv[1:]]
kw = dict(cwd=HERE.parent, env={**os.environ, "PYTHONIOENCODING": "utf-8"}, stdin=subprocess.DEVNULL,
          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    p = subprocess.Popen(args, creationflags=flags, **kw)
except OSError:                       # the terminal does not allow breaking away from its job
    p = subprocess.Popen(args, creationflags=flags & ~subprocess.CREATE_BREAKAWAY_FROM_JOB, **kw)
    print("note: could not fully detach")
print("queue pid", p.pid)
