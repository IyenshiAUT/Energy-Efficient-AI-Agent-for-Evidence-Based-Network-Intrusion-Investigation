"""Execute a notebook in place with nbclient (run from part1_intrusion_detection/, e.g. python scripts/run_notebook.py 02_detector_training.ipynb)."""
import sys, time, nbformat
from nbclient import NotebookClient

path = sys.argv[1]
nb = nbformat.read(path, as_version=4)
t0 = time.time()
NotebookClient(nb, timeout=3600, kernel_name="python3", resources={"metadata": {"path": "."}}).execute()
nbformat.write(nb, path)
errors = [o for c in nb.cells if c.cell_type == "code" for o in c.get("outputs", []) if o.get("output_type") == "error"]
print(f"done in {time.time() - t0:.0f}s, errors: {len(errors)}")
