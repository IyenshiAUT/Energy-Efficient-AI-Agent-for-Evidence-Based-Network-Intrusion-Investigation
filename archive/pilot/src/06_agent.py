"""Parts 2, 3 and 4 of the second stage: the submitted agent, unchanged, on the temporal data.

    python src/06_agent.py measure --arm time --cases dev_cases --label dev_time      run the agent, record energy
    python src/06_agent.py score   --arm time --cases dev_cases --label dev_time      compare with the hidden labels
    python src/06_agent.py replay  part2_agent/runs/<label>/<investigation>           repeat every recorded tool call

The harness, tools, validator, fact check, replay and energy code are imported from the main project. This file only
gives them other data, another detector, and the prompt sentences that describe them.
"""
import argparse
import json
import sys
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent / "version1_csv"                  # the agent the pilot used
for d in ("part2_agent", "part3_justifications", "part4_evaluation"):
    sys.path.insert(0, str(REPO / d))
from agent import prompts as P  # noqa: E402
from agent import tools as T  # noqa: E402


class Resources(T.Resources):
    """Same helpers as the original class, other files. Labels are never read here."""

    def __init__(self, arm):
        card = json.load(open(ROOT / f"part1_detector/card_{arm}.json"))
        self.records = pd.read_csv(ROOT / "part2_agent/records.csv").set_index("record_id")
        self.features, self.text_features, self.codes, self.unseen = card["features"], [], {}, -1
        self.descriptions, self.reference = card["descriptions"], card["reference"]
        self.model = joblib.load(ROOT / f"part1_detector/detector_{arm}.joblib")
        self.model_id, self.algorithm = card["model_id"], card["algorithm"]
        self.classes = list(self.model.classes_)
        self._explainer = self._bm25 = None


def swap(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def setup(arm):
    """Point the agent at this detector. Every changed prompt sentence is listed here."""
    s = P.SYSTEM_PROMPT
    s = swap(s, "(a Zeek connection summary from a 5G O-RAN testbed)",
             "(a connection summary built from packet captures of a 5G O-RAN testbed)")
    s = swap(s, "targets port 80 and brute force targets port 21.", "targets port 123 and brute force targets ports 21 and 22.")
    s = swap(s, "(conn_state, history flags, packets and bytes in each direction, duration)",
             "(TCP flag counts, packets and bytes in each direction, duration"
             + (", recent activity)" if arm == "time" else ")"))
    a = s.index("   - Slowloris (slow HTTP DoS) is sometimes")
    b = s.index("   - A single flow has no context about other flows.")
    s = s[:a] + s[b:]                                   # this weakness was measured on the other detector
    if arm == "time":
        a, b = s.index("   - A single flow has no context"), s.index("4. If explain_prediction returns")
        s = s[:a] + """   - The prev_* and since_prev features describe the 10 seconds before this flow, for the same client and server. \
Many earlier flows to the same port fit a flood, or password guessing if the server accepted the connections; many \
different ports fit a port scan. No earlier flows does not prove that the flow is benign: it can be the first flow of \
an attack, or one long flood flow.
""" + s[b:]
    P.SYSTEM_PROMPT = s
    n = len(json.load(open(ROOT / f"part1_detector/card_{arm}.json"))["features"])
    d = T.TOOL_SCHEMAS[0]["function"]["parameters"]["properties"]["features"]
    d["description"] = swap(d["description"], "all 25 features", f"all {n} features")
    T.Resources = lambda record_set=None: Resources(arm)
    return s


def measure(a):
    import measure as M
    M.ROOT, M.WARMUP_CASE, M.Resources = ROOT, "val-00be01", T.Resources
    load = M.load_config
    M.load_config = lambda path=None, **kw: load(path, **{**kw, "output_dir": str(ROOT / "part2_agent/runs")})
    sys.argv = ["measure.py", "--cases", str(ROOT / f"part4_evaluation/{a.cases}.txt"), "--label", a.label]
    if a.lean:
        sys.argv.append("--no-closing-summary")
    M.main()


def score(a):
    """Runs score.py of the main project as if it were in this folder, so it reads and writes here."""
    p4 = ROOT / "part4_evaluation"
    cases = pd.read_csv(p4 / f"{a.cases}_with_labels.csv").rename(columns={f"pred_{a.arm}": "predicted_class"})
    summary = pd.read_csv(ROOT / f"part2_agent/runs/{a.label}/summary.csv")
    read = pd.read_csv
    pd.read_csv = lambda f, *x, **k: (cases.copy() if Path(f).name in ("cases_with_labels.csv", "dev_labels.csv") else
                                      summary.copy() if Path(f).name == "summary.csv" else read(f, *x, **k))
    sys.argv = ["score.py", a.label]
    code = (REPO / "part4_evaluation/score.py").read_text(encoding="utf-8")
    exec(compile(code, "score.py", "exec"), {"__file__": str(p4 / "score.py"), "__name__": "__main__"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["measure", "score", "replay", "prompt"])
    ap.add_argument("run_dir", nargs="?")
    ap.add_argument("--arm", choices=["notime", "time"], default="time")
    ap.add_argument("--cases", default="cases", choices=["cases", "dev_cases"])
    ap.add_argument("--label")
    ap.add_argument("--lean", action="store_true", help="no closing summary (the efficiency setting of Part 4)")
    a = ap.parse_args()
    if a.action == "replay":
        start = json.loads(open(Path(a.run_dir) / "trace.jsonl", encoding="utf-8").readline())
        a.arm = start["model_id"].split("-")[2]
    prompt = setup(a.arm)
    if a.action == "prompt":
        print(prompt)
    elif a.action == "replay":
        import rerun
        rerun.replay(a.run_dir)
    else:
        {"measure": measure, "score": score}[a.action](a)


if __name__ == "__main__":
    main()
