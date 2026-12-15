"""Figure: energy and quality of the three setups on the 37 test cases (reads results/comparison.csv)."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

RES = Path(__file__).parent / "results"
t = pd.read_csv(RES / "comparison.csv")
INK, MUTED, BAR, REST = "#191919", "#666666", "#257de0", "#e1e0d9"
names = ["Baseline\nQwen3 14B", "Lean: 14B, no\nclosing summary", "Smaller model\nQwen3 8B"]
panels = [("mean_total_wh", "Energy per case (Wh)", 3.5, "{:.2f}"), ("correct", "Correct decisions (of 37)", 37, "{:.0f}"),
          ("valid", "Valid runs (of 37)", 37, "{:.0f}")]
plt.rcParams.update({"font.family": "sans-serif", "font.sans-serif": ["Segoe UI", "DejaVu Sans"], "font.size": 10})
fig, axes = plt.subplots(1, 3, figsize=(9, 2.5), sharey=True)
y = [2, 1, 0]
for ax, (col, title, top, fmt) in zip(axes, panels):
    if top == 37:
        ax.barh(y, [37] * 3, height=0.42, color=REST)          # the rest of the 37 cases
    ax.barh(y, t[col], height=0.42, color=BAR)
    for yi, v in zip(y, t[col]):
        ax.text(top * 1.03 if top == 37 else v + 0.07, yi, fmt.format(v), va="center", color=INK)
    ax.set_title(title, loc="left", fontsize=10, color=INK)
    ax.set_xlim(0, top * 1.15)
    ax.set_xticks([])
    ax.set_yticks(y, names, color=MUTED)
    ax.tick_params(length=0)
    for s in ("top", "right", "bottom"):
        ax.spines[s].set_visible(False)
    ax.spines["left"].set_color("#c3c2b7")
fig.tight_layout()
fig.savefig(RES / "comparison.png", dpi=200, facecolor="white")
