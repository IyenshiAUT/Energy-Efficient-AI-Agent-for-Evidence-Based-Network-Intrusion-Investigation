# Agent runs behind the reported results

Each `inv-<record>-<time>-<id>/` folder is one investigation, written by the harness while it ran:
`trace.jsonl` (every model and tool call), `results/C<n>.json` (stored tool output), `assessment.json`,
`report.md`, `validation.json`, `factcheck.json` and `messages.json`. Each batch folder also has `summary.csv`.

All runs use the 30 test cases in [../../part4_evaluation/cases.txt](../../part4_evaluation/cases.txt) and the detector of the second fit (PROTOCOL.md, change 10).

| Folder | Configuration | Used for |
|---|---|---|
| `time_r1/`, `time_r2/` | Normal agent, detector with history features (baseline) | Agent evaluation, manual audit (`time_r1`), repeat run |
| `lean_r1/`, `lean_r2/` | Lean agent (no free-text summary) | Efficiency comparison, repeat run |
| `notime_r1/` | Normal agent, detector without history features | H2 comparison |
| `*_warmup/` | One warm-up case before each batch | Not scored; warm-up is reported separately |
| `fail_explain/`, `fail_knowledge/` | `explain_prediction` or `retrieve_knowledge` disabled, 8 cases each | Diagnostic tool-failure experiment |

Scores, energy logs and comparisons computed from these runs are in [../../part4_evaluation/results/](../../part4_evaluation/results/).
Development runs, the runs of the first fit (summarised in `part4_evaluation/results/first_fit/`) and demo runs are not kept here.
The live demo run shown in the report appendix is in [../../part5_demo/demo_run/](../../part5_demo/demo_run/).
