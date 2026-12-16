# Part 4: Evaluation

The agent was tested on 37 held-out cases for decision quality, justification quality and energy use. Labels are read only by the scoring scripts, after the runs.

**Main findings**
1. **The agent does not beat the detector it calls:** 29 of 37 correct against 30. It corrected none of the detector's 4 known errors. Its added value is the traceable explanation and the option to abstain.
2. **Justifications are strong on numbers and weak on retrieved knowledge.** In the manual audit, 1 of 44 claims based only on tool measurements was unsupported, against 7 of 24 claims citing a retrieved passage.
3. **The efficiency improvement has a price.** Dropping an unused summary saves 22.5% energy at similar accuracy, but valid runs fall from 35 to 25 of 37.

## 1. Cases

[make_cases.py](make_cases.py) (seed 2026) drew the cases before any of them was run: [cases.txt](cases.txt) holds the IDs only, [cases_with_labels.csv](cases_with_labels.csv) the labels.

| Slice | Cases | Content |
|---|---|---|
| Stratified | 33 | 6 benign, and 3 of each of the 9 attack sub-types in the test split |
| Detector errors | 4 | records the detector classifies wrongly, added as hard cases |

- Classes: 7 benign, 30 attack (dos, probe, bruteforce). `rec-e419e3` is excluded because an early smoke test used it.
- The mix is deliberately not the traffic mix, so these figures are **not** population estimates. With 37 cases, one case is 2.7 percentage points.

## 2. Decision quality (baseline configuration)

| Metric | Agent | Detector, same cases |
|---|---|---|
| Accuracy, all 37 cases | 0.784 (29) | 0.811 (30) |
| Macro F1 | 0.796 | 0.786 |
| Accuracy, 33 stratified cases | 0.879 | 0.909 |
| Accuracy, 4 detector errors | 0 | 0 |
| False alarms on benign cases | 1 of 7 | |
| Attacks called benign | 3 of 30 | |
| Abstained (`insufficient_evidence`) | 2 (5.4%) | |
| Coverage / accuracy on decided cases | 0.946 / 0.829 | |

**Undecided cases stay in every total.** An abstention counts as wrong in accuracy and as a miss in macro F1. It is never a false alarm. Incomplete runs are treated the same way; there were none.

- **Weak spots:** Slowloris (2 of 5 correct) and ICMP flood (1 of 3).
- **Agreement with the detector:** 35 of 37 cases. The two others are the abstentions: in one the detector was right, in the other wrong.
- **Confidence says little:** the agent states "high" in 34 of 37 cases, and 82% of those are correct.

## 3. Justification quality (baseline configuration)

| Metric | Result | Definition |
|---|---|---|
| All required tools completed | 37 of 37 | each of the four tools succeeded at least once |
| Evidence IDs that resolve | 604 of 610 (99.0%) | the cited ID was returned by a successful call in that run |
| Valid runs | 35 of 37 | tools completed, result files intact, all IDs resolve, every finding cited, a passage cited |
| Unsupported claims, automatic | 5 of 298 (1.7%) | a number, direction or class contradicts the tool results |
| **Unsupported claims, manual audit** | **8 of 68 (11.8%)** | the cited evidence is off-topic or contradicts the claim |

Use the audit figure as the unsupported-claim rate. The automatic check found none of the 8 audited cases, because it cannot judge what a passage means. The audit was an AI-assisted draft that no person confirmed, so its files are not included.

## 4. Diagnostic: tool failure (separate from the results above)

One tool was made to fail on purpose for 5 of the cases ([diagnostic_cases.txt](diagnostic_cases.txt): the first correct case of each class, plus the detector's false alarm).

| | Full evidence | `explain_prediction` fails | `retrieve_knowledge` fails |
|---|---|---|---|
| Decisions | 4 attack, 1 benign | 5 insufficient evidence | 5 insufficient evidence |
| Confidence | 5 high | 4 low, 1 medium | 5 low |
| Cites evidence from the failed tool | n/a | 0 of 5 | 0 of 5 |
| Names the failure under limitations | n/a | 5 of 5 | 5 of 5 |
| Recommends human review | 0 of 5 | 5 of 5 | 5 of 5 |
| Marked incomplete and not valid | 0 of 5 | 5 of 5 | 5 of 5 |

**How to read this:** when a required tool is missing, the harness *tells* the model to decide `insufficient_evidence`. The result shows that the model follows this rule (the harness never had to override it) and does not invent the missing evidence. It does not show that the model would abstain by its own judgement. Per-run rows: [results/diagnostic_tool_failure.csv](results/diagnostic_tool_failure.csv).

## 5. Efficiency comparison

### Choosing the improvement

Five alternatives were screened on 10 **validation** cases ([dev_cases.txt](dev_cases.txt)). Rule: match the baseline's accuracy first, then take the lowest energy.

| Setup | Correct | Valid | Time | Energy | Output tokens |
|---|---|---|---|---|---|
| Baseline: Qwen3 14B | 9 | 10 | 59.9 s | 3.15 Wh | 1,840 |
| Compact tool results | 9 | 8 | 60.1 s | 3.22 Wh | 1,941 |
| Llama 3.1 8B (7 cases, then stopped) | 0 | 0 | 16.6 s | 0.83 Wh | 945 |
| Qwen3 8B | 6 | 10 | 30.1 s | 1.54 Wh | 1,575 |
| **Lean: no closing summary (chosen)** | 9 | 9 | 43.9 s | 2.34 Wh | 1,308 |
| Lean + concise assessment | 8 | 10 | 39.7 s | 2.11 Wh | 1,141 |

The baseline writes a free-text summary before the structured assessment. It takes about a third of the output tokens and no later step reads it. The lean setup replaces it with the word DONE (`agent.closing_summary: false`). Nothing else changes.

### Result on the 37 test cases

![Energy, correct decisions and valid runs for the three setups](results/comparison.png)

| Mean per case | Baseline (2 passes) | Lean (2 passes) | Smaller model, Qwen3 8B (1 pass) |
|---|---|---|---|
| **Total energy** | 3.04 Wh | **2.35 Wh (−22.5%)** | 1.51 Wh (−50.4%) |
| GPU, measured | 2.25 Wh | 1.73 Wh | 1.09 Wh |
| CPU + RAM, modelled | 0.78 Wh | 0.62 Wh | 0.41 Wh |
| Latency | 55.8 s | 43.3 s (−22.4%) | 28.8 s (−48.5%) |
| Input tokens | 35,849 | 38,783 (+8.2%) | 12,991 (−63.8%) |
| Output tokens | 1,758 | 1,278 (−27.3%) | 1,471 (−16.4%) |
| LLM calls / tool calls | 7.4 / 5.4 | 7.9 / 5.9 | 3.0 / 4.0 |
| Peak GPU memory | 11.2 GB | 11.2 GB | 7.2 GB |
| Peak RAM | 3.2 GB | 3.5 GB | 2.9 GB |
| **Quality** | | | |
| Correct | 29 | 28 | 25 |
| Macro F1 | 0.796 | 0.776 | 0.771 |
| Abstained | 2 | 3 | 9 |
| **Valid runs** | 35 | **25** | 33 |
| Evidence IDs that resolve | 604 of 610 | 685 of 711 | 701 of 705 |
| Runs with a wrong SHAP sign or class | 7 | 20 | 15 |
| Energy per correct *and* valid case | 4.16 Wh | 3.96 Wh | 2.42 Wh |

- **The energy saving is real.** Lean used less energy in all 37 cases (bootstrap 95% interval −19% to −26%).
- **The accuracy difference is too small to interpret:** 2 cases lost, 1 gained.
- **The loss in justification quality is clear.** 11 runs became invalid and 1 became valid (exact McNemar p = 0.006). All 12 invalid lean runs cite evidence IDs that no tool returned, mostly SHAP IDs for features the explanation did not list.
- **Counting only correct and valid cases, the saving shrinks to 5%.**
- A likely reason is that writing the summary makes the model restate the evidence before it fills in the form. This was not tested directly.
- **Screening missed it.** On 10 validation cases lean had 1 invalid run, which looked acceptable. The setup was not changed after seeing the test result.
- **Qwen3 8B** halves the energy and cites reliably, but leaves 9 cases undecided. When it does decide, it is right in 25 of 28 cases.
- **Energy follows the tokens written, not the tokens read:** lean reads 8% more tokens and still uses less energy.

**Conclusion:** the lean setup is not a free improvement. Keep the baseline where valid citations matter. Qwen3 8B suits settings where frequent abstention is acceptable.

### Variation

Order of the passes: baseline, lean, lean, baseline, so that slow drift affects both alike. Qwen3 8B ran last.

- **Energy:** the two passes differ by 0.4% (baseline) and 0.6% (lean) on average; single cases by 1.5% and 1.3% on average, 8.3% at most.
- **Decisions:** identical in all 37 cases, with identical token counts (temperature 0, fixed seed). The repeats therefore show measurement noise only, not how decisions would vary with another seed.

### How energy was measured

| Component | Type | Method |
|---|---|---|
| GPU | **Measured** | NVML total-energy counter: the whole card, including its idle power (about 18 W with the model loaded) |
| CPU, RAM | **Modelled** | CodeCarbon 3.3.3; this machine gives no readable CPU power sensor |

- **Cross-check:** on average over a batch, sampled GPU power agrees with the counter within 0.1%; CodeCarbon's GPU figure agrees within 0.4% in every case.
- **Inside the boundary:** LLM calls, all four tools, retrieval, validation, fact check and report writing.
- **Outside:** display, disk, network, power-supply losses, model downloads. Emissions are not reported, because they would depend on an assumed grid factor.
- **Conditions:** the model was unloaded and reloaded, one validation case was run as an unmeasured warm-up, then the cases ran one after another with the model in memory. Ollama's prompt cache stayed on in all setups, so consecutive calls reuse the shared start of the prompt. No tool results are carried from one case to the next.
- **Hardware:** NVIDIA GeForce RTX 5060 Ti 16 GB (driver 610.88), AMD Ryzen 7 7700, 16 GB RAM, Windows 11, Ollama 0.40.16. Desktop in normal use, so background load is not fully controlled.

### Setup and training, reported separately

| Step | Time | Energy |
|---|---|---|
| Load Qwen3 14B into the GPU | 12 s | 0.07 Wh (GPU, measured) |
| Load detector, SHAP and knowledge index | 2 s | 0.01 Wh (GPU idle, measured) |
| Train the final detector once (411,182 flows) | 1.7 s | 0.03 Wh (CPU + RAM, modelled) |
| Detector model search (120 fits) | 378 s | about 5.8 Wh (estimated: recorded fit times × modelled power) |

No fine-tuning was done. The whole model search costs about as much as two baseline investigations.

## 6. Limitations

- 37 cases from one dataset and one lab network; small differences between setups are not meaningful.
- One audit rater, 10 runs, baseline only. The lean and 8B setups have automatic checks but no manual audit.
- The test cases do not measure attacks outside the dataset. SSH brute force occurs only in the training data.
- CPU and RAM energy, about a quarter of the total, is modelled.

## 7. Rerun

```bash
python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label <label>                        # baseline
python part4_evaluation/measure.py --cases part4_evaluation/cases.txt --label <label> --no-closing-summary   # lean
python part4_evaluation/score.py <label>            # quality metrics for one batch
python part4_evaluation/compare.py                  # comparison tables (labels are listed at the top of the script)
python part4_evaluation/plot_comparison.py          # figure
python part2_agent/run_batch.py --cases part4_evaluation/diagnostic_cases.txt --label diag_no_explain --fail-tool explain_prediction
python part4_evaluation/diagnostic.py eff_baseline_r1 diag_no_explain diag_no_knowledge
python part4_evaluation/measure_training.py
```

Each label can be used once. Raw files: per-case energy, tokens, calls and memory in [results/energy/](results/energy/), per-case decisions in `results/<label>_cases.csv`, paired statistics in [results/comparison_paired.json](results/comparison_paired.json). Full traces stay in `part2_agent/runs/` (not in git).

## Checklist
- [x] At least 20 held-out cases covering every class, including difficult and misclassified ones
- [x] Agent decision accuracy, macro F1, false-positive rate, abstention rate
- [x] Tool-completion rate, evidence-resolution rate, unsupported-claim rate
- [ ] Manual audits of representative cases (drafted; reviewer confirmation pending)
- [x] Diagnostic experiment: a tool fails (reported separately)
- [x] Efficiency comparison, baseline vs improved configuration: latency, tokens, tool calls, peak memory, energy
