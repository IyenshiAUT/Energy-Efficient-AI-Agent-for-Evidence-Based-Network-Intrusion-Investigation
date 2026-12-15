# Part 3: Verifiable Justifications

Every investigation leaves a record from which each claim in the final assessment can be traced back to a tool call that actually ran, and the tool calls can be executed again.

The recording is done by the harness in [part2_agent/agent/](../part2_agent/agent/) while the investigation runs; this folder holds the rerun command, the documentation and the sample incident.

## 1. Evidence of tool execution

### What is recorded, and when

The harness ([harness.py](../part2_agent/agent/harness.py)) appends one JSON line to `trace.jsonl` **at the moment each event happens** (written and flushed immediately, never reconstructed afterwards).

| Event | Fields |
|---|---|
| `investigation_start` | investigation ID, record ID, full configuration, required tools, detector model ID |
| `llm_call` | call ID (`L1`, `L2`, …), purpose (investigate / final_assessment), model, start time, duration, prompt and output tokens, the model's text, the tool calls it requested |
| `tool_call` | investigation ID, **call ID** (`C1`, `C2`, …), tool, **purpose** stated by the model, **arguments**, **timestamp**, **status** (ok / invalid_input / error), **duration**, **result file** (`results/C<n>.json`), its **SHA-256**, the evidence IDs it produced, **`cached`** and `cache_origin` |
| `tool_call_refused` | a call refused because the tool-call budget was used up |
| `llm_error` | a failed LLM call (e.g. GPU out of memory) and the retry attempt |
| `harness_reminder` | the harness reminded the model of required tools still missing |
| `final_assessment`, `investigation_end` | parse errors, harness overrides, totals (time, calls, tokens), final status and stop reason |

Failed and refused calls stay in the trace with their status and error message.

### Evidence IDs

Every item a tool returns gets an evidence ID that names the call that produced it:

| Evidence | ID | Example |
|---|---|---|
| Observation (one feature of the record vs the benign reference) | `OBS<call>.<feature>` | `OBS1.conn_state` |
| Detector output | `DET<call>` | `DET2` |
| Explanation summary (class, scale, base value, shortcut check) | `SHAP<call>` | `SHAP3` |
| Feature contribution | `SHAP<call>.<feature>` | `SHAP3.dst_port` |
| Retrieved passage (with its corpus passage ID and source) | `KB<call>.<rank>` | `KB5.1` → `rfc4987#p012` |

The full results are preserved in `results/C<n>.json`, so every evidence ID can be inspected.

### Caching

If the model repeats an identical call (same tool, same arguments), the harness does not compute it again. It returns the earlier result and records the call with **`cached: true` and `cache_origin: C<n>`**; the result file points to the origin call. Cached calls count against the tool-call budget.

### Rerun command

```bash
# Replay: re-execute every recorded tool call with the same arguments and compare results (no LLM, deterministic)
python part3_justifications/rerun.py part2_agent/runs/<label>/<investigation_id>

# Full rerun: a new investigation of the same record with the stored configuration (LLM chooses again)
python part3_justifications/rerun.py part2_agent/runs/<label>/<investigation_id> --full
```

The replay writes `rerun_<timestamp>/` (replayed trace, results, `rerun_report.json`) inside the run folder and prints a table showing, for every call, the original and replayed status and whether the result is **byte-identical** (same SHA-256). Example from development case `val-929212`:

```
call  tool                 original       replay         identical  ms
C1    inspect_traffic      ok             ok             True       16
C2    run_detector         ok             ok             True       16
C3    explain_prediction   ok             ok             True       877
C4    retrieve_knowledge   ok             ok             True       21
C5    explain_prediction   ok             ok             True       2
C6    retrieve_knowledge   ok (cached)    cached         True       0  cached copy of C4
Required tools executed in replay: all True
Identical results: 6/6
```

A replay of the diagnostic run with a simulated tool failure reproduces the failed calls as failed (8/8 identical) and shows `explain_prediction: False`, matching the incomplete original.

### Validation ([validate.py](../part2_agent/agent/validate.py))

Run automatically after each investigation (`validation.json`), or by hand: `python -m agent.validate <run_dir>` from `part2_agent/`.

| Check | Fails when |
|---|---|
| Required tools completed | any of the four tools has no successful call |
| Result files intact | a result file is missing or its SHA-256 differs from the trace |
| Evidence IDs resolve | the assessment cites an ID that no successful tool call returned |
| Findings cited | a key finding has no evidence ID |
| Knowledge cited | the security interpretation cites no retrieved passage |

The validator reports `evidence_resolution_rate` (share of cited IDs that resolve) and lists cached calls with their origin. **It checks traceability, not truth**: a claim can cite a real evidence ID and still misstate it. That is what the fact check below is for.

## 2. Grounding the scientific justification

The final-assessment schema ([prompts.py](../part2_agent/agent/prompts.py)) has a field for each element the brief asks for, and the incident report shows each element next to the evidence it cites (values taken from the saved tool results, not from the model's text).

| Brief element | Assessment field | Evidence |
|---|---|---|
| **Observed behaviour**: values, supporting records, deviation from a documented benign reference | `observed_behaviour`, `key_findings` | `OBS…` items: value + percentile band / share among **benign training flows** (reference in `part1_intrusion_detection/models/benign_reference.json`) |
| **Model evidence**: supporting and opposing features, explained class, output scale | `model_evidence` {`explained_class`, `output_scale`, `supporting_features`, `opposing_features`, `summary`} | `SHAP…` items; the report adds that attributions describe the model, not the real-world cause |
| **Security interpretation** with passage ID and source | `security_interpretation` [claim + IDs] | `KB…` items, resolved in the report to passage ID, source title, publisher and URL |
| **Uncertainty**: benign alternatives, conflicting evidence, missing context; classifier score vs certainty | `alternative_explanations`, `conflicting_evidence`, `limitations`, `confidence`, `human_review_recommended` | The detector score (`DET…`) and the agent's `confidence` are separate fields; `insufficient_evidence` is a valid decision |

### Automatic fact check ([factcheck.py](../part2_agent/agent/factcheck.py))

Structural validation shows that a citation exists; the fact check tests whether **the claim agrees with what it cites**. It runs after each investigation (`factcheck.json`, summarised in the report).

| Rule | A claim is flagged when |
|---|---|
| `number` | it states a number that appears in **no** tool result of the investigation |
| `percentile` | it says "above the 95th" / "below the 5th percentile" but the cited observation does not |
| `comparison` | it calls a value high / low / unusual although the cited observation is "typical of benign traffic" (or the opposite) |
| `shap_sign` | it says a feature supports the class while the cited SHAP value opposes it (or the opposite) |
| `prediction` | it states a predicted class different from the cited detector output |
| `uncited` | it has no evidence ID |
| `citation` (reported separately, softer) | the number is correct but comes from a different evidence item than the one cited |

A claim failing any rule other than `citation` counts as **automatically unsupported**; `auto_unsupported_claim_rate` = unsupported claims / claims checked. The model-evidence block is also checked: the explained class must be one that was actually explained, and supporting / opposing features must match the SHAP signs.

The rules are deliberately conservative (they only flag what can be checked mechanically). Whether a retrieved passage really supports a security claim, and whether the reasoning is sound, is judged in the **manual audit** of Part 4.

**Fix on 15 December 2026:** the first version ignored numbers inside retrieved passages, so it wrongly flagged claims such as "FTP (21/TCP)" that quote a cited passage. Passage text is now included. Only the check changed, not the agent's output.

Test on earlier development runs: the checker flagged the known false claim "hist_resp_data = 0 … above the benign 95th percentile" (`percentile` rule) and a share (60.7%) that appeared in no evidence item, and separated three correct numbers cited from the wrong item as `citation` mismatches.

## 3. Final assessment and incident report

Each run produces:
- `assessment.json`: the machine-readable assessment (case ID, decision, suspected class, severity, confidence, key findings with evidence IDs, observed behaviour, model evidence, conflicting evidence, security interpretation with passage citations, alternative explanations, limitations, recommended response, human review, plus harness fields: investigation status, missing tools, stop reason, overrides, model IDs)
- `report.md`: the readable incident report, with the execution trace table (including each call's purpose), validation result and fact-check result

## Sample incident

[sample/](sample/) holds one complete investigation of the held-out test case `rec-f22193` (a TCP SYN flood; the label was not visible to the agent): `report.md`, `assessment.json`, `trace.jsonl`, `results/`, `validation.json`, `factcheck.json`, `messages.json` and the replay output. It is a copy of the run in the Part 4 batch `eff_baseline_r1`.

- **Outcome:** attack / dos, which is correct. The agent made six calls, including two follow-ups to test the runner-up class (explaining `probe` and searching for port-scan behaviour).
- **Checks:** validation passed (all cited IDs resolve), the automatic fact check flagged 0 of 8 claims, and the replay in `sample/rerun_*/` reproduced 6 of 6 tool results byte-identically.
- **Why this case:** it was picked by hand from the correct, valid runs because every section is filled in and the named mechanism matches the attack. It shows the format; it is not a typical or random case. Part 4 reports all 37.

Flaws in this report, found by reading it:
- It says `dst_port` gives "48.76% of the support". The contribution is +0.4876 probability; the tool's share of support is 60.6%. The fact check accepts the number because it does appear in the cited item.
- The flow was rejected (`REJ`: SYN answered by RST), so the half-open state described in the cited passages did not occur in this flow. A single flow like this also fits a SYN scan of a closed port.
- Confidence is "high" and no human review is recommended, although most of the model support comes from the port.

Replay the sample:

```bash
python part3_justifications/rerun.py part3_justifications/sample
```

## Checklist
- [x] Execution records generated by the harness as calls occur: investigation ID, call ID, tool, arguments, timestamp, status, duration, result file
- [x] Evidence IDs for observations, predictions, explanations and passages; underlying results preserved
- [x] Trace exported as JSONL; rerun command (replay and full) showing the required tools execute
- [x] Validator: required-tool completion and evidence-ID resolution; cached results marked with their origin
- [x] Automatic factual-support check (manual review in Part 4)
- [x] Justification grounded in observed behaviour, model evidence (class and scale), security knowledge (passage ID + source) and uncertainty
- [x] Structured assessment and readable incident report
- [x] Final sample incident from a held-out test case
