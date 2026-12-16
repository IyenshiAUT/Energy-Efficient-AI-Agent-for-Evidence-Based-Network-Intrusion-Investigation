# Part 2: Tool-Using Agent

A locally run, open-weight LLM agent that investigates one network-flow alert by choosing and calling four tools, then returns a structured assessment that cites the evidence it obtained.

**Walkthrough:** [03_agent_walkthrough.ipynb](03_agent_walkthrough.ipynb) follows one alert through the four tools and the final assessment. It runs without a GPU.

## Quick start

```bash
pip install -r requirements.txt                 # from the repository root
ollama pull qwen3:14b                           # local model (9.3 GB)
python part2_agent/knowledge/build_corpus.py    # only if knowledge/passages.jsonl is missing
python part2_agent/run_investigation.py rec-7906dc                       # one investigation
python part2_agent/run_investigation.py val-a9ccb6 --fail-tool explain_prediction   # diagnostic: tool failure
python part2_agent/run_batch.py val-a9ccb6 val-d48e72 --label demo       # several cases + summary.csv
```

Record IDs starting with `rec-` are **test** records (held out for the Part 4 evaluation). IDs starting with `val-` come from training and validation recordings and are used only for development.

Each run writes a folder `part2_agent/runs/<label>/<investigation_id>/`:

| File | Contents |
|---|---|
| `trace.jsonl` | One line per event, written as it happens: start, every LLM call, every tool call, reminders, final assessment, end |
| `results/C<n>.json` | Full result of each tool call (its SHA-256 is recorded in the trace) |
| `assessment.json` | Structured final assessment |
| `report.md` | Readable incident report; values next to each citation come from the saved tool results |
| `validation.json` | Validator output (required tools, evidence resolution, result-file integrity, cached calls) |
| `factcheck.json` | Automatic factual-support check of every claim (see Part 3) |
| `messages.json` | The full conversation with the model, for audit |

## Investigation objective

Given one alert (a flow record ID), decide **attack**, **benign** or **insufficient_evidence**, name the suspected class (dos, probe, bruteforce) when supported, and justify the decision with observations, model explanations and security knowledge that were actually returned by tools in this investigation.

## Architecture

```
                         ┌─────────────── harness (agent/harness.py) ───────────────┐
 alert: record ID  ───►  │ state: messages, evidence registry, budgets, counters     │
                         │                                                           │
                         │   ┌──────────┐ tool calls ┌──────────────────────────┐    │
                         │   │ Qwen3-14B│ ─────────► │ inspect_traffic          │    │
                         │   │ (Ollama, │            │ run_detector             │    │
                         │   │  local)  │ ◄───────── │ explain_prediction (SHAP)│    │
                         │   └──────────┘  results   │ retrieve_knowledge (BM25)│    │
                         │        │       + evidence IDs └──────────────────────┘    │
                         │        ▼ (no more calls)                                  │
                         │  final assessment (JSON schema, constrained decoding)     │
                         └────────┬──────────────────────────────────────────────────┘
                                  ▼
             trace.jsonl + results/  ─►  validator  ─►  report.md
```

The model chooses which tools to call, in which order and with which arguments, and whether to make follow-up calls (for example explaining an alternative class, or searching for a specific mechanism). The harness does not script the order; it only executes calls, enforces budgets and checks that the required tools succeeded.

## Tools ([agent/tools.py](agent/tools.py))

All tools read only label-free inputs: [records.csv](records.csv), the Part 1 detector files and the knowledge corpus. The label files are never opened by the agent.

| Tool | Input | Returns (each item has an evidence ID) |
|---|---|---|
| `inspect_traffic` | `record_id`, optional `features` list | `OBS<n>.<feature>`: observed value and comparison with the benign reference (percentiles of benign flows; share of benign flows for 0/1 flags) |
| `run_detector` | `record_id` | `DET<n>`: predicted class, four class scores, runner-up class, model ID `dt-packets-time-v2` |
| `explain_prediction` | `record_id`, optional `target_class`, `top_k` | `SHAP<n>`: target class, output scale (probability), base value, score, sum check, share of support from `dst_port` with a shortcut warning above 50%; `SHAP<n>.<feature>`: value, contribution, supports/opposes |
| `retrieve_knowledge` | `query`, optional `top_k` (1–5) | `KB<n>.<rank>`: passage ID, source title, publisher, URL, section, BM25 score, passage text |

`<n>` is the tool-call number, so every evidence ID points to exactly one call.

Every tool call also carries a **`purpose`** argument (one sentence from the model saying what the call should find out). The harness records it in the trace and does not pass it to the tool, so each additional call has a stated investigative purpose that can be audited.

## Final assessment format ([agent/prompts.py](agent/prompts.py))

Produced with Ollama's structured output (JSON schema enforced during decoding):

`decision` (attack / benign / insufficient_evidence) · `suspected_class` · `severity` · `confidence` (the agent's confidence, distinct from the detector score) · `summary` · `key_findings` [finding + evidence IDs] · `observed_behaviour` · `model_evidence` {explained class, output scale, supporting and opposing SHAP evidence IDs, summary} · `conflicting_evidence` · `security_interpretation` [claim + evidence IDs including KB passages] · `alternative_explanations` · `limitations` · `recommended_response` · `human_review_recommended`.

The harness adds `case_id`, `investigation_id`, `investigation_status`, `missing_required_tools`, `stop_reason`, `harness_overrides`, the LLM and the detector model IDs.

## Limits and failure behaviour ([config.yaml](config.yaml))

| Limit | Value | When reached |
|---|---|---|
| Tool calls | 12 | Further calls are refused and logged; the agent goes to the final assessment |
| LLM calls | 16 | Investigation stops; final assessment is requested |
| Tokens (prompt + output) | 80,000 | Same |
| Wall-clock time | 300 s | Same |
| Output tokens per LLM call | 2,048 | The assessment schema also caps list and text lengths |
| Reminders | 2 | If the model stops before every required tool has succeeded, it is reminded which tools are missing |
| Failures per tool | 2 | The tool is marked unavailable; later calls are refused with an explanation |
| Identical repeated call | n/a | Not recomputed: the earlier result is returned, logged as `cached: true` with `cache_origin`, and counted against the tool-call budget |
| LLM server error (e.g. GPU out of memory) | 1 retry | Logged as `llm_error`; retried once after 5 s |

- **Invalid input** (unknown record ID, unknown feature or class, wrong argument names): the call is logged with status `invalid_input` and the error is returned to the model, which may correct the arguments.
- **Tool failure**: status `error`, the error message is returned to the model. After two failures the tool is not retried.
- **Incomplete investigation**: if any required tool never succeeded, the investigation is marked `incomplete`, the final prompt instructs the model to decide `insufficient_evidence`, and the harness overrides any other decision (recorded in `harness_overrides`).
- **Unparseable final output**: a fallback assessment with `insufficient_evidence` and the parse error under limitations.

## Models and settings

| Component | Model | Licence | Details |
|---|---|---|---|
| Agent LLM | **[Qwen3-14B](https://huggingface.co/Qwen/Qwen3-14B)** via Ollama tag [`qwen3:14b`](https://ollama.com/library/qwen3:14b) (digest `bdbd181c33f2`) | Apache 2.0 | 14.8 B parameters, Q4_K_M quantisation, 9.3 GB; thinking mode off |
| Detector | Decision tree `dt-packets-time-v2` ([Part 1](../part1_intrusion_detection/README.md)), fitted on training data only | own work | 7 KB |
| Explanations | SHAP `TreeExplainer` | MIT | exact, tree-path-dependent, probability scale |
| Retrieval | BM25 Okapi (`rank-bm25`) | Apache 2.0 | keyword retrieval, no embedding model needed |

Generation settings: temperature 0, seed 42, context 12,288 tokens (single calls reached 12,311 tokens in one case and stayed below in all others; reduced from 16,384 after a GPU out-of-memory error with other applications open), max 2,048 output tokens per call. Ollama server 0.40.16, Python client 0.6.5.

**Hardware:** AMD 8-core CPU (Family 25 Model 97), 16 GB RAM, NVIDIA GeForce RTX 5060 Ti 16 GB (driver 610.88), Windows 11. The model runs entirely on the local GPU.

**Efficiency options** (Part 4; the values in [config.yaml](config.yaml) are the baseline):

| Option | Baseline | Effect when changed |
|---|---|---|
| `agent.closing_summary` | `true` | `false`: the model ends the tool phase with the word DONE instead of a free-text summary. Less energy, but more invented evidence IDs (see [Part 4](../part4_evaluation/README.md)) |
| `agent.concise_assessment` | `false` | `true`: asks for shorter sentences; all fields stay required |
| `tools.compact_results` | `false` | `true`: shorter tool results are sent to the model; full results are still saved |
| `llm.model` | `qwen3:14b` | Any other local Ollama model; `qwen3:8b` was tested in [Version 1](../archive/version1_csv/part4_evaluation/README.md) |
| `detector` | `time` | `notime_tree`: the same detector without history features, for comparison |

The system prompt names the detector's **known weaknesses**: reliance on the port, floods that are one long connection, Slowloris, and normal clients that retry a refused connection. They were measured on validation recordings only ([validation_by_recording.csv](../part1_intrusion_detection/results/validation_by_recording.csv)), so the agent checks them instead of trusting the detector score.

## Agent inputs
The agent uses the current detector, fitted on training data only. The detector of the first runs (`dt-packets-time-v1`, `models/first_fit/`) is kept so that those runs can be replayed.

[prepare_inputs.py](prepare_inputs.py) writes everything the agent needs from Part 1: a card per detector (feature names, descriptions, benign reference), the flow records without labels, and the case lists of Part 4.

## Knowledge collection ([knowledge/](knowledge/))

386 passages of about 150 words from 10 public sources, built by [knowledge/build_corpus.py](knowledge/build_corpus.py) (downloads cached in `knowledge/raw/`, not in git). Sources and retrieval dates are in [knowledge/sources.json](knowledge/sources.json).

| Source ID | Source | Publisher | Passages |
|---|---|---|---|
| `mitre-attack` | MITRE ATT&CK techniques T1046, T1595(.001), T1498(.001), T1499(.001/.002), T1110(.001/.003), T1021.004 | MITRE | 24 |
| `rfc4987` | RFC 4987: TCP SYN Flooding Attacks and Common Mitigations | IETF | 43 |
| `rfc4732` | RFC 4732: Internet Denial-of-Service Considerations | IETF/IAB | 103 |
| `zeek-conn` | Zeek conn.log field definitions (`conn_state`, `history`, bytes, packets) | Zeek Project | 13 |
| `nmap-scan` | Nmap Reference Guide: Port Scanning Techniques | Nmap Project | 53 |
| `nmap-os` | Nmap Reference Guide: OS Detection | Nmap Project | 8 |
| `cisa-dos` | Understanding Denial-of-Service Attacks | CISA | 9 |
| `owasp-bruteforce` | Brute Force Attack | OWASP | 6 |
| `nist-800-61r3` | SP 800-61r3: Incident Response Recommendations (2025) | NIST | 94 |
| `shap-2017` | Lundberg & Lee (2017), A Unified Approach to Interpreting Model Predictions | NeurIPS | 33 |

## Development notes

The harness was developed in [Version 1](../archive/version1_csv/part2_agent/README.md). For this data only the prompt sentences about the data and the detector's weaknesses changed. They were checked on 21 training and validation cases (21 of 21 correct and valid) and then frozen. One sentence was corrected later, before the final runs: SYN and ACK floods in the training part target port 123 only.

Issues found during development in Version 1 and how they were fixed:

| Issue | Fix |
|---|---|
| Final JSON looped over evidence IDs until the output limit | Schema caps (max 4 IDs per item, max list and text lengths); evidence IDs summarised per tool instead of listed |
| Claims contradicted tool comparisons ("above the 95th percentile" when it was not) | Percentile bands in plain words, shares for 0/1 flags; prompt requires the tool's own comparison wording |
| Retrieval queries were lists of feature values, so off-topic passages were cited | Prompt lists mechanism keywords per class; tool description asks for a mechanism, not values |
| No follow-up calls even when the prediction rested on the port | `explain_prediction` reports the `dst_port` share with a shortcut warning; `run_detector` reports the runner-up class |
| Repeated retries of a failing tool | Harness marks a tool unavailable after 2 failures |
| The same search repeated up to 10 times | Identical calls return the cached result (marked with its origin) and count against the budget |
| GPU out of memory during the final call (other applications using the GPU) | LLM calls retried once; context window reduced to 12,288 tokens |

**When the evidence conflicts:** in test case `rec-785002` (an ACK flood) the detector predicted `benign` with a score of 0.79. The agent noticed the 12,606 reset packets, also asked for an explanation of the class `dos`, searched for two attack mechanisms, and decided `insufficient_evidence` with human review. In other cases it repeats the detector's mistake, such as two UDP scans called benign, so this behaviour is not reliable.

## Checklist
- [x] Investigation objective, tool descriptions, architecture, input/output schemas, structured final assessment
- [x] Agent chooses tool order, arguments and follow-up calls
- [x] A case where conflicting evidence leads to an additional call or an insufficient-evidence decision
- [x] Limits on tool calls, tokens and duration; behaviour for tool failures, invalid inputs and exhausted budgets
- [x] Four working tools with evidence IDs
- [x] Open-weight local models with documented licences, versions, parameters, quantisation, prompts, settings and hardware
- [x] Local knowledge collection with documented sources and retrieval method
