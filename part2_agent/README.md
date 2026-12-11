# Part 2: Tool-Using Agent

A locally run, open-weight LLM agent that investigates an alert by choosing and calling tools.

#### Harness
- [ ] Tool registry and investigation state
- [ ] Budgets: tool calls, tokens and wall-clock time
- [ ] Every tool call recorded

#### Tools
| Tool | Returns | Status |
|---|---|---|
| Inspect traffic | Record IDs, feature values, comparison with the benign reference | To do |
| Run intrusion detector *(required)* | Predicted class, class scores, model identifier | To do |
| Explain prediction | Features, values and their SHAP contributions | To do |
| Retrieve security knowledge | Passages, sources and passage IDs from a local corpus | To do |

#### Constraints
- Only open-weight models with documented licences, run locally (agent, baselines, embeddings, judge).
- The agent must never see test labels, fields derived from labels, or filenames that reveal the class.
