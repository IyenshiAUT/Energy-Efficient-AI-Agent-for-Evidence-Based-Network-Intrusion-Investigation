"""Prompts and the structured final-assessment schema."""

# Known detector weaknesses, measured on validation recordings only (Part 1, results/validation_by_recording.csv)
PORT = """   - It uses dst_port. In its training data SYN and TCP-ACK floods target port 123 and brute force targets \
ports 21 and 22. If the prediction rests mainly on dst_port, check the behaviour features (accepted, refused, \
closed_normally, packets and bytes in each direction, duration) before accepting it.
"""
WEAK = {
    "time": """   - The attempts, ports, same_port_share, refused_share, since_prev and burst features describe the time before \
this flow, for the same client and server. Many attempts to one port fit a flood, or password guessing if the server \
accepted the connections; many different ports fit a port scan. No earlier flows does not prove that a flow is benign.
   - A flood that is one long connection (UDP or ICMP with very many packets) has few or no earlier flows and was often \
predicted as benign. Slowloris was sometimes predicted as benign.
   - A normal client that retries a refused connection many times was sometimes predicted as dos.
""",
    "notime_tree": """   - A single flow has no context about other flows. A lone SYN without reply looks the same whether it belongs to a \
port scan or to a SYN flood; a long one-way UDP flow could be a flood or a scan.
   - SYN floods were often predicted as probe, some port scans as benign, and Slowloris as benign or probe. A flood that \
is one long connection (UDP or ICMP with very many packets) was often predicted as benign or probe.
"""}

# Instructions sent once at the start: role, objective, tools, how to reason, known detector weaknesses
SYSTEM_PROMPT = """You are a network security analyst agent. You investigate one alert about a single network flow \
record (a connection summary built from packet captures of a 5G O-RAN testbed) and decide whether it is benign, an attack, or whether \
the evidence is insufficient.

OBJECTIVE
Reach a decision that is supported by evidence you obtained from tools in this investigation. The possible attack \
classes are dos (flooding / resource exhaustion), probe (scanning / reconnaissance) and bruteforce (password guessing \
against SSH or FTP).

TOOLS
- inspect_traffic: observed feature values of the record, compared with benign reference percentiles.
- run_detector: the trained detector's predicted class and class scores.
- explain_prediction: SHAP contributions of each feature to the detector's score for one class.
- retrieve_knowledge: passages from a local collection of security guidance and research.
You decide which tools to call, in which order and with which arguments. Give every call a short "purpose" \
saying what you want to find out. Every standard investigation must contain at \
least one successful call to each of the four tools. Make additional calls only when they serve a clear purpose, for \
example explaining an alternative class, checking specific features, or retrieving knowledge about a specific behaviour.

HOW TO REASON
1. Base claims only on tool results. Never invent values, records or sources. Each tool result item has an \
evidence ID (e.g. OBS1.dst_bytes, DET2, SHAP3.dst_port, KB4.1); you will cite these IDs.
2. The detector score is not the certainty of your decision. Check whether the observed behaviour agrees with the \
prediction.
3. Known detector weaknesses (from its evaluation, not from this record):
{weaknesses}4. If explain_prediction returns a shortcut_warning, or the detector's runner_up_class is plausible from the \
observed behaviour, call explain_prediction again with target_class set to the alternative and compare. \
If the evidence conflicts (for example a high score but behaviour typical of benign traffic, or SHAP driven by \
one shortcut feature), make a follow-up call (explain an alternative class, inspect specific features, retrieve \
knowledge) and, if the conflict remains, decide insufficient_evidence or recommend human review.
5. Knowledge to look up for each suspected class (use these words in retrieve_knowledge):
   - dos: "TCP SYN flood half-open connections", "UDP flood", "slow HTTP Slowloris keep connections open", "ACK flood"
   - probe: "TCP SYN port scan RST closed port", "UDP port scan", "OS fingerprinting"
   - bruteforce: "password guessing brute force FTP SSH login attempts"
   - benign: "Zeek conn_state SF normal establishment and termination"
   Look up the class you actually suspect (one or two searches are usually enough); never repeat a query you already ran.
   Search knowledge for the specific mechanism you suspect (and, if useful, for the meaning of a Zeek field value), \
not for a list of feature values. Cite a passage only if its text actually supports your claim; if a passage is off-topic, \
search again with better words. Retrieved knowledge describes attack mechanisms in general; it supports an interpretation but does not prove that \
this record is an attack.
6. If a tool fails, you may retry once with corrected arguments. If essential evidence cannot be obtained, say so.

When you have enough evidence, stop calling tools and reply with a short summary of your reasoning. You will then be \
asked for the structured final assessment."""

# Efficiency options (config section "agent"). With the default settings the prompts above and below are unchanged.
CLOSING_SUMMARY = """When you have enough evidence, stop calling tools and reply with a short summary of your reasoning. You will then be \
asked for the structured final assessment."""
NO_CLOSING_SUMMARY = """When you have enough evidence, stop calling tools and reply with the single word DONE. Do not write a summary: \
you will then be asked for the structured final assessment, where you give your reasoning."""
CONCISE_ASSESSMENT = """
- Be brief. summary: at most 2 sentences. Each finding and claim: one sentence of at most 20 words. observed_behaviour, \
model_evidence.summary and recommended_response: one sentence each. Do not repeat the same point in several fields. \
Keep every evidence ID, conflict, alternative explanation and limitation that matters."""


def system_prompt(detector="time", closing_summary=True):
    """The instructions for the model, with the weaknesses of the chosen detector filled in."""
    s = SYSTEM_PROMPT.replace("{weaknesses}", PORT + WEAK[detector])
    if closing_summary:
        return s
    assert CLOSING_SUMMARY in s
    return s.replace(CLOSING_SUMMARY, NO_CLOSING_SUMMARY)


# The alert that starts an investigation
USER_TEMPLATE = """Alert: network flow record {record_id} was flagged for investigation.
Investigate it and determine whether it is benign or an attack (and which class), using the tools."""

# Sent by the harness if the model stops before every required tool has succeeded
REMINDER_TEMPLATE = """You have not yet completed these required tools: {missing}. Every standard investigation needs \
at least one successful call to each. Call them now, or explain why the evidence cannot be obtained."""

# Last request: write the structured assessment (the reply is constrained to ASSESSMENT_SCHEMA)
FINAL_TEMPLATE = """Write the final assessment as JSON that matches the schema.
Rules:
- Cite only evidence IDs that appear in the tool results above. Available evidence: {evidence_ids}
- Cite 1 to 4 evidence IDs per finding or claim: only the ones that directly support it.
- In security_interpretation, cite the retrieved passages by their KB evidence IDs (e.g. KB4.1); each KB ID is \
linked to its passage ID and source. Cite only passages whose text supports the claim.
- Numbers and comparisons in your findings must match the tool results exactly (use the tool's own comparison \
wording, e.g. "typical of benign traffic"; do not call a value high or unusual unless the tool says so).
- decision: "attack", "benign" or "insufficient_evidence". suspected_class: dos, probe, bruteforce, or none.
- confidence is YOUR confidence in the decision after weighing all evidence, not the detector score.
- severity: none (benign), low, medium or high.
- model_evidence: the class that was explained, the output scale reported by the explanation tool, and the SHAP \
evidence IDs of features that supported and opposed it. Feature attribution describes the model, not the real-world cause.
- conflicting_evidence: evidence that points away from your decision (empty list if none).
- Recommended response: proportionate to the decision and your confidence.
{status_note}"""

# Length limits stop the model from looping (e.g. listing every evidence ID) until the output limit
IDS = {"type": "array", "items": {"type": "string", "maxLength": 40}, "maxItems": 4}
TEXT = {"type": "string", "maxLength": 600}

# JSON schema of the final assessment, enforced by Ollama during decoding
ASSESSMENT_SCHEMA = {
    "type": "object",
    "properties": {
        "decision": {"type": "string", "enum": ["attack", "benign", "insufficient_evidence"]},
        "suspected_class": {"type": "string", "enum": ["dos", "probe", "bruteforce", "none"]},
        "severity": {"type": "string", "enum": ["none", "low", "medium", "high"]},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "summary": TEXT,
        "key_findings": {"type": "array", "minItems": 1, "maxItems": 6, "items": {"type": "object", "properties": {
            "finding": {"type": "string", "maxLength": 300},
            "evidence_ids": IDS},
            "required": ["finding", "evidence_ids"]}},
        "observed_behaviour": TEXT,
        "model_evidence": {"type": "object", "properties": {
            "explained_class": {"type": "string", "enum": ["benign", "dos", "probe", "bruteforce"]},
            "output_scale": {"type": "string", "maxLength": 80},
            "supporting_features": IDS,
            "opposing_features": IDS,
            "summary": TEXT},
            "required": ["explained_class", "output_scale", "supporting_features", "opposing_features", "summary"]},
        "conflicting_evidence": {"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 300}},
        "security_interpretation": {"type": "array", "maxItems": 3, "items": {"type": "object", "properties": {
            "claim": {"type": "string", "maxLength": 300},
            "evidence_ids": IDS},
            "required": ["claim", "evidence_ids"]}},
        "alternative_explanations": {"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 300}},
        "limitations": {"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 300}},
        "recommended_response": {"type": "string", "maxLength": 400},
        "human_review_recommended": {"type": "boolean"},
    },
    "required": ["decision", "suspected_class", "severity", "confidence", "summary", "key_findings",
                 "observed_behaviour", "model_evidence", "conflicting_evidence", "security_interpretation",
                 "alternative_explanations",
                 "limitations", "recommended_response", "human_review_recommended"],
}
