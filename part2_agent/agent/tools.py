"""The four investigation tools.

Every tool reads only label-free inputs:
    part2_agent/records.csv                         record IDs and flow features
    part1_intrusion_detection/models/*              detectors, and cards with feature names and the benign reference
    part2_agent/knowledge/passages.jsonl            local security-knowledge corpus
The files with the true labels (part4_evaluation/*_with_labels.csv) are never opened here.

Each tool returns a dict with an "evidence" list. Every evidence item carries an evidence ID
that the harness registers, so the final assessment can cite it and the validator can resolve it.
"""
import copy
import json
import os
import re

import joblib
import numpy as np
import pandas as pd

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MODELS = os.path.join(REPO, "part1_intrusion_detection/models")


class ToolError(Exception):
    """A tool could not run (status 'error')."""


class InvalidInput(Exception):
    """The arguments were not valid (status 'invalid_input')."""


class Resources:
    """Loads everything the tools need once per process. detector: "time", or "notime_tree" for the comparison.
    version "v1" loads the first fit, so that older runs can be replayed."""

    def __init__(self, detector="time", version="v2"):
        """Load the records, the detector and its card."""
        self.detector = detector
        folder = os.path.join(MODELS, "first_fit") if version == "v1" else MODELS
        self.records = pd.read_csv(os.path.join(REPO, "part2_agent/records.csv")).set_index("record_id")
        card = json.load(open(os.path.join(folder, f"card_{detector}.json")))
        self.features, self.descriptions, self.reference = card["features"], card["descriptions"], card["reference"]
        self.model = joblib.load(os.path.join(folder, f"{detector}.joblib"))["model"]
        self.model_id, self.algorithm = card["model_id"], card["algorithm"]
        self.classes = list(self.model.classes_)
        self._explainer = None
        self._bm25 = None

    # -- helpers ------------------------------------------------------------------------------
    def row(self, record_id):
        """Look up one record; reject malformed or unknown IDs."""
        if not isinstance(record_id, str) or not re.fullmatch(r"(rec|val)-[0-9a-f]{6}", record_id):
            raise InvalidInput(f"record_id must look like 'rec-1a2b3c', got {record_id!r}")
        if record_id not in self.records.index:
            raise InvalidInput(f"unknown record_id {record_id!r}")
        return self.records.loc[record_id]

    def encode(self, row):
        """Turn a record into the detector's input (same order; the detector was trained with short column names)."""
        return pd.DataFrame([row[self.features].astype(float).values], columns=self.model.feature_names_in_)

    @property
    def explainer(self):                              # created on first use (about 1-2 s)
        """The SHAP explainer for the detector."""
        if self._explainer is None:
            import shap
            self._explainer = shap.TreeExplainer(self.model)
        return self._explainer

    @property
    def bm25(self):                                   # search index built on first use
        """The search index over the knowledge passages."""
        if self._bm25 is None:
            from rank_bm25 import BM25Okapi
            path = os.path.join(REPO, "part2_agent/knowledge/passages.jsonl")
            self.passages = [json.loads(l) for l in open(path, encoding="utf-8")]
            self.sources = {s["source_id"]: s for s in json.load(open(os.path.join(REPO, "part2_agent/knowledge/sources.json")))}
            self._bm25 = BM25Okapi([tokenize(p["section"] + " " + p["text"]) for p in self.passages])
        return self._bm25


STOP = set("a an and are as at be by for from has have in is it its of on or that the this to was were which with not no".split())


def tokenize(text):
    """Lower-case words without common stop words (used for BM25 search)."""
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOP]


def fmt(v):
    """Short, readable number."""
    if isinstance(v, (int, np.integer)):
        return int(v)
    if isinstance(v, (float, np.floating)):
        return int(v) if float(v).is_integer() else round(float(v), 4)
    return v


# 0/1 flags: compared by the share of benign flows with the same value, not by percentiles
BINARY = {"no_reply", "accepted", "refused", "closed_normally"}


def benign_position(value, ref):
    """Where a value lies relative to the benign training distribution (percentile band)."""
    p = {k: ref[k] for k in ("5%", "25%", "50%", "75%", "95%")}
    if value < p["5%"]:
        return "LOWER than 95% of benign flows (below the 5th percentile)"
    if value > p["95%"]:
        return "HIGHER than 95% of benign flows (above the 95th percentile)"
    if value < p["25%"]:
        return "low for benign traffic (between the 5th and 25th percentile)"
    if value > p["75%"]:
        return "high for benign traffic (between the 75th and 95th percentile)"
    return "typical of benign traffic (between the 25th and 75th percentile)"


# -- Tool 1: inspect traffic ----------------------------------------------------------------------
def inspect_traffic(res, call_no, record_id, features=None):
    """Observed values of a record, each compared with benign training traffic."""
    row = res.row(record_id)
    feats = features or res.features
    bad = [f for f in feats if f not in res.features]
    if bad:
        raise InvalidInput(f"unknown feature(s) {bad}; valid features: {res.features}")
    evidence = []
    for f in feats:
        v = row[f]
        item = {"evidence_id": f"OBS{call_no}.{f}", "record_id": record_id, "feature": f,
                "description": res.descriptions.get(f, ""), "value": fmt(v)}
        if f in BINARY:
            share1 = float(res.reference["numeric"][f]["mean"])
            share = share1 if int(v) == 1 else 1 - share1
            item["benign_reference"] = {"share_of_benign_flows_with_value_1": round(share1, 4)}
            item["comparison"] = f"{share:.1%} of benign training flows have the value {int(v)}"
        else:                                         # number: which percentile band of benign traffic?
            ref = res.reference["numeric"][f]
            item["benign_reference"] = {k: fmt(ref[k]) for k in ("5%", "25%", "50%", "75%", "95%")}
            item["comparison"] = benign_position(float(v), ref)
        evidence.append(item)
    return {"record_id": record_id,
            "reference_source": f"benign flows of the training split ({res.reference['flows']} flows)",
            "evidence": evidence}


# -- Tool 2: run intrusion detector ---------------------------------------------------------------
def run_detector(res, call_no, record_id):
    """Predicted class, class scores and runner-up from the Part 1 detector."""
    X = res.encode(res.row(record_id))
    scores = res.model.predict_proba(X)[0]
    pred = res.classes[int(np.argmax(scores))]
    runner_up = res.classes[int(np.argsort(-scores)[1])]
    return {"evidence": [{
        "evidence_id": f"DET{call_no}", "record_id": record_id, "model_id": res.model_id,
        "algorithm": res.algorithm, "predicted_class": pred,
        "class_scores": {c: round(float(s), 4) for c, s in zip(res.classes, scores)},
        "runner_up_class": runner_up,
        "note": "class scores are leaf-node class fractions of the decision tree, not calibrated probabilities"}]}


# -- Tool 3: explain prediction -------------------------------------------------------------------
def explain_prediction(res, call_no, record_id, target_class=None, top_k=6):
    """SHAP contributions of the top features to the score of one class (default: predicted class)."""
    row = res.row(record_id)
    X = res.encode(row)
    scores = res.model.predict_proba(X)[0]
    target = target_class or res.classes[int(np.argmax(scores))]
    if target not in res.classes:
        raise InvalidInput(f"target_class must be one of {res.classes}, got {target!r}")
    top_k = max(1, min(int(top_k), len(res.features)))
    k = res.classes.index(target)
    sv = np.asarray(res.explainer.shap_values(X))[0, :, k]   # one value per feature for class k
    base = float(np.asarray(res.explainer.expected_value)[k])
    order = np.argsort(-np.abs(sv))[:top_k]                  # strongest contributions first
    evidence = [{"evidence_id": f"SHAP{call_no}.{res.features[i]}", "record_id": record_id,
                 "target_class": target, "feature": res.features[i], "value": fmt(row[res.features[i]]),
                 "contribution": round(float(sv[i]), 4),
                 "direction": "supports" if sv[i] > 0 else ("opposes" if sv[i] < 0 else "neutral")}
                for i in order]
    # Shortcut check: how much of the positive support comes from dst_port alone?
    support = sv[sv > 0].sum()
    port_share = float(sv[res.features.index("dst_port")] / support) if support > 0 and sv[res.features.index("dst_port")] > 0 else 0.0
    warning = (f"{port_share:.0%} of the support for {target} comes from dst_port alone. The detector is known to over-rely "
               "on the port; check the behaviour features or explain an alternative class before relying on this."
               if port_share > 0.5 else None)
    summary = {"evidence_id": f"SHAP{call_no}", "record_id": record_id, "target_class": target,
               "method": "SHAP TreeExplainer (exact, tree_path_dependent)",
               "output_scale": "probability of the target class",
               "base_value": round(base, 4), "target_score": round(float(scores[k]), 4),
               "sum_check": round(base + float(sv.sum()), 4),
               "other_features_total": round(float(sv.sum() - sv[order].sum()), 4),
               "dst_port_share_of_support": round(port_share, 3), "shortcut_warning": warning}
    return {"record_id": record_id, "target_class": target, "evidence": [summary] + evidence}


# -- Tool 4: retrieve security knowledge ----------------------------------------------------------
def retrieve_knowledge(res, call_no, query, top_k=3):
    """BM25 search over the local corpus; returns passages with IDs and sources."""
    if not isinstance(query, str) or len(tokenize(query)) == 0:
        raise InvalidInput("query must be a non-empty search string")
    # Return 1 to 5 passages, best match first
    top_k = max(1, min(int(top_k), 5))
    scores = res.bm25.get_scores(tokenize(query))
    order = np.argsort(-scores)[:top_k]
    evidence = []
    for rank, i in enumerate(order, 1):
        # Stop when a passage has no word in common with the query
        if scores[i] <= 0:
            break
        p = res.passages[i]
        src = res.sources[p["source_id"]]
        evidence.append({"evidence_id": f"KB{call_no}.{rank}", "passage_id": p["passage_id"],
                         "source_title": src["title"], "publisher": src["publisher"], "url": p["url"],
                         "section": p["section"], "bm25_score": round(float(scores[i]), 2), "text": p["text"]})
    if not evidence:
        raise ToolError("no passage matched the query; try other keywords")
    return {"query": query, "retrieval": "BM25 (rank_bm25 Okapi) over the local corpus", "evidence": evidence}


# -- Registry: what the LLM sees (names, descriptions and argument schemas) ------------------------------------------------------------------
TOOLS = {
    "inspect_traffic": inspect_traffic,
    "run_detector": run_detector,
    "explain_prediction": explain_prediction,
    "retrieve_knowledge": retrieve_knowledge,
}

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "inspect_traffic",
        "description": "Read the observed values of a network flow record and compare each value with the benign "
                       "reference (percentiles of benign training traffic). Use it to see what actually happened in the flow.",
        "parameters": {"type": "object", "properties": {
            "record_id": {"type": "string", "description": "Record ID, e.g. rec-1a2b3c"},
            "features": {"type": "array", "items": {"type": "string"},
                         "description": "Optional subset of feature names; omit to get all {n_features} features"}},
            "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "run_detector",
        "description": "Run the trained intrusion detector on a record. Returns the predicted class "
                       "(benign, dos, probe or bruteforce), the class scores and the model identifier.",
        "parameters": {"type": "object", "properties": {
            "record_id": {"type": "string", "description": "Record ID, e.g. rec-1a2b3c"}},
            "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "explain_prediction",
        "description": "Explain the detector's score for one class with SHAP: which features pushed the score up "
                       "(supports) or down (opposes), with their values. Defaults to the predicted class; set "
                       "target_class to check an alternative class.",
        "parameters": {"type": "object", "properties": {
            "record_id": {"type": "string", "description": "Record ID, e.g. rec-1a2b3c"},
            "target_class": {"type": "string", "enum": ["benign", "dos", "probe", "bruteforce"],
                             "description": "Class to explain; omit for the predicted class"},
            "top_k": {"type": "integer", "description": "Number of features to return (default 6)"}},
            "required": ["record_id"]}}},
    {"type": "function", "function": {
        "name": "retrieve_knowledge",
        "description": "Search the local security-knowledge collection (MITRE ATT&CK, IETF RFCs on SYN flooding and DoS, "
                       "Zeek conn.log definitions, Nmap scanning guide, CISA, OWASP, NIST SP 800-61r3, SHAP paper). "
                       "Returns passages with passage IDs and sources. Use specific keywords from the observed behaviour.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "The attack mechanism or protocol behaviour to look up, in plain words, e.g. 'TCP SYN flood half-open connections' or 'Zeek conn_state REJ meaning'. Do not paste lists of feature values."},
            "top_k": {"type": "integer", "description": "Number of passages (1-5, default 3)"}},
            "required": ["query"]}}},
]

# Every standard investigation needs at least one successful call to each of these
# Every tool also takes a "purpose" argument: the harness logs it in the trace and does not pass it to the tool
for _schema in TOOL_SCHEMAS:
    _params = _schema["function"]["parameters"]
    _params["properties"]["purpose"] = {"type": "string",
                                        "description": "One short sentence: what this call should find out and why"}
    _params["required"].append("purpose")



def detector_of(model_id):
    """Detector name and version from a model ID, e.g. dt-packets-time-v2 -> ("time", "v2")."""
    return re.fullmatch(r"dt-packets-(.+)-(v\d+)", model_id).groups()


def tool_schemas(res):
    """The schemas with the number of features of this detector filled in."""
    schemas = copy.deepcopy(TOOL_SCHEMAS)
    d = schemas[0]["function"]["parameters"]["properties"]["features"]
    d["description"] = d["description"].format(n_features=len(res.features))
    return schemas


REQUIRED_TOOLS = ["inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge"]
