"""Build the local security-knowledge corpus used by the retrieve_knowledge tool.

Downloads a small set of authoritative public sources, extracts their text, splits it into
passages of about 150 words and writes:
    knowledge/sources.json     one record per source (title, publisher, URL, retrieval date)
    knowledge/passages.jsonl   one record per passage (passage_id, source_id, section, text)

Run from the repository root:
    python part2_agent/knowledge/build_corpus.py
Downloaded originals are cached in knowledge/raw/ (not in git).
"""
import json
import os
import re
import sys
import unicodedata
import urllib.request
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
os.makedirs(RAW, exist_ok=True)

WORDS_PER_PASSAGE = 150

# MITRE ATT&CK techniques relevant to the selected classes (DoS, Probe, BruteForce)
ATTACK_IDS = ["T1046", "T1595", "T1595.001", "T1498", "T1498.001", "T1499", "T1499.001",
              "T1499.002", "T1110", "T1110.001", "T1110.003", "T1021.004"]

# The ten public sources
SOURCES = [
    {"source_id": "mitre-attack", "title": "MITRE ATT&CK Enterprise techniques (T1046, T1595, T1498, T1499, T1110, T1021.004)",
     "publisher": "The MITRE Corporation", "type": "stix",
     "url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
     "cite_url": "https://attack.mitre.org/techniques/"},
    {"source_id": "rfc4987", "title": "RFC 4987: TCP SYN Flooding Attacks and Common Mitigations (W. Eddy, 2007)",
     "publisher": "IETF", "type": "rfc", "url": "https://www.rfc-editor.org/rfc/rfc4987.txt"},
    {"source_id": "rfc4732", "title": "RFC 4732: Internet Denial-of-Service Considerations (M. Handley, E. Rescorla, 2006)",
     "publisher": "IETF/IAB", "type": "rfc", "url": "https://www.rfc-editor.org/rfc/rfc4732.txt"},
    {"source_id": "zeek-conn", "title": "Zeek connection log (conn.log): conn_state and history definitions",
     "publisher": "The Zeek Project", "type": "zeek",
     "url": "https://raw.githubusercontent.com/zeek/zeek/master/scripts/base/protocols/conn/main.zeek",
     "cite_url": "https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html"},
    {"source_id": "nmap-scan", "title": "Nmap Reference Guide: Port Scanning Techniques",
     "publisher": "Nmap Project (G. Lyon)", "type": "html",
     "url": "https://nmap.org/book/man-port-scanning-techniques.html"},
    {"source_id": "nmap-os", "title": "Nmap Reference Guide: OS Detection",
     "publisher": "Nmap Project (G. Lyon)", "type": "html", "url": "https://nmap.org/book/man-os-detection.html"},
    {"source_id": "cisa-dos", "title": "Understanding Denial-of-Service Attacks",
     "publisher": "CISA (US Cybersecurity and Infrastructure Security Agency)", "type": "html",
     "url": "https://www.cisa.gov/news-events/news/understanding-denial-service-attacks"},
    {"source_id": "owasp-bruteforce", "title": "OWASP: Brute Force Attack",
     "publisher": "OWASP Foundation", "type": "html", "url": "https://owasp.org/www-community/attacks/Brute_force_attack"},
    {"source_id": "nist-800-61r3", "title": "NIST SP 800-61r3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management (2025)",
     "publisher": "NIST", "type": "pdf", "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf"},
    {"source_id": "shap-2017", "title": "Lundberg & Lee (2017), A Unified Approach to Interpreting Model Predictions (NeurIPS)",
     "publisher": "NeurIPS / arXiv:1705.07874", "type": "localpdf",
     "url": "https://arxiv.org/abs/1705.07874", "path": "References/1705.07874v2.pdf"},
]


def fetch(src):
    """Download a source once and cache it in raw/."""
    ext = {"stix": ".json", "rfc": ".txt", "zeek": ".zeek", "html": ".html", "pdf": ".pdf"}[src["type"]]
    path = os.path.join(RAW, src["source_id"] + ext)
    if not os.path.exists(path):
        print("downloading", src["url"])
        req = urllib.request.Request(src["url"], headers={"User-Agent": "Mozilla/5.0 (research corpus builder)"})
        with urllib.request.urlopen(req, timeout=120) as r, open(path, "wb") as f:
            f.write(r.read())
    return path


def chunk(text, size=WORDS_PER_PASSAGE):
    """Split text into passages of about `size` words, on paragraph boundaries where possible."""
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    out, cur = [], []
    for p in paras:
        words = p.split()
        if cur and len(cur) + len(words) > size:
            out.append(" ".join(cur)); cur = []
        while len(words) > size * 1.5:              # very long paragraph: hard split
            out.append(" ".join(words[:size])); words = words[size:]
        cur += words
    if cur:
        out.append(" ".join(cur))
    out = [unicodedata.normalize("NFKC", c) for c in out]
    # drop very short fragments and table-of-contents lines ("Introduction ........ 2")
    return [c for c in out if len(c.split()) >= 15 and not re.search(r"\.{6,}", c)]


def from_stix(path):
    """One section per ATT&CK technique: name + description (+ legacy detection text if present)."""
    bundle = json.load(open(path, encoding="utf-8"))
    sections = []
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or ext["external_id"] not in ATTACK_IDS:
            continue
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)          # markdown links -> text
        text = desc + ("\n\nDetection: " + o["x_mitre_detection"] if o.get("x_mitre_detection") else "")
        sections.append((f"{ext['external_id']} {o['name']}", text, ext["url"]))
    return sorted(sections)


def from_rfc(path):
    """Split an RFC into its numbered sections, without page headers, footers and references."""
    txt = open(path, encoding="utf-8", errors="ignore").read()
    txt = re.sub(r"\n.*\[Page \d+\]\n\f?\n?.*\n", "\n", txt)         # page footers/headers
    txt = txt.replace("\f", "")
    parts = re.split(r"\n(?=\d+(?:\.\d+)*\.\s+[A-Z])", txt)              # numbered section headings
    sections = []
    for p in parts:
        head = p.strip().splitlines()[0][:80] if p.strip() else ""
        body = re.sub(r"[ \t]+", " ", p)
        if re.match(r"\d", head) and not re.search(r"(References|Acknowledg|Authors' Address|Full Copyright|Intellectual Property|Normative|Informative)", head):
            sections.append((head, body, None))
    return sections


def from_zeek(path):
    """Keep the documentation comments (##) of the conn.log fields, grouped by field."""
    src = open(path, encoding="utf-8").read()
    sections, doc = [], []
    for line in src.splitlines():
        s = line.strip()
        if s.startswith("##"):
            doc.append(s.lstrip("#").strip())
        elif doc:
            m = re.match(r"(\w+)\s*:", s)
            field = m.group(1) if m else "conn"
            text = "\n".join(doc)
            if field in ("conn_state", "history", "service", "duration", "orig_bytes", "resp_bytes", "missed_bytes",
                         "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "proto", "local_orig"):
                # keep the long tables (conn_state, history) as paragraphs
                text = re.sub(r"\n(?=\S)", "\n\n", text) if field in ("conn_state", "history") else text
                sections.append((f"conn.log field: {field}", f"Field {field}. " + text, None))
            doc = []
    return sections


def from_html(path):
    """Take the main text of a web page, without menus and scripts."""
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(open(path, encoding="utf-8", errors="ignore").read(), "html.parser")
    for t in soup(["script", "style", "nav", "header", "footer", "aside", "form"]):
        t.decompose()
    main = soup.find("main") or soup.find("article") or soup.find("div", class_="refentry") or soup.body
    blocks, title = [], None
    for el in main.find_all(["h1", "h2", "h3", "p", "li", "dt", "dd", "pre"]):
        t = " ".join(el.get_text(" ").split())
        if not t:
            continue
        if el.name in ("h1", "h2", "h3"):
            title = t
            blocks.append(("\n\n" + t + ".", None))
        else:
            blocks.append((t, None))
    text = "\n\n".join(b for b, _ in blocks)
    return [("", text, None)]


def from_pdf(path):
    """Take the text of a PDF and repair broken lines."""
    from pypdf import PdfReader
    text = "\n\n".join((p.extract_text() or "") for p in PdfReader(path).pages)
    text = re.sub(r"-\n(\w)", r"\1", text)                                # de-hyphenate
    text = re.sub(r"(?<!\n)\n(?!\n)", " ", text)                          # join wrapped lines
    return [("", text, None)]


def main():
    """Build the collection: get each source, split it into passages and save everything."""
    passages, sources = [], []
    for src in SOURCES:
        if src["type"] == "localpdf":
            path = os.path.join(REPO, src["path"])
            sections = from_pdf(path)
        else:
            path = fetch(src)
            sections = {"stix": from_stix, "rfc": from_rfc, "zeek": from_zeek, "html": from_html, "pdf": from_pdf}[src["type"]](path)
        n = 0
        # Give every passage an ID, so that the agent can cite it
        for section, text, url in sections:
            for c in chunk(text):
                n += 1
                passages.append({"passage_id": f"{src['source_id']}#p{n:03d}", "source_id": src["source_id"],
                                 "section": section, "url": url or src.get("cite_url", src["url"]), "text": c})
        sources.append({k: v for k, v in src.items() if k not in ("type", "path")} |
                       {"retrieved": str(date.today()), "passages": n})
        print(f"{src['source_id']:<18} {n:4d} passages")
    # Save the passages and the list of sources
    with open(os.path.join(HERE, "passages.jsonl"), "w", encoding="utf-8") as f:
        for p in passages:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    json.dump(sources, open(os.path.join(HERE, "sources.json"), "w", encoding="utf-8"), indent=2)
    print("total passages:", len(passages))


if __name__ == "__main__":
    sys.exit(main())
