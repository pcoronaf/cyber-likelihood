"""
02_nlp_pipeline.py
==================
NLP normalization pipeline 

Steps applied to each incident narrative:
  1. Strip integration metadata tags  ([Attack type: ...] etc.)
  2. Unicode NFC normalization
  3. Typed placeholder substitution  (CVE-IDs, IPs, URLs, hashes)
  4. Lowercasing
  5. Phrase promotion  (from empirically derived phrase_table.py)
  6. Tokenization
  7. Stopword removal
  8. Lemmatization  (fixed exception dict — no broken -ation suffix rule)

Run AFTER:
  01_merge.py  (or 00_integrate_five_sources.py for the five-source corpus)
  02a_extract_collocations.py  (produces phrase_table.py)

Input:   output/merged_corpus.pkl 
Output:  output/corpus_normalized.pkl
         output/normalized_texts.txt
"""

import re, unicodedata, pickle, os, sys
import numpy as np
from datetime import datetime

# ── CONFIGURE ─────────────────────────────────────────────────────────────────
INPUT_PKL  = "./output/merged_corpus.pkl"      # 
OUTPUT_DIR = "./output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Load empirically derived phrase table (run 02a first)
sys.path.insert(0, OUTPUT_DIR)
try:
    from phrase_table import PHRASES
    print(f"Loaded {len(PHRASES):,} corpus-derived collocations from phrase_table.py {datetime.now()}")
except ImportError:
    print("WARNING: phrase_table.py not found. Run 02a_extract_collocations.py first.")
    PHRASES = []

# ── A. PLACEHOLDER PATTERNS ───────────────────────────────────────────────────
PLACEHOLDERS = [
    (re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.I),                       "CVE_ID"),
    (re.compile(r'\bT\d{4}(?:\.\d{3})?\b'),                             "ATTACK_TID"),
    (re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
                r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'),                  "IP_ADDR"),
    (re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+', re.I),                "URL_REF"),
    (re.compile(r'\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b'
                r'|\b[0-9a-fA-F]{32}\b'),                                "FILE_HASH"),
    (re.compile(r'\bport[s]?\s+\d{1,5}\b', re.I),                      "PORT_REF"),
]

# ── B. METADATA TAG PATTERNS (from five-source integration) ───────────────────
META_TAGS = [
    r'\[Attack type:[^\]]*\]', r'\[Sector:[^\]]*\]', r'\[Motive:[^\]]*\]',
    r'\[Initial access:[^\]]*\]', r'\[Impact:[^\]]*\]',
]

# ── C. STOPWORDS ──────────────────────────────────────────────────────────────
STOPWORDS = {
    "a","an","the","and","or","but","if","in","on","at","to","for","of","with",
    "by","from","as","is","was","are","were","be","been","being","have","has",
    "had","do","does","did","will","would","could","should","may","might","can",
    "it","its","this","that","these","those","i","me","my","we","our","you",
    "your","he","she","they","them","their","what","which","who","when","where",
    "all","both","each","more","other","some","no","not","only","same","so",
    "than","too","very","also","just","about","after","again","before","between",
    "during","into","now","over","through","under","until","up","while",
    "one","two","three","first","second","third","last","new","old",
    "said","reported","disclosed","notified","announced","confirmed",
    "according","including","however","via","multiple","several","many",
    "approximately","related","following","since","based","made","used","use",
    "known","called","named","around","number","large","small",
}

# ── D. LEMMATIZER ─────────────────────────────────────────────────────────────
# Fixed: no broken -ation suffix rule. All -ation security terms are listed
# explicitly so they are returned as-is (their base form).
LEMMA = {
    # -ation words: preserve (critical security vocabulary)
    "information":       "information",
    "organization":      "organization",   "organizations":   "organization",
    "notification":      "notification",   "notifications":   "notification",
    "investigation":     "investigation",  "investigations":  "investigation",
    "communication":     "communication",  "communications":  "communication",
    "operation":         "operation",      "operations":      "operation",
    "administration":    "administration", "administrations": "administration",
    "authentication":    "authentication", "authentications": "authentication",
    "exfiltration":      "exfiltration",   "exfiltrations":   "exfiltration",
    "exploitation":      "exploitation",   "exploitations":   "exploitation",
    "encryption":        "encryption",     "encryptions":     "encryption",
    "configuration":     "configuration",  "configurations":  "configuration",
    "authorization":     "authorization",  "authorizations":  "authorization",
    "permission":        "permission",     "permissions":     "permission",
    "connection":        "connection",     "connections":     "connection",
    "detection":         "detection",      "detections":      "detection",
    "infection":         "infection",      "infections":      "infection",
    "injection":         "injection",      "injections":      "injection",
    "intrusion":         "intrusion",      "intrusions":      "intrusion",
    "violation":         "violation",      "violations":      "violation",
    "application":       "application",    "applications":    "application",
    "observation":       "observation",    "observations":    "observation",
    "indicator":         "indicator",      "indicators":      "indicator",
    "correlation":       "correlation",    "correlations":    "correlation",
    "attribution":       "attribution",    "attributions":    "attribution",
    "exposure":          "exposure",       "exposures":       "exposure",
    "intervention":      "intervention",   "interventions":   "intervention",
    "vulnerability":     "vulnerability",  "vulnerabilities": "vulnerability",
    # Irregular inflections
    "exploiting":        "exploitation",
    "exploited":         "exploit",
    "exploits":          "exploit",
    "discovered":        "discovery",
    "discovers":         "discovery",
    "discovering":       "discovery",
    "attackers":         "attacker",
    "attacked":          "attack",
    "researchers":       "researcher",
    "targeting":         "target",
    "targeted":          "target",
    "encrypting":        "encryption",
    "encrypted":         "encryption",
    "accessing":         "access",
    "accessed":          "access",
    "injecting":         "injection",
    "injected":          "injection",
    "exfiltrating":      "exfiltration",
    "exfiltrated":       "exfiltration",
    "compromising":      "compromise",
    "compromised":       "compromise",
    "breaching":         "breach",
    "breached":          "breach",
    "patching":          "patch",
    "patched":           "patch",
    "scanning":          "scan",
    "scanned":           "scan",
    "monitoring":        "monitoring",
    "logging":           "logging",
    "escalating":        "escalation",
    "escalated":         "escalation",
    "stealing":          "theft",
    "stolen":            "theft",
    "leaking":           "leak",
    "leaked":            "leak",
    "phishing":          "phishing",
}

def lemmatize(token):
    """Conservative lemmatizer. Explicit dict first, then safe suffix rules."""
    if "_" in token or token.startswith("<"):
        return token   # preserve compound tokens and placeholders
    if token in LEMMA:
        return LEMMA[token]
    # Safe suffix rules only — NO -ation rule
    if token.endswith("ness")  and len(token) > 6: return token[:-4]
    if token.endswith("ment")  and len(token) > 6: return token[:-4]
    if token.endswith("ments") and len(token) > 7: return token[:-5]
    if token.endswith("ities") and len(token) > 7: return token[:-3] + "y"
    if token.endswith("ies")   and len(token) > 5: return token[:-3] + "y"
    if (token.endswith("s") and not token.endswith("ss")
            and not token.endswith("us") and not token.endswith("ous")
            and len(token) > 5):
        return token[:-1]
    return token

# ── E. FULL NORMALIZATION FUNCTION ───────────────────────────────────────────
def normalize(text: str) -> str:
    # 1. Strip metadata tags from five-source integration
    for tag in META_TAGS:
        text = re.sub(tag, '', text)
    # 2. Unicode NFC normalization
    text = unicodedata.normalize("NFC", text)
    # 3. Placeholder substitution (before lowercasing to preserve CVE case)
    for pattern, placeholder in PLACEHOLDERS:
        text = pattern.sub(f" {placeholder} ", text)
    # 4. Lowercase
    text = text.lower()
    # 5. Phrase promotion — longest-first greedy matching
    for phrase, compound in PHRASES:
        text = text.replace(phrase, f" {compound} ")
    # 6. Tokenize
    tokens = re.findall(r"[a-z][a-z0-9_]*[a-z0-9]|[a-z]", text)
    # 7. Stopword removal + lemmatization
    out = []
    for t in tokens:
        if t in STOPWORDS or len(t) < 3:
            continue
        out.append(lemmatize(t))
    return " ".join(out)


# ── MAIN ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("Loading corpus... ")
    with open(INPUT_PKL, "rb") as f:
        records = pickle.load(f)
    print(f"  {len(records):,} records")

    print("Normalizing...")
    for i, rec in enumerate(records):
        rec["normalized"] = normalize(rec["summary"])
        if (i + 1) % 10_000 == 0:
            print(f"  {i+1:,}/{len(records):,}")

    clean = [r for r in records if len(r["normalized"].split()) >= 4]
    print(f"After length filter (>= 4 tokens): {len(clean):,}")

    lengths = np.array([len(r["normalized"].split()) for r in clean])
    print(f"Token stats: median={np.median(lengths):.0f}  "
          f"IQR=[{np.percentile(lengths,25):.0f}-{np.percentile(lengths,75):.0f}]  "
          f"P95={np.percentile(lengths,95):.0f}")
    print("(Expected: median=38  IQR=[21-79])")

    # Save
    with open(f"{OUTPUT_DIR}/corpus_normalized.pkl", "wb") as f:
        pickle.dump(clean, f)
    with open(f"{OUTPUT_DIR}/normalized_texts.txt", "w", encoding="utf-8") as f:
        for r in clean: f.write(r["normalized"] + "\n")
    print(f"Saved corpus_normalized.pkl  ({len(clean):,} records)")
