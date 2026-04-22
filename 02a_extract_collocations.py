"""
02a_extract_collocations.py
===========================
Extracts empirically grounded multi-word collocations from the corpus using:

  1. Pointwise Mutual Information (NPMI, normalised)
       PMI(w1,w2) = log[ P(w1,w2) / (P(w1)·P(w2)) ]
       NPMI       = PMI / -log P(w1,w2)     ∈ [-1, 1]

  2. Log-likelihood ratio G² (Dunning, 1993)
       G² = 2·Σ O·ln(O/E)
     Preferred over chi² for count data; stable at low frequencies.

Run this BEFORE 02_nlp_pipeline.py. The output phrase_table.py is
imported automatically by 02_nlp_pipeline.py.


Outputs: output/collocations_bigrams.tsv      all scored bigrams
         output/collocations_trigrams.tsv     all scored trigrams
         output/collocations_accepted.tsv     domain-filtered ranked list
         output/phrase_table.py              → imported by 02_nlp_pipeline.py
"""

import re, pickle, math, os, unicodedata, csv
from collections import Counter
from datetime import datetime

INPUT_PKL  = "./output/merged_corpus.pkl"
OUTPUT_DIR = "./output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# ── Parameters ────────────────────────────────────────────────────────────────
MIN_BIGRAM_FREQ  = 20    # TF-IDF min_df=20
MIN_TRIGRAM_FREQ = 10
MIN_NPMI         = 0.30  # NPMI threshold (0=chance, 1=perfect co-occurrence)
MIN_G2           = 15.0  # G²: 10.83 → p<0.001; 15.0 is conservative

# ── Stopwords ─────────────────────────────────────────────────────────────────
STOP = {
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
    # exclude integration metadata tag words from collocation counting
    "sector","motive","type","attack",
}

# ── Tokeniser ─────────────────────────────────────────────────────────────────
def tokenise(text: str) -> list:
    """Strip metadata tags, lowercase, return content tokens ≥ 2 chars."""
    # Remove structured tags appended during five-source integration
    for tag in (r'\[Attack type:[^\]]*\]', r'\[Sector:[^\]]*\]',
                r'\[Motive:[^\]]*\]', r'\[Initial access:[^\]]*\]',
                r'\[Impact:[^\]]*\]'):
        text = re.sub(tag, '', text)
    text = unicodedata.normalize("NFC", text).lower()
    text = re.sub(r"(\w)-(\w)", r"\1_\2", text)   # preserve hyphenated compounds
    tokens = re.findall(r"[a-z_][a-z_']*[a-z]|[a-z]", text)
    return [t.replace("_", "-") for t in tokens
            if t not in STOP and len(t) >= 2]

# ── Association measures ──────────────────────────────────────────────────────
def npmi(c_xy, c_x, c_y, N):
    p_xy = c_xy/N; p_x = c_x/N; p_y = c_y/N
    if p_xy == 0: return -1.0
    pmi = math.log(p_xy / (p_x * p_y))
    return pmi / (-math.log(p_xy))

def g2_bigram(c_xy, c_x, c_y, N):
    c_x_ny  = c_x - c_xy
    c_nx_y  = c_y - c_xy
    c_nx_ny = N - c_x - c_y + c_xy
    total   = c_xy + c_x_ny + c_nx_y + c_nx_ny
    if total == 0: return 0.0
    p_x = c_x/total; p_y = c_y/total
    e11 = total*p_x*p_y;     e12 = total*p_x*(1-p_y)
    e21 = total*(1-p_x)*p_y; e22 = total*(1-p_x)*(1-p_y)
    def ll(o, e): return o*math.log(o/e) if o > 0 and e > 0 else 0.0
    return 2*(ll(c_xy,e11) + ll(c_x_ny,e12) + ll(c_nx_y,e21) + ll(c_nx_ny,e22))

# ── Cybersecurity domain seed lexicon (for domain filtering) ──────────────────
CYBER_SEED = {
    "reconnaissance","resource","development","access","execution","persistence",
    "privilege","escalation","defense","evasion","credential","discovery",
    "lateral","movement","collection","exfiltration","impact","command","control",
    "injection","phishing","ransomware","malware","spyware","backdoor","trojan",
    "rootkit","botnet","exploit","vulnerability","patch","payload","dropper",
    "loader","beacon","implant","rat","apt","attribution","intrusion",
    "compromise","breach","leak","theft","exfil","encrypt","decrypt","ransom",
    "extortion","disruption","denial","service","ddos","defacement","wiper",
    "destruction","manipulation","espionage","sabotage","surveillance","interception",
    "network","infrastructure","server","endpoint","workstation","device",
    "router","firewall","vpn","cloud","container","database","registry",
    "domain","controller","directory","active","ldap","kerberos","certificate","token",
    "password","hash","ticket","session","cookie","api","oauth",
    "firmware","bios","uefi","bootloader","driver","kernel","hypervisor","virtual",
    "cve","cvss","epss","kev","zero-day","disclosure","remediation","hotfix",
    "update","upgrade","eol","legacy","unsupported","unpatched","outdated",
    "scan","assessment","pentesting","red","team","purple","bas",
    "siem","soc","edr","xdr","ndr","soar","playbook","alert","triage","correlation",
    "detection","monitoring","logging","audit","forensics","incident","response",
    "containment","eradication","recovery","threat","hunting","intelligence","ioc",
    "indicator","signature","rule","anomaly","baseline","telemetry","log","event",
    "actor","group","gang","crew","nation","state","criminal","insider",
    "hacktivism","campaign","operation","supply","chain","watering","hole",
    "data","record","pii","phi","ssn","card","payment","financial","health","medical",
    "personal","sensitive","confidential","intellectual","property","trade","secret",
    "crown","jewel","critical","asset","backup","recovery","availability","integrity",
    "hack","hacker","malicious","unauthorized","spear","whaling",
    "sql","xss","csrf","rce","lfi","rfi","ssrf",
    "authentication","authorization","mfa","sso","saml","jwt",
    "admin","administrator","root","privileged","sudo",
    "port","protocol","tcp","udp","http","dns","smtp","ftp","ssh","rdp","smb",
    "ip","subnet","vlan","dmz","proxy","nat","acl","rule",
    "information","security","cyber","attack","breach","leak",
    "software","application","web","mobile","operating","system",
    "encryption","decryption","tls","ssl","https",
    "account","user","login","permission","role","policy",
}

def is_cyber(phrase):
    return any(t in CYBER_SEED for t in phrase.lower().split())

# ── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"Loading corpus... {datetime.now()}")
    with open(INPUT_PKL, "rb") as f:
        records = pickle.load(f)
    print(f"  {len(records):,} records")

    print("Counting n-grams (metadata tags stripped)...")
    uni_c = Counter(); bi_c = Counter(); tri_c = Counter(); N = 0
    for rec in records:
        toks = tokenise(rec["summary"])
        N += len(toks)
        uni_c.update(toks)
        bi_c.update(zip(toks, toks[1:]))
        tri_c.update(zip(toks, toks[1:], toks[2:]))
    print(f"  Vocab={len(uni_c):,}  bigrams={len(bi_c):,}  "
          f"trigrams={len(tri_c):,}  tokens={N:,}")

    # Score bigrams
    print("Scoring bigrams (NPMI + G²)...")
    bigram_scores = []
    for (w1, w2), c_xy in bi_c.items():
        if c_xy < MIN_BIGRAM_FREQ or w1 in STOP or w2 in STOP: continue
        c_x = uni_c[w1]; c_y = uni_c[w2]
        np_ = npmi(c_xy, c_x, c_y, N)
        g2  = g2_bigram(c_xy, c_x, c_y, N)
        if np_ >= MIN_NPMI and g2 >= MIN_G2:
            bigram_scores.append((f"{w1} {w2}", c_xy, round(np_,4), round(g2,2)))
    bigram_scores.sort(key=lambda x: (-x[3], -x[1]))
    print(f"  Accepted: {len(bigram_scores):,}")

    # Score trigrams (conservative: minimum constituent-bigram G²)
    print("Scoring trigrams...")
    trigram_scores = []
    for (w1, w2, w3), c_xyz in tri_c.items():
        if c_xyz < MIN_TRIGRAM_FREQ or w1 in STOP or w3 in STOP: continue
        c_xy = bi_c.get((w1,w2),0); c_yz = bi_c.get((w2,w3),0)
        if c_xy < 2 or c_yz < 2: continue
        c_x=uni_c[w1]; c_y=uni_c[w2]; c_z=uni_c[w3]
        g2 = min(g2_bigram(c_xy,c_x,c_y,N), g2_bigram(c_yz,c_y,c_z,N))
        if g2 >= MIN_G2:
            trigram_scores.append((f"{w1} {w2} {w3}", c_xyz, 0.0, round(g2,2)))
    trigram_scores.sort(key=lambda x: (-x[3], -x[1]))
    print(f"  Accepted: {len(trigram_scores):,}")

    # Save full TSVs
    for path, rows in [
        (f"{OUTPUT_DIR}/collocations_bigrams.tsv",  bigram_scores),
        (f"{OUTPUT_DIR}/collocations_trigrams.tsv", trigram_scores),
    ]:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, delimiter="\t")
            w.writerow(["phrase","freq","npmi","g2"]); w.writerows(rows)
        print(f"  Saved → {path}")

    # Domain filter: keep collocations with ≥1 cyber-seed token
    accepted = [(p,f,np_,g2) for p,f,np_,g2 in trigram_scores if is_cyber(p)]
    tri_set  = {p for p,*_ in accepted}
    for p,f,np_,g2 in bigram_scores:
        if is_cyber(p) and not any(p in tp for tp in tri_set):
            accepted.append((p,f,np_,g2))
    accepted.sort(key=lambda x: (-len(x[0].split()), -x[3]))
    print(f"\nDomain-filtered: {len(accepted):,} collocations")

    with open(f"{OUTPUT_DIR}/collocations_accepted.tsv","w",newline="",encoding="utf-8") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["phrase","freq","npmi","g2"]); w.writerows(accepted)
    print(f"  Saved → {OUTPUT_DIR}/collocations_accepted.tsv")

    # Write phrase_table.py (longest-first for greedy matching)
    with open(f"{OUTPUT_DIR}/phrase_table.py", "w", encoding="utf-8") as f:
        f.write('"""\nphrase_table.py — Empirically derived collocation table.\n\n')
        f.write(f"Source:  five_source_corpus.pkl ({len(records):,} incident narratives)\n")
        f.write("Method:  NPMI + G² (Dunning 1993)\n")
        f.write(f"Params:  min_freq_bigram={MIN_BIGRAM_FREQ}, "
                f"min_freq_trigram={MIN_TRIGRAM_FREQ}, "
                f"min_npmi={MIN_NPMI}, min_g2={MIN_G2}\n")
        f.write(f"Entries: {len(accepted):,} "
                f"({sum(1 for p,*_ in accepted if len(p.split())==3):,} trigrams, "
                f"{sum(1 for p,*_ in accepted if len(p.split())==2):,} bigrams)\n")
        f.write('"""\n\n')
        f.write("# Sorted longest-first for greedy left-to-right matching.\n")
        f.write("# Format: (surface_phrase, compound_token)  # freq=N g2=G\n")
        f.write("PHRASES = [\n")
        for phrase, freq, np_, g2 in accepted:
            compound = phrase.replace(" ","_").replace("-","_")
            f.write(f"    ({phrase!r}, {compound!r}),  # freq={freq} g2={g2}\n")
        f.write("]\n")
    print(f"  Saved → {OUTPUT_DIR}/phrase_table.py")

    print(f"""
{'='*60}
COLLOCATION EXTRACTION COMPLETE
  Corpus:       {len(records):,} documents  /  {N:,} tokens
  Bigrams:      {len(bigram_scores):,} accepted
  Trigrams:     {len(trigram_scores):,} accepted
  Domain-filt:  {len(accepted):,} collocations in phrase_table.py
{'='*60}""")
