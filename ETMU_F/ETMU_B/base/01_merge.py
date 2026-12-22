"""
01_merge.py
===========
Load, merge, and near-duplicate-filter multiple sources:

  1. VCDB              — VERIS Community Database
  2. HM_MAIN           — Hackmageddon main timeline
  3. HM_ABBIATI        — Hackmageddon 2011-2012 supplement
  4. CASIE             — CyberAttack Sensing and Information Extraction
                         (1,000 news articles, 2017-2019)
  4b. CASIE_SYSUPDATE  — Annotation-enriched Patch/Discover summaries
                         (dense with Systems Update vocabulary)
  5. NVD               — CVE narratives
  6. KEV               — CISA Known Exploited Vulnerabilities
  7. SIEM_logs_STH_2025 — Telemetry to narrative corpus 

Run first, as needed:
  00a_download_casie.py   -> data/casie_corpus.csv, data/casie_sysupdate.csv
  00b_download_nvd.py     -> data/nvd_corpus.csv
  00c_download_kev.py     -> data/kev_corpus.csv

Legacy candidate-only removal (LSH target 0.92, character 5-grams, 256 permutations).
Use run_corpus.py for verified Jaccard decisions and source manifests.

Outputs
-------
  output/merged_corpus.csv    id, source, summary
  output/merged_corpus.pkl    list of dicts (for NLP pipeline)

How to disable a source
-----------------------
Comment out its CONFIGURE PATHS line, or set it to an empty string.
Examples:
    # HM_ABBI_CSV = "../data/hackmageddon_merged_abbiati.csv"
    KEV_CSV = ""
"""

import csv
import glob
import hashlib
import json
import os
import pickle
import re
from datasketch import MinHash, MinHashLSH
from datetime import datetime

# ── CONFIGURE PATHS ───────────────────────────────────────────────────────────
VCDB_JSON_DIR   = "./VCDB/data/json"
HM_MAIN_CSV     = "../data/hackmageddon_merged.csv"
HM_ABBI_CSV     = "../data/hackmageddon_merged_abbiati.csv"
#CASIE_CSV       = "../data/casie_corpus.csv"                 # 00a_download_casie.py
#CASIE_SU_CSV    = "../data/casie_sysupdate.csv"              # 00a_download_casie.py
#NVD_CSV         = "../data/nvd_corpus.csv"                   # 00b_download_nvd.py
#KEV_CSV         = "../data/kev_corpus.csv"                   # 00c_download_kev.py
SIEM_STH_CSV   = "../data/SIEM_logs_STH_2025.csv"


OUTPUT_DIR      = "./output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

LSH_THRESHOLD = 0.92
LSH_NUM_PERM  = 256


def clean(v):
    if v is None:
        return ""
    v = str(v).strip()
    return "" if v.lower() in {"na", "n/a", "not available", "none", "nan", "?",
                                "undetermined", ""} else v


def uid(prefix, key):
    return f"{prefix}_{hashlib.md5(key.encode('utf-8', errors='replace')).hexdigest()[:10]}"


def shingle(text, k=5):
    t = re.sub(r'\s+', ' ', text.lower().strip())
    return {t[i:i + k] for i in range(len(t) - k + 1)} if len(t) >= k else {t}


def get_config_path(var_name):
    """
    Returns None when a config line was commented out (variable undefined),
    set to None, or set to an empty string.
    """
    value = globals().get(var_name)
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def is_disabled(path):
    return path is None or str(path).strip() == ""


def print_skipped(source_tag, path, hint=None):
    reason = "config disabled" if is_disabled(path) else f"{path} not found"
    print(f"  {source_tag:<18} [skipped — {reason}]")
    if hint:
        print(f"               {hint}")


# ── LOADERS ───────────────────────────────────────────────────────────────────

def load_vcdb(path):
    if is_disabled(path):
        print_skipped("VCDB", path)
        return []
    if not os.path.isdir(path):
        print_skipped("VCDB", path)
        return []

    records = []
    for fp in glob.glob(f"{path}/**/*.json", recursive=True):
        try:
            with open(fp, encoding="utf-8", errors="replace") as f:
                d = json.load(f)
            s = clean(d.get("summary", ""))
            if len(s) < 20:
                continue
            records.append({
                "id": uid("VCDB", d.get("incident_id", fp)),
                "source": "VCDB",
                "summary": s,
            })
        except Exception:
            pass
    print(f"  VCDB:              {len(records):>6,}")
    return records



def load_hm_main(path):
    if is_disabled(path):
        print_skipped("HM_MAIN", path)
        return []
    if not os.path.isfile(path):
        print_skipped("HM_MAIN", path)
        return []

    records = []
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f)):
            text = clean(row.get("Event Description") or row.get("Description", ""))
            text = re.sub(r'\[Attack:[^\]]*\]', '', text).strip()
            text = re.sub(r'\[Country:[^\]]*\]', '', text).strip()
            if len(text) < 20:
                continue
            target = clean(row.get("Target", ""))
            if target and target.lower() not in text.lower():
                text = f"{target}: {text}"
            rid = clean(row.get("Record ID") or row.get("\ufeffRecord ID", "")) or str(i)
            records.append({"id": uid("HM", rid), "source": "HM_MAIN", "summary": text})
    print(f"  HM_MAIN:           {len(records):>6,}")
    return records



def load_hm_abbiati(path):
    if is_disabled(path):
        print_skipped("HM_ABBIATI", path)
        return []
    if not os.path.isfile(path):
        print_skipped("HM_ABBIATI", path)
        return []

    records = []
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f)):
            text = clean(row.get("Description", ""))
            if len(text) < 20:
                continue
            target = clean(row.get("Target", ""))
            if target and target.lower() not in text.lower():
                text = f"{target}: {text}"
            records.append({
                "id": uid("HMA", clean(row.get("Source_File", "")) + str(i)),
                "source": "HM_ABBIATI",
                "summary": text,
            })
    print(f"  HM_ABBIATI:        {len(records):>6,}")
    return records



def load_casie(path, source_tag="CASIE", min_len=50):
    """Load a CASIE CSV file (either casie_corpus.csv or casie_sysupdate.csv)."""
    if is_disabled(path):
        print_skipped(source_tag, path)
        return []
    if not os.path.isfile(path):
        print_skipped(source_tag, path, "Run 00a_download_casie.py first.")
        return []

    records = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            s = (row.get("summary") or "").strip()
            if len(s) < min_len:
                continue
            records.append({
                "id": row.get("id", uid(source_tag, s[:40])),
                "source": source_tag,
                "summary": s,
            })
    print(f"  {source_tag:<18} {len(records):>6,}")
    return records



def load_nvd(path):
    """
    Load NVD CVE narratives (Systems Update vocabulary).
    Each record: [CVE-ID] [CVSS:score SEVERITY] [CWE] description. Affected: products.
    Run 00b_download_nvd.py first to generate this file.
    """
    if is_disabled(path):
        print_skipped("NVD", path)
        return []
    if not os.path.isfile(path):
        print_skipped("NVD", path, "Run 00b_download_nvd.py first.")
        return []

    records = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            s = (row.get("summary") or "").strip()
            if len(s) < 30:
                continue
            records.append({"id": row.get("id", ""), "source": "NVD", "summary": s})
    print(f"  NVD:               {len(records):>6,}  (CVE descriptions — Systems Update vocabulary)")
    return records



def load_kev(path):
    """
    Load CISA KEV entries (actively exploited vulnerabilities).
    Each record: [KEV ACTIVELY EXPLOITED] [CVE-ID] [Vendor Product] description.
    Required action: patch. Ransomware campaigns: Known/Unknown.
    Run 00c_download_kev.py first to generate this file.
    """
    if is_disabled(path):
        print_skipped("KEV", path)
        return []
    if not os.path.isfile(path):
        print_skipped("KEV", path, "Run 00c_download_kev.py first.")
        return []

    records = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            s = (row.get("summary") or "").strip()
            if len(s) < 20:
                continue
            records.append({"id": row.get("id", ""), "source": "KEV", "summary": s})
    print(f"  KEV:               {len(records):>6,}  (CISA actively exploited)")
    return records



def load_siem_sth(path):
    """
    Load Telemetry to narrative corpus.
    Expected file: SIEM_logs_STH_2025.csv
    Primary text column: narrative
    Optional fallback text column: summary
    """
    source_tag = "SIEM_STH_CSV"
    if is_disabled(path):
        print_skipped(source_tag, path)
        return []
    if not os.path.isfile(path):
        print_skipped(source_tag, path,
                      "Copy SIEM_logs_STH_2025.csv into ../data or update SIEM_STH_CSV.")
        return []

    records = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f)):
            s = clean(row.get("narrative") or row.get("summary") or "")
            if len(s) < 40:
                continue
            rid = clean(row.get("record_id") or row.get("id") or str(i))
            
            records.append({
                "id": uid("STH_id", rid),
                "source": source_tag,
                "summary": s,
            })
    print(f"  {source_tag:<18} {len(records):>6,}  (Telemetry to narrative corpus)")
    return records


# ── DEDUPLICATION ─────────────────────────────────────────────────────────────

def dedup(records, threshold=LSH_THRESHOLD, num_perm=LSH_NUM_PERM):
    print(f"\nLegacy MinHash LSH removal (target {threshold}, {num_perm} perms)...")
    if not records:
        print("  No records loaded; skipping dedup.")
        return []

    mhs = []
    for r in records:
        m = MinHash(num_perm=num_perm)
        for s in shingle(r["summary"]):
            m.update(s.encode("utf8"))
        mhs.append(m)

    lsh = MinHashLSH(threshold=threshold, num_perm=num_perm)
    for i, mh in enumerate(mhs):
        lsh.insert(str(i), mh)

    keep = [True] * len(records)
    dups = 0
    for i in range(len(records)):
        if not keep[i]:
            continue
        for c in lsh.query(mhs[i]):
            j = int(c)
            if j > i and keep[j]:
                keep[j] = False
                dups += 1

    final = [r for r, k in zip(records, keep) if k]
    print(f"  Removed {dups:,} ({dups / len(records) * 100:.1f}%)   Final: {len(final):,}")
    return final


# ── MAIN ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 72)
    print(f"  MERGE DATASETS  {datetime.now()}")
    print("  VCDB + HM_MAIN + HM_ABBIATI + CASIE + CASIE_SYSUPDATE + NVD + KEV + SIEM")
    print("=" * 72)

    print("\n[1/3] Loading sources...")
    source_jobs = [
        ("VCDB", lambda: load_vcdb(get_config_path("VCDB_JSON_DIR"))),
        ("HM_MAIN", lambda: load_hm_main(get_config_path("HM_MAIN_CSV"))),
        ("HM_ABBIATI", lambda: load_hm_abbiati(get_config_path("HM_ABBI_CSV"))),
        ("CASIE", lambda: load_casie(get_config_path("CASIE_CSV"), "CASIE")),
        ("CASIE_SYSUPDATE", lambda: load_casie(get_config_path("CASIE_SU_CSV"), "CASIE_SYSUPDATE")),
        ("NVD", lambda: load_nvd(get_config_path("NVD_CSV"))),
        ("KEV", lambda: load_kev(get_config_path("KEV_CSV"))),
        ("SIEM", lambda: load_siem_sth(get_config_path("SIEM_STH_CSV"))),
    ]

    all_records = []
    for _, job in source_jobs:
        all_records.extend(job())

    all_records = [r for r in all_records if len(r["summary"]) >= 20]
    print(f"\n  Raw total: {len(all_records):,}")

    print("\n[2/3] Near-duplicate removal...")
    final = dedup(all_records)

    src = {}
    for r in final:
        src[r["source"]] = src.get(r["source"], 0) + 1

    print("\n  Post-dedup breakdown:")
    for s, n in sorted(src.items(), key=lambda x: (-x[1], x[0])):
        note = ""
        if s == "CASIE_SYSUPDATE":
            note = " ← annotation-enriched Systems Update"
        elif s.startswith("SIEM"):
            note = " ← telemetry to narrative corpus"
        print(f"    {s:<30} {n:>6,}{note}")

    print("\n[3/3] Saving...")
    with open(f"{OUTPUT_DIR}/merged_corpus.pkl", "wb") as f:
        pickle.dump(final, f)
    with open(f"{OUTPUT_DIR}/merged_corpus.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["id", "source", "summary"])
        w.writeheader()
        w.writerows(final)

    print(f"  Saved {len(final):,} records → {OUTPUT_DIR}/merged_corpus.csv")
