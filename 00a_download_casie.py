"""
00a_download_casie.py
=====================
Downloads the CASIE corpus and produces two output CSV files:

  data/casie_corpus.csv
      All 1,000 articles — raw article text used as narrative.
      These add general incident vocabulary and increase corpus size.

  data/casie_sysupdate.csv
      Annotation-enriched summaries for PatchVulnerability and
      DiscoverVulnerability events only.
      Built by extracting structured argument spans from the JSON
      annotations (CVE IDs, Vulnerable_System names, Patch descriptions,
      Discoverer names, Capabilities) and assembling them into a compact,
      Systems-Update-focused narrative.

Why the second file matters
----------------------------
The Systems Update and Traceability constructs did not emerge from
the existing corpus because all sources are external incident reports
describing WHAT happened. Systems Update requires vocabulary about
patch failures and CVE exposure (unpatched, CVE, legacy, EOL).

CASIE's Patch/Discover annotations contain exactly that vocabulary
as structured spans: CVE IDs, Vulnerable_System names, Patch releases.
Extracting and concentrating these spans into a dedicated narrative
amplifies the Systems Update signal before TF-IDF, giving the
clustering algorithm a denser and more separable feature vector.

Numbers:
  DiscoverVulnerability articles: 383
  PatchVulnerability articles:    336
  Pure (Patch/Discover only):     250
  Mixed (+ Databreach etc.):      169

The annotation-enriched summaries are derived from the 250 pure
articles and the 169 mixed ones where the patch/discover arguments
can still be isolated from the breach arguments.

Citation
---------
Satyapanich T., Ferraro F. & Finin T. (2020). CASIE: Extracting
Cybersecurity Event Information from Text. AAAI-2020.
https://github.com/Ebiquity/CASIE

Usage
-----
  python 00a_download_casie.py

Outputs
-------
  data/casie_corpus.csv       All 1,000 articles (id, source, subtype, date, summary)
  data/casie_sysupdate.csv    Enriched Patch/Discover summaries (same schema)
"""

import os, json, glob, re, csv, sys
import numpy as np

CASIE_REPO   = "https://github.com/Ebiquity/CASIE.git"
CASIE_DIR    = "./CASIE"
OUTPUT_ALL   = "../data/casie_corpus.csv"
OUTPUT_SYS   = "../data/casie_sysupdate.csv"
os.makedirs("../data", exist_ok=True)

# Argument roles that carry Systems Update vocabulary
SYSUPDATE_ROLES = {
    "CVE",
    "Vulnerability",
    "Vulnerable_System",
    "Patch",
    "Releaser",
    "Discoverer",
    "Capabilities",
    "Issues-Addressed",
    "Vulnerable_System_Version",
    "Vulnerable_System_Owner",
}

SYSUPDATE_SUBTYPES = {"DiscoverVulnerability", "PatchVulnerability"}


# ── Helpers ───────────────────────────────────────────────────────────────────
def strip_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text)


def clean_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def parse_date(raw: str) -> str:
    return raw.replace("_", "-") if raw else ""


def article_subtypes(d: dict) -> list:
    subtypes = set()
    for hopper in d.get("cyberevent", {}).get("hopper", []):
        for event in hopper.get("events", []):
            st = event.get("subtype", "")
            if st:
                subtypes.add(st)
    return sorted(subtypes)


def build_raw_summary(d: dict, src_text: str) -> str:
    """Full article text (title + body) for the raw corpus."""
    title = d.get("info", {}).get("title", "").strip()
    body  = clean_ws(strip_tags(src_text))
    if title and title not in body:
        return f"{title}. {body}"
    return body


def build_sysupdate_summary(d: dict, article_id: str) -> str:
    """
    Extract and assemble annotation spans for Patch/Discover events.

    Strategy:
      1. Collect all argument text spans whose role is in SYSUPDATE_ROLES
         from events of subtype PatchVulnerability or DiscoverVulnerability.
      2. De-duplicate and sort by offset so the result reads naturally.
      3. Prefix with subtype labels and article title.
      4. Append the raw article sentences that contain CVE IDs or
         the words 'patch', 'vulnerability', 'unpatched', 'update'
         to ensure full context is preserved.

    This produces a compact summary that is dense with Systems Update
    vocabulary without being diluted by breach/attacker narrative.
    """
    title    = d.get("info", {}).get("title", "").strip()
    subtypes = article_subtypes(d)
    su_subtypes = [st for st in subtypes if st in SYSUPDATE_SUBTYPES]
    if not su_subtypes:
        return ""

    # Collect argument spans from Patch/Discover events only
    arg_spans = {}   # offset → text (de-dup by start offset)
    for hopper in d.get("cyberevent", {}).get("hopper", []):
        for event in hopper.get("events", []):
            if event.get("subtype", "") not in SYSUPDATE_SUBTYPES:
                continue
            for arg in event.get("argument", []):
                role = arg.get("role", {})
                role_type = role.get("type", "") if isinstance(role, dict) else str(role)
                if role_type not in SYSUPDATE_ROLES:
                    continue
                text   = (arg.get("text") or "").strip()
                offset = arg.get("startOffset", 0)
                if len(text) >= 2 and offset not in arg_spans:
                    arg_spans[offset] = (role_type, text)

    # Sort spans by offset → natural reading order
    sorted_spans = [v for _, v in sorted(arg_spans.items())]

    # Build structured prefix: "CVE: CVE-2018-7431. System: Splunk Enterprise. ..."
    role_groups = {}
    for role_type, text in sorted_spans:
        role_groups.setdefault(role_type, []).append(text)

    structured_parts = []
    for role_type in ["CVE", "Vulnerable_System", "Vulnerability",
                      "Patch", "Releaser", "Discoverer",
                      "Capabilities", "Issues-Addressed"]:
        items = role_groups.get(role_type, [])
        if items:
            # De-dup while preserving order
            seen = set()
            unique = [x for x in items if not (x in seen or seen.add(x))]
            structured_parts.append(f"{role_type}: {'; '.join(unique[:5])}")

    structured_prefix = ". ".join(structured_parts)

    # Extract relevant sentences from the article body
    content   = d.get("content", "")
    body      = clean_ws(strip_tags(content))
    sentences = re.split(r"(?<=[.!?])\s+", body)
    key_pats  = re.compile(
        r"CVE-\d{4}-\d+|patch|vulnerabilit|unpatched|update|upgrade|"
        r"end.of.life|legacy|firmware|exploit|disclose|discover|fix|"
        r"advisory|security.bulletin|release",
        re.I
    )
    relevant_sentences = [s for s in sentences if key_pats.search(s)][:8]
    relevant_body = " ".join(relevant_sentences)

    # Assemble: event type label + structured args + relevant sentences + title
    event_label = " & ".join(su_subtypes)
    parts = [f"[{event_label}]"]
    if title:
        parts.append(title)
    if structured_prefix:
        parts.append(structured_prefix)
    if relevant_body:
        parts.append(relevant_body)

    return clean_ws(" ".join(parts))


# ── Clone ─────────────────────────────────────────────────────────────────────
def clone_casie():
    ann_dir = os.path.join(CASIE_DIR, "data", "annotation")
    if os.path.isdir(ann_dir) and glob.glob(f"{ann_dir}/*.json"):
        n = len(glob.glob(f"{ann_dir}/*.json"))
        print(f"  CASIE already present ({n} files) — skipping clone.")
        return
    print(f"  Cloning {CASIE_REPO} ...")
    ret = os.system(f"git clone --depth=1 {CASIE_REPO} {CASIE_DIR}")
    if ret != 0:
        sys.exit(f"\nERROR: git clone failed.\n"
                 f"Manually: git clone --depth=1 {CASIE_REPO}\n")
    n = len(glob.glob(os.path.join(CASIE_DIR, "data", "annotation", "*.json")))
    print(f"  Cloned: {n} annotation files")


# ── MAIN ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("CASIE CORPUS DOWNLOAD AND EXTRACTION")
    print("=" * 60)

    print("\n[1/4] Cloning CASIE repository...")
    clone_casie()

    ann_files = sorted(glob.glob(
        os.path.join(CASIE_DIR, "data", "annotation", "*.json")
    ))
    if not ann_files:
        sys.exit(f"ERROR: No files in {CASIE_DIR}/data/annotation/")

    print(f"\n[2/4] Processing {len(ann_files):,} articles...")

    all_records   = []
    sys_records   = []
    subtype_counts = {}
    skipped_short = 0

    for fp in ann_files:
        fid = os.path.splitext(os.path.basename(fp))[0]

        with open(fp, encoding="utf-8", errors="replace") as f:
            d = json.load(f)

        # Load source .txt for full body (slightly longer than content field)
        src_fp = fp.replace("annotation", "source").replace(".json", ".txt")
        src_text = open(src_fp, encoding="utf-8", errors="replace").read() \
                   if os.path.isfile(src_fp) else d.get("content", "")

        subtypes = article_subtypes(d)
        for st in subtypes:
            subtype_counts[st] = subtype_counts.get(st, 0) + 1

        date    = parse_date(d.get("info", {}).get("date", ""))
        raw_sum = build_raw_summary(d, src_text)

        if len(raw_sum) < 50:
            skipped_short += 1
            continue

        # Raw corpus record
        all_records.append({
            "id":      f"CASIE_{fid}",
            "source":  "CASIE",
            "subtype": "|".join(subtypes),
            "date":    date,
            "summary": raw_sum,
        })

        # Annotation-enriched record (only for Patch/Discover articles)
        if any(st in SYSUPDATE_SUBTYPES for st in subtypes):
            enriched = build_sysupdate_summary(d, fid)
            if len(enriched.split()) >= 20:
                sys_records.append({
                    "id":      f"CASIE_SU_{fid}",
                    "source":  "CASIE_SYSUPDATE",
                    "subtype": "|".join(st for st in subtypes
                                        if st in SYSUPDATE_SUBTYPES),
                    "date":    date,
                    "summary": enriched,
                })

    # ── Stats ─────────────────────────────────────────────────────────────────
    print(f"\n  Raw corpus: {len(all_records):,}  (skipped: {skipped_short})")
    print(f"\n  Subtype breakdown:")
    for st, c in sorted(subtype_counts.items(), key=lambda x: -x[1]):
        construct = {
            "DiscoverVulnerability": "→ Systems Update",
            "PatchVulnerability":    "→ Systems Update",
            "Databreach":            "→ Motivation",
            "Phishing":              "→ Motivation",
            "Ransom":                "→ Motivation",
        }.get(st, "")
        print(f"    {st:<30} {c:>4}  {construct}")

    lengths = np.array([len(r["summary"].split()) for r in all_records])
    print(f"\n  Raw text: median={np.median(lengths):.0f}  "
          f"IQR=[{np.percentile(lengths,25):.0f}–{np.percentile(lengths,75):.0f}]")

    print(f"\n  Annotation-enriched Systems Update summaries: {len(sys_records):,}")
    if sys_records:
        su_len = np.array([len(r["summary"].split()) for r in sys_records])
        print(f"  Enriched text: median={np.median(su_len):.0f}  "
              f"IQR=[{np.percentile(su_len,25):.0f}–{np.percentile(su_len,75):.0f}]")
        print(f"\n  Sample enriched summary:")
        print(f"  {sys_records[1]['summary'][:400]}")

    # ── Save ──────────────────────────────────────────────────────────────────
    print(f"\n[3/4] Saving {OUTPUT_ALL}...")
    FIELDS = ["id", "source", "subtype", "date", "summary"]
    with open(OUTPUT_ALL, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader(); w.writerows(all_records)
    print(f"  {len(all_records):,} records → {OUTPUT_ALL}")

    print(f"\n[4/4] Saving {OUTPUT_SYS}...")
    with open(OUTPUT_SYS, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader(); w.writerows(sys_records)
    print(f"  {len(sys_records):,} records → {OUTPUT_SYS}")

    print(f"""
{"="*60}
DONE — two files produced:

  {OUTPUT_ALL}
    All 1,000 CASIE articles as raw text.
    Adds Motivation vocabulary (ransomware, phishing, breach).

  {OUTPUT_SYS}
    {len(sys_records):,} annotation-enriched Patch/Discover summaries.
    Dense with Systems Update vocabulary: CVE IDs, Vulnerable_System
    names, Patch releases, Discoverer organisations.
    These are the records most likely to anchor a Systems Update
    cluster in the TF-IDF space.

Next step: run 01_merge.py
{"="*60}""")
