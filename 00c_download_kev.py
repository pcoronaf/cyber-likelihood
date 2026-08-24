"""
00c_download_kev.py
===================
Downloads the CISA Known Exploited Vulnerabilities (KEV) catalog and builds
a Systems-Update-focused narrative corpus for the NLP pipeline.

Source
------
  CISA Known Exploited Vulnerabilities Catalog (official JSON feed)
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  Updated continuously by CISA. No API key required.

KEV JSON schema (stable since 2021)
------------------------------------
  {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "...",
    "dateReleased": "...",
    "count": N,
    "vulnerabilities": [
      {
        "cveID": "CVE-2023-34362",
        "vendorProject": "Progress",
        "product": "MOVEit Transfer",
        "vulnerabilityName": "...",
        "dateAdded": "2023-06-02",
        "shortDescription": "...",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2023-06-23",
        "knownRansomwareCampaignUse": "Known" | "Unknown",
        "notes": "...",
        "cwes": ["CWE-89"]
      }
    ]
  }

Usage
-----
  python 00c_download_kev.py                    # download and build
  python 00c_download_kev.py --refresh          # re-download cached feed
  python 00c_download_kev.py --input kev.json   # use a manually downloaded file

  If you already downloaded the JSON manually, put it in:
    ./data/kev_cache/known_exploited_vulnerabilities.json
  The script will detect it and skip downloading.

Output
------
  ../data/kev_corpus.csv    id, source, date, vendor, product, ransomware, summary

  Record format (consumed by load_kev in 01_merge.py):
    [KEV ACTIVELY EXPLOITED] [CVE-ID] [Vendor Product] description.
    Required action: <action> Ransomware campaigns: Known/Unknown.

  The structured header guarantees that exploitation and remediation
  vocabulary (exploited, patch, update, ransomware) is present in every
  record regardless of how brief the short description is.

Citation
---------
  CISA. Known Exploited Vulnerabilities Catalog.
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

import os
import sys
import json
import csv
import argparse
import urllib.request

KEV_URL    = ("https://www.cisa.gov/sites/default/files/feeds/"
              "known_exploited_vulnerabilities.json")
CACHE_DIR  = "./data/kev_cache"
CACHE_FILE = os.path.join(CACHE_DIR, "known_exploited_vulnerabilities.json")
OUTPUT_CSV = "../data/kev_corpus.csv"


# ── DOWNLOADER ────────────────────────────────────────────────────────────────

def download_kev(refresh: bool = False) -> str:
    """Download the KEV feed to CACHE_FILE if not already cached."""
    os.makedirs(CACHE_DIR, exist_ok=True)

    if os.path.isfile(CACHE_FILE) and not refresh:
        size_mb = os.path.getsize(CACHE_FILE) / 1e6
        print(f"  known_exploited_vulnerabilities.json  [cached, {size_mb:.1f} MB]")
        return CACHE_FILE

    print("  Downloading KEV catalog from CISA ...")
    req = urllib.request.Request(
        KEV_URL, headers={"User-Agent": "kev-corpus-builder/1.0"}
    )
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read()
    with open(CACHE_FILE, "wb") as f:
        f.write(data)
    print(f"  Saved {len(data)/1e6:.1f} MB -> {CACHE_FILE}")
    return CACHE_FILE


# ── NARRATIVE BUILDER ─────────────────────────────────────────────────────────

def build_narrative(v: dict) -> str:
    """
    Build the KEV narrative in the exact format documented in
    load_kev (01_merge.py):

      [KEV ACTIVELY EXPLOITED] [CVE-ID] [Vendor Product] description.
      Required action: <action> Ransomware campaigns: Known/Unknown.
    """
    cve     = (v.get("cveID") or "").strip()
    vendor  = (v.get("vendorProject") or "").strip()
    product = (v.get("product") or "").strip()
    desc    = (v.get("shortDescription") or "").strip()
    action  = (v.get("requiredAction") or "Apply updates per vendor instructions.").strip()
    ransom  = (v.get("knownRansomwareCampaignUse") or "Unknown").strip()

    header_parts = ["KEV ACTIVELY EXPLOITED"]
    if cve:
        header_parts.append(cve)
    vp = " ".join(p for p in (vendor, product) if p)
    if vp:
        header_parts.append(vp)
    header = "[" + "] [".join(header_parts) + "]"

    if desc and not desc.endswith("."):
        desc += "."
    if action and not action.endswith("."):
        action += "."

    return (f"{header} {desc} Required action: {action} "
            f"Ransomware campaigns: {ransom}.")


# ── MAIN ──────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true",
                    help="re-download the feed even if cached")
    ap.add_argument("--input", default=None,
                    help="path to a manually downloaded KEV JSON file")
    ap.add_argument("--output", default=OUTPUT_CSV,
                    help=f"output CSV path (default: {OUTPUT_CSV})")
    args = ap.parse_args()

    print("=" * 60)
    print("KEV corpus builder")
    print("=" * 60)

    src = args.input if args.input else download_kev(refresh=args.refresh)
    if not os.path.isfile(src):
        sys.exit(f"ERROR: KEV file not found: {src}")

    with open(src, encoding="utf-8") as f:
        feed = json.load(f)

    vulns = feed.get("vulnerabilities", [])
    print(f"  Catalog version: {feed.get('catalogVersion', '?')}  "
          f"released: {feed.get('dateReleased', '?')[:10]}  "
          f"entries: {len(vulns):,}")

    records = []
    for v in vulns:
        cve = (v.get("cveID") or "").strip()
        if not cve:
            continue
        records.append({
            "id":         f"KEV_{cve}",
            "source":     "KEV",
            "date":       (v.get("dateAdded") or "")[:10],
            "vendor":     (v.get("vendorProject") or "").strip(),
            "product":    (v.get("product") or "").strip(),
            "ransomware": (v.get("knownRansomwareCampaignUse") or "Unknown").strip(),
            "summary":    build_narrative(v),
        })

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    fields = ["id", "source", "date", "vendor", "product", "ransomware", "summary"]
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(records)

    ransomware_known = sum(1 for r in records if r["ransomware"] == "Known")
    print(f"\n  Saved {len(records):,} records -> {args.output}")
    print(f"  Known ransomware campaign use: {ransomware_known:,} "
          f"({ransomware_known / max(len(records), 1) * 100:.1f}%)")
    if records:
        print("\n  Sample record:")
        print(f"  {records[0]['summary'][:350]}")
    print("\nNext step: enable KEV_CSV in 01_merge.py and run it.")
    print("=" * 60)


if __name__ == "__main__":
    main()
