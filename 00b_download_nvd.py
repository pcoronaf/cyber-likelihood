"""
00b_download_nvd.py
===================
Downloads NVD CVE annual feeds from the Fraunhofer FKIE community mirror
and builds a Systems-Update-focused narrative corpus for the NLP pipeline.

Source
------
  Fraunhofer FKIE — nvd-json-data-feeds
  https://github.com/fkie-cad/nvd-json-data-feeds
  Community reconstruction of the deprecated NVD JSON Data Feeds.
  Updated bi-hourly from the NVD API 2.0. No API key required.
  Not endorsed or certified by NVD/NIST.

Download URL pattern
---------------------
  https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{YEAR}.json.xz

Actual FKIE JSON schema (verified against real files)
------------------------------------------------------
  {
    "timestamp": "2026-04-22T00:00:41+00:00",
    "cve_count": 39057,
    "feed_name": "CVE-2024",
    "source": "fkie-cad/nvd-json-data-feeds",
    "cve_items": [          ← top-level array key
      {                     ← each item IS the CVE object directly (no nested wrapper)
        "id": "CVE-2024-0001",
        "vulnStatus": "Analyzed",
        "published": "2024-09-23T18:15:04.070",
        "descriptions": [{"lang": "en", "value": "..."}],
        "metrics": {
          "cvssMetricV31": [
            {"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", ...}}
          ]
        },
        "weaknesses": [{"description": [{"lang":"en","value":"CWE-1188"}]}],
        "configurations": [
          {"nodes": [{"cpeMatch": [{"vulnerable":true,"criteria":"cpe:2.3:a:vendor:product:..."}]}]}
        ]
      }
    ]
  }

Usage
-----
  python 00b_download_nvd.py                  # download 2010-2025
  python 00b_download_nvd.py --start 2015     # custom start year
  python 00b_download_nvd.py --years 2023 2024  # specific years only
  python 00b_download_nvd.py --min-cvss 7.0   # high-severity only
  python 00b_download_nvd.py --refresh        # re-download all cached files

  If you already downloaded the .xz files manually, put them in:
    ./data/nvd_cache/CVE-YEAR.json.xz
  The script will detect them and skip downloading.

Outputs
-------
  data/nvd_corpus.csv        id, source, date, cvss, severity, cwe, summary
  data/nvd_cache/            cached .xz files (one per year)

Citation
---------
  Fraunhofer FKIE (2023+). nvd-json-data-feeds.
  https://github.com/fkie-cad/nvd-json-data-feeds

  NIST National Vulnerability Database. https://nvd.nist.gov
"""

import os, sys, json, lzma, csv, time, argparse
import urllib.request, urllib.error
from datetime import datetime

# ── CONFIGURATION ──────────────────────────────────────────────────────────────
FKIE_BASE      = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download"
CACHE_DIR      = "../data/nvd_cache"
OUTPUT_CSV     = "../data/nvd_corpus.csv"
DEFAULT_START  = 2002
DEFAULT_END    = 2026
MIN_CVSS       = 4.0
MIN_DESC_WORDS = 15

os.makedirs(CACHE_DIR, exist_ok=True)
os.makedirs("../data",  exist_ok=True)


# ── FIELD EXTRACTORS ──────────────────────────────────────────────────────────

def extract_cvss(metrics: dict) -> tuple:
    """
    Return (score, severity, vector) preferring v4 > v3.1 > v3.0 > v2.
    Each metrics key maps to a list; first entry is primary.
    """
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data    = entries[0].get("cvssData", {})
            score   = data.get("baseScore")
            severity= data.get("baseSeverity", "")
            vector  = data.get("vectorString", "")
            if score is not None:
                return (float(score), severity.upper(), vector)
    return (None, None, None)


def extract_cwe(cve: dict) -> str:
    """Return first non-generic CWE label, e.g. 'CWE-787'."""
    for weakness in cve.get("weaknesses", []):
        for d in weakness.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-") and val not in ("NVD-CWE-Other", "NVD-CWE-noinfo"):
                return val
    return ""


def extract_products(cve: dict, max_products: int = 5) -> list:
    """
    Parse CPE match criteria to extract unique vendor/product pairs.
    CPE 2.3 format: cpe:2.3:TYPE:VENDOR:PRODUCT:VERSION:...
    """
    products = set()
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", False):
                    continue
                cpe   = match.get("criteria", "")
                parts = cpe.split(":")
                if len(parts) >= 5 and parts[1] == "2.3":
                    vendor  = parts[3].replace("_", " ").replace("\\/", "/")
                    product = parts[4].replace("_", " ").replace("\\/", "/")
                    if vendor not in ("*", "-", "") and product not in ("*", "-", ""):
                        products.add(f"{vendor} {product}")
                if len(products) >= max_products:
                    break
            if len(products) >= max_products:
                break
    return sorted(products)


# ── NARRATIVE BUILDER ─────────────────────────────────────────────────────────

def build_narrative(cve_id: str, desc: str, score, severity: str,
                    cwe: str, published: str, products: list) -> str:
    """
    Build a Systems-Update-dense narrative.

    Format:
      [CVE-2024-0001] [CVSS:9.8 CRITICAL] [CWE-787] [2024-01-15]
      <description>. Affected: <products>. Immediate patching required.

    The structured header guarantees that Systems Update vocabulary tokens
    (CVE, CVSS, CWE, patch, update, affected) are present in every record
    regardless of how brief the original description is.
    """
    header_parts = [cve_id]
    if score is not None:
        header_parts.append(f"CVSS:{score:.1f} {severity}")
    if cwe:
        header_parts.append(cwe)
    if published:
        header_parts.append(published[:10])   # YYYY-MM-DD
    header = "[" + "] [".join(header_parts) + "]"

    parts = [header, desc.strip()]

    if products:
        parts.append(f"Affected: {', '.join(products[:4])}.")

    if score is not None:
        if score >= 7.0:
            parts.append("Immediate patching required.")
        elif score >= 4.0:
            parts.append("Patching recommended.")

    return " ".join(parts)


# ── DOWNLOADER ────────────────────────────────────────────────────────────────

def download_year(year: int, refresh: bool = False, cache_dir: str = CACHE_DIR) -> str:
    """
    Download CVE-{year}.json.xz to CACHE_DIR if not already cached.
    Returns the local file path, or None on failure.
    """
    dest = os.path.join(cache_dir, f"CVE-{year}.json.xz")
    url  = f"{FKIE_BASE}/CVE-{year}.json.xz"

    if os.path.isfile(dest) and not refresh:
        size_mb = os.path.getsize(dest) / 1e6
        print(f"  CVE-{year}.json.xz  [cached, {size_mb:.1f} MB]")
        return dest

    print(f"  Downloading CVE-{year}.json.xz from FKIE mirror ...")
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "nvd-corpus-builder/1.0"}
        )
        with urllib.request.urlopen(req, timeout=180) as r:
            total      = int(r.headers.get("Content-Length", 0))
            downloaded = 0
            with open(dest, "wb") as f:
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    # Detect HTML error page (redirect not followed by proxy)
                    if downloaded == 0 and chunk[:5] in (b"<!DOC", b"<html", b"<?xml"):
                        f.close()
                        os.unlink(dest)
                        print(f"  ERROR: received HTML instead of binary for {year}.")
                        print(f"  Download manually:")
                        print(f"    wget -L \"{url}\" -O {dest}")
                        print(f"    # or: curl -L \"{url}\" -o {dest}")
                        return None
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total:
                        sys.stdout.write(
                            f"\r  CVE-{year}: {downloaded/1e6:.1f}/{total/1e6:.1f} MB "
                            f"({downloaded/total*100:.0f}%)"
                        )
                        sys.stdout.flush()
        sys.stdout.write("\n")

        # Sanity check
        size = os.path.getsize(dest)
        if size < 1024:
            os.unlink(dest)
            print(f"  ERROR: file too small ({size} bytes) — download failed.")
            return None

        print(f"  Saved {size/1e6:.1f} MB → {dest}")
        return dest

    except urllib.error.HTTPError as e:
        print(f"\n  HTTP {e.code} for CVE-{year}: {url}")
        if e.code in (403, 404):
            print(f"  This year may not be available, or GitHub is blocking the redirect.")
            print(f"  Try manually: wget -L \"{url}\" -O {dest}")
        return None
    except Exception as e:
        print(f"\n  Download error for {year}: {e}")
        return None


# ── YEAR PARSER ───────────────────────────────────────────────────────────────

def parse_year(xz_path: str, year: int,
               min_cvss: float, min_words: int) -> list:
    """
    Decompress and parse one year's FKIE feed.

    FKIE schema:
      Top-level: {"cve_items": [...]}          ← "cve_items", NOT "vulnerabilities"
      Each item: CVE object directly            ← no nested {"cve": {...}} wrapper
      vulnStatus values: "Analyzed", "Modified", "Rejected", "Awaiting Analysis", etc.
    """
    try:
        with lzma.open(xz_path, "rt", encoding="utf-8") as f:
            data = json.load(f)
    except lzma.LZMAError as e:
        print(f"  lzma error ({year}): {e}")
        print(f"  File may be corrupt. Delete and re-download: rm {xz_path}")
        return []
    except json.JSONDecodeError as e:
        print(f"  JSON error ({year}): {e}")
        print(f"  File may have downloaded as HTML. Delete and re-download: rm {xz_path}")
        return []
    except Exception as e:
        print(f"  Parse error ({year}): {e}")
        return []

    # ── The actual key is "cve_items" (not "vulnerabilities") ──────────────
    items = data.get("cve_items", [])
    if not items:
        # Fallback: some older FKIE versions used "vulnerabilities"
        items = data.get("vulnerabilities", [])
        if not items:
            print(f"  WARNING: no CVE items found in {xz_path}")
            print(f"  Top-level keys: {list(data.keys())}")
            return []

    records   = []
    rejected  = 0
    skipped_d = 0
    skipped_c = 0

    for cve in items:
        # ── Each item IS the CVE directly (no ["cve"] wrapper) ─────────────
        # vulnStatus can be "Rejected", "Rejected - Duplicate", etc.
        if "reject" in cve.get("vulnStatus", "").lower():
            rejected += 1
            continue

        cve_id    = cve.get("id", "")
        published = cve.get("published", "")

        # English description with minimum word count
        desc = next(
            (d["value"] for d in cve.get("descriptions", [])
             if d.get("lang") == "en"
             and len(d.get("value", "").split()) >= min_words),
            None
        )
        if not desc:
            skipped_d += 1
            continue

        # CVSS score filter
        score, severity, _ = extract_cvss(cve.get("metrics", {}))
        if score is None or score < min_cvss:
            skipped_c += 1
            continue

        # Metadata
        cwe      = extract_cwe(cve)
        products = extract_products(cve)

        records.append({
            "id":       cve_id,
            "source":   "NVD",
            "date":     published[:10] if published else "",
            "cvss":     str(score),
            "severity": severity,
            "cwe":      cwe,
            "summary":  build_narrative(
                cve_id, desc, score, severity, cwe, published, products
            ),
        })

    print(f"    {year}: {len(records):>6,} accepted  "
          f"(of {len(items):,} total — "
          f"rejected={rejected}, short_desc={skipped_d}, low_cvss={skipped_c})")
    return records


# ── MAIN ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Download NVD annual feeds (FKIE mirror) and build Systems-Update corpus"
    )
    parser.add_argument("--start",     type=int, default=DEFAULT_START)
    parser.add_argument("--end",       type=int, default=DEFAULT_END)
    parser.add_argument("--years",     type=int, nargs="+",
                        help="Specific years (overrides --start/--end)")
    parser.add_argument("--min-cvss",  type=float, default=MIN_CVSS,
                        help=f"Minimum CVSS score (default {MIN_CVSS})")
    parser.add_argument("--min-words", type=int, default=MIN_DESC_WORDS,
                        help=f"Minimum description words (default {MIN_DESC_WORDS})")
    parser.add_argument("--refresh",   action="store_true",
                        help="Re-download even if cached")
    parser.add_argument("--output",    default=OUTPUT_CSV)
    parser.add_argument("--cache-dir", default=CACHE_DIR,
                        help="Directory for cached .xz files")
    args = parser.parse_args()

    cache_dir = args.cache_dir
    os.makedirs(cache_dir, exist_ok=True)

    years = args.years or list(range(args.start, args.end + 1))

    print("=" * 62)
    print(f"NVD CVE CORPUS BUILDER — FKIE Mirror {datetime.now()}")
    print(f"  Years:     {years[0]}–{years[-1]}  ({len(years)} files)")
    print(f"  Filter:    CVSS >= {args.min_cvss}, desc >= {args.min_words} words")
    print(f"  Cache:     {CACHE_DIR}/")
    print(f"  Output:    {args.output}")
    print("=" * 62)

    # ── Check for files already in cache dir (manually placed) ──────────────
    manual = []
    for year in years:
        path = os.path.join(cache_dir, f"CVE-{year}.json.xz")
        if os.path.isfile(path) and not args.refresh:
            manual.append(year)
    if manual:
        print(f"\nFound {len(manual)} pre-cached files — skipping download for those.")

    all_records = []
    failed_years = []
    t0 = time.time()

    for year in years:
        print(f"\n[{year}]")
        xz_path = download_year(year, args.refresh, cache_dir)
        if not xz_path:
            failed_years.append(year)
            continue
        recs = parse_year(xz_path, year, args.min_cvss, args.min_words)
        all_records += recs

    # ── Results ──────────────────────────────────────────────────────────────
    print(f"\n{'='*62}")
    print(f"TOTAL RECORDS: {len(all_records):,}")

    if failed_years:
        print(f"\nFailed years (download or parse error): {failed_years}")
        print("For failed years, try downloading manually:")
        for y in failed_years:
            dest = os.path.join(cache_dir, f"CVE-{y}.json.xz")
            url  = f"{FKIE_BASE}/CVE-{y}.json.xz"
            print(f"  wget -L \"{url}\" -O {dest}")

    if not all_records:
        print("\nNo records produced. Check the errors above.")
        sys.exit(1)

    # Stats
    from collections import Counter
    sev_dist = Counter(r["severity"] for r in all_records)
    print("\nSeverity:")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", ""):
        c = sev_dist.get(sev, 0)
        if c:
            print(f"  {sev or 'UNKNOWN':<10} {c:>7,}  ({c/len(all_records)*100:.1f}%)")

    import numpy as np
    lengths = np.array([len(r["summary"].split()) for r in all_records])
    print(f"\nNarrative length (words):  "
          f"median={np.median(lengths):.0f}  "
          f"P25={np.percentile(lengths,25):.0f}  "
          f"P75={np.percentile(lengths,75):.0f}")

    # Sample
    print("\nSample narrative:")
    sample = next((r for r in all_records if r["severity"] == "CRITICAL"), all_records[0])
    print(f"  {sample['summary'][:350]}")

    # ── Save ─────────────────────────────────────────────────────────────────
    print(f"\nSaving to {args.output} ...")
    FIELDS = ["id", "source", "date", "cvss", "severity", "cwe", "summary"]
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(all_records)

    size_mb = os.path.getsize(args.output) / 1e6
    print(f"Saved {len(all_records):,} records  ({size_mb:.1f} MB)  "
          f"in {time.time()-t0:.0f}s")

    print(f"""
{'='*62}
DONE. Next steps:
  python 01_merge.py                 (NVD included automatically)
  python 02a_extract_collocations.py (rebuild phrase table)
  python 02_nlp_pipeline.py
  python 03_clustering.py
{'='*62}""")


if __name__ == "__main__":
    main()
