"""
path_config.py
==============
Central path configuration for the reproduction pipeline.
Edit the paths in this file once; all scripts import from here.

Run setup.sh first to clone the required repositories.
"""
import os, glob, sys
from datetime import datetime


# ── User-supplied CSV files (place in ./data/) ────────────────────────────────
DATA_DIR      = "../data"
HM_MAIN_CSV   = os.path.join(DATA_DIR, "hackmageddon_merged.csv")
HM_ABBI_CSV   = os.path.join(DATA_DIR, "hackmageddon_merged_abbiati.csv")
CISSM_CSV     = os.path.join(DATA_DIR, "cissm_2014_mar2026.csv")
EUREPOC_CSV   = os.path.join(DATA_DIR, "eurepoc_global_dataset_1_3.csv")

# ── Git-cloned repositories (cloned by setup.sh) ─────────────────────────────
VCDB_JSON_DIR   = "./VCDB/data/json"
ATTACK_STIX_DIR = "./attack-stix-data/enterprise-attack"
D3FEND_TTL      = "./d3fend-ontology/src/ontology/d3fend-protege.ttl"

# ── Pipeline I/O ──────────────────────────────────────────────────────────────
OUTPUT_DIR    = "./output"
CLUSTERED_PKL = "./output/corpus_clustered.pkl"

print (f"   {datetime.now()}")
# ── ATT&CK auto-detection ─────────────────────────────────────────────────────
def find_attack_bundle(directory=ATTACK_STIX_DIR):
    """Return path to highest available ATT&CK enterprise bundle."""
    candidates = [f for f in glob.glob(os.path.join(directory, "enterprise-attack-*.json"))
                  if os.path.basename(f) != "enterprise-attack.json"]
    if not candidates:
        sys.exit(
            f"\nERROR: No ATT&CK enterprise bundle found in {directory}\n"
            f"Fix:   git clone --depth=1 "
            f"https://github.com/mitre-attack/attack-stix-data.git\n"
        )
    def _ver(path):
        ver = os.path.basename(path).replace("enterprise-attack-","").replace(".json","")
        try: return tuple(int(p) for p in ver.split("."))
        except: return (0,)
    return sorted(candidates, key=_ver)[-1]

# ── Pre-flight check ──────────────────────────────────────────────────────────
def check_paths(require_csvs=True, require_repos=True):
    """
    Call at the start of any script to catch missing files early.
    Args:
        require_csvs:  check for uploaded CSV files in ../data/
        require_repos: check for cloned repositories
    """
    errors = []

    if require_repos:
        if not os.path.isdir(VCDB_JSON_DIR):
            errors.append(
                f"  VCDB not found at {VCDB_JSON_DIR}\n"
                f"  Fix: git clone --depth=1 https://github.com/vz-risk/VCDB.git"
            )
        if not os.path.isdir(ATTACK_STIX_DIR):
            errors.append(
                f"  ATT&CK STIX not found at {ATTACK_STIX_DIR}\n"
                f"  Fix: git clone --depth=1 "
                f"https://github.com/mitre-attack/attack-stix-data.git"
            )
        if not os.path.isfile(D3FEND_TTL):
            errors.append(
                f"  D3FEND TTL not found at {D3FEND_TTL}\n"
                f"  Fix: git clone --depth=1 "
                f"https://github.com/d3fend/d3fend-ontology.git"
            )

    if require_csvs:
        for label, path in [
            ("Hackmageddon main",    HM_MAIN_CSV),
            ("Hackmageddon Abbiati", HM_ABBI_CSV),
            ("CISSM",                CISSM_CSV),
            ("EuRepoC",              EUREPOC_CSV),
        ]:
            if not os.path.isfile(path):
                errors.append(
                    f"  {label} CSV not found: {path}\n"
                    f"  Place the file in {DATA_DIR}/"
                )

    if errors:
        print("\nERROR — Missing required files. Run setup.sh first.\n")
        for e in errors: print(e)
        sys.exit(1)

    os.makedirs(OUTPUT_DIR, exist_ok=True)
