#!/usr/bin/env bash
# =============================================================================
# setup.sh
# =============================================================================
# Clones all external data repositories required.
# Run this ONCE from the project root directory before running any scripts.
#
# What it downloads:
#   VCDB             ~120 MB   github.com/vz-risk/VCDB
#   ATT&CK STIX data ~200 MB   github.com/mitre-attack/attack-stix-data
#   D3FEND ontology  ~  5 MB   github.com/d3fend/d3fend-ontology
#
# Expected directory structure after running:
#   ./VCDB/                              ← incident JSON files
#   ./attack-stix-data/                  ← ATT&CK STIX bundles
#   ./d3fend-ontology/                   ← D3FEND TTL ontology
#   ../data/                             ←  uploaded CSV files
#   ./output/                            ← created by scripts
#
# Requirements: git, python3, pip
# =============================================================================

set -e

echo "=========================================="
echo "REPRODUCTION PIPELINE SETUP"
echo "=========================================="

# ── Python dependencies ───────────────────────────────────────────────────────
echo ""
echo "[1/4] Installing Python dependencies..."
pip install scikit-learn numpy scipy datasketch networkx rdflib 2>&1 | grep -E "^(Installing|Successfully|Requirement)"

# ── VCDB ──────────────────────────────────────────────────────────────────────
echo ""
echo "[2/4] Cloning VCDB (VERIS Community Database)..."
if [ -d "VCDB" ]; then
    echo "  VCDB/ already exists — skipping clone."
    echo "  To refresh: rm -rf VCDB && bash setup.sh"
else
    git clone --depth=1 https://github.com/vz-risk/VCDB.git
    N=$(find VCDB/data/json -name "*.json" | wc -l)
    echo "  Done: $N incident JSON files"
fi

# ── ATT&CK STIX ───────────────────────────────────────────────────────────────
echo ""
echo "[3/4] Cloning ATT&CK STIX data..."
if [ -d "attack-stix-data" ]; then
    echo "  attack-stix-data/ already exists — skipping clone."
else
    git clone --depth=1 https://github.com/mitre-attack/attack-stix-data.git
    echo "  Done: enterprise + ICS + mobile ATT&CK bundles"
fi

# Verify the specific version used by 04_graph.py
ATTACK_FILE="attack-stix-data/enterprise-attack/enterprise-attack-16.1.json"
if [ -f "$ATTACK_FILE" ]; then
    echo "  Found: $ATTACK_FILE"
else
    echo "  WARNING: enterprise-attack-16.1.json not found."
    echo "  Available versions:"
    ls attack-stix-data/enterprise-attack/enterprise-attack-*.json 2>/dev/null \
        | sed 's/.*enterprise-attack-/    /' | sed 's/\.json//'
    echo "  Update ATTACK_STIX in 04_graph.py to match an available version."
fi

# ── D3FEND ontology ───────────────────────────────────────────────────────────
echo ""
echo "[4/4] Cloning D3FEND ontology..."
if [ -d "d3fend-ontology" ]; then
    echo "  d3fend-ontology/ already exists — skipping clone."
else
    git clone --depth=1 https://github.com/d3fend/d3fend-ontology.git
    echo "  Done: D3FEND TTL ontology"
fi

# ── Verify data/ directory ────────────────────────────────────────────────────
echo ""
echo "Checking ../data/ directory for uploaded CSV files..."
REQUIRED=(
    "hackmageddon_merged.csv"
    "hackmageddon_merged_abbiati.csv"
    "cissm_2014_mar2026.csv"
    "eurepoc_global_dataset_1_3.csv"
)
MISSING=0
for f in "${REQUIRED[@]}"; do
    if [ -f "../data/$f" ]; then
        N=$(wc -l < "../data/$f")
        echo "  OK  ../data/$f  ($N lines)"
    else
        echo "  MISSING  ../data/$f"
        MISSING=$((MISSING + 1))
    fi
done

if [ "$MISSING" -gt 0 ]; then
    echo ""
    echo "  $MISSING file(s) missing. Copy them into ../data/ before running."
    echo "  Expected sources:"
    echo "    hackmageddon_merged.csv        — Hackmageddon main timeline"
    echo "    hackmageddon_merged_abbiati.csv — Hackmageddon 2011-2012 supplement"
    echo "    cissm_2014_mar2026.csv          — UMD CISSM Cyber Events Database"
    echo "    eurepoc_global_dataset_1_3.csv  — EuRepoC Global Dataset v1.3"
fi

# ── Create output directory ───────────────────────────────────────────────────
mkdir -p output
echo ""
echo "Created ./output/ directory"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "=========================================="
echo "SETUP COMPLETE — run order:"
echo "=========================================="
echo "  1. bash setup.sh                        (this script, already done)"
echo "  2. python 01_merge.py                   (three-source corpus)"
echo "  3. python 02a_extract_collocations.py   (build phrase_table.py)"
echo "  4. python 02_nlp_pipeline.py            (normalize text)"
echo "  5. python 03_clustering.py              (TF-IDF + SVD + k-means)"
echo "  6. python 04_graph.py                   (knowledge graph)"
echo "=========================================="
