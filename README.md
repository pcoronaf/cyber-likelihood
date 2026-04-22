# Measuring Likelihood in Cybersecurity
## Corona-Fraga et al. (2026)

---

## Scripts — run in order

| Script | What it does | Input | Output |
|---|---|---|---|
| `01_merge.py` | Merge VCDB + HM_MAIN + HM_ABBIATI  | Raw CSVs/JSONs | `merged_corpus.csv/pkl` |
| `02a_extract_collocations.py` | Extract empirical phrase collocations via NPMI + G² | `*_corpus.pkl` | `phrase_table.py`, `collocations_*.tsv` |
| `02_nlp_pipeline.py` | NLP normalization (fixed lemmatizer, phrase promotion) | `merged_corpus.pkl` | `corpus_normalized.pkl` |
| `03_clustering.py` | TF-IDF → SVD → spherical k-means K=4 | `corpus_normalized.pkl` | `corpus_clustered.pkl`, arrays |
| `04_graph.py` | Unified knowledge graph (Artifact A1) | ATT&CK + D3FEND + clustered corpus | `unified_graph.pkl/json` |

### Two corpus options

Use `01_merge.py` for the **three-source corpus** (closest to the paper):
```
VCDB + HM_MAIN + HM_ABBIATI → ~27,000 records
```

Then set `INPUT_PKL` at the top of `02_nlp_pipeline.py` accordingly.

---

## Requirements

```bash
pip install scikit-learn numpy scipy datasketch networkx rdflib
```

Clone external data sources:
```bash
git clone --depth=1 https://github.com/vz-risk/VCDB.git
git clone --depth=1 https://github.com/mitre-attack/attack-stix-data.git
git clone --depth=1 https://github.com/d3fend/d3fend-ontology.git
```

---

## Configure paths

Edit the `CONFIGURE PATHS` section at the top of each script. All scripts
read from and write to `./output/` by default.

---

## Key fixes vs. paper

### Lemmatizer (02_nlp_pipeline.py)
The `-ation -> e` suffix rule in a naive lemmatizer silently destroys
critical security vocabulary:
- `authentication` → `authenticae` (broken)
- `exfiltration`   → `exfiltrae`   (broken)
- `information`    → `informae`    (broken)

**Fix:** An explicit exception dictionary covering all security `-ation`
words returns them unchanged. No suffix rule applies to this class.

### Phrase table (02a_extract_collocations.py)
This script extracts collocations using:

- **NPMI** (Normalised Pointwise Mutual Information): measures how much
  more a pair co-occurs than chance predicts.
- **G² (Dunning, 1993)**: log-likelihood ratio, preferred over chi² for
  count data, stable at low frequencies.

Parameters: `min_df_bigram=20`, `min_df_trigram=10`, `NPMI >= 0.30`,
`G² >= 15.0`, domain-filtered against a cybersecurity seed lexicon.

Result: **2,312 corpus-driven collocations** (vs. 120 hand-authored ones),
with top entries including `social_security_numbers` (G²=8,460),
`notice_data_breach` (G²=7,102), `lockbit_ransomware_gang` (G²=3,343),
`state-sponsored_hacking_group` (G²=2,336).

### Construct assignment (03_clustering.py)
The paper claims four constructs emerge: Exposure, Traceability, Motivation,
Systems Update. The empirical result from this reproduction:

| Cluster | Theme | Construct |
|---|---|---|
| C1 (17%) | Healthcare PHI breach notifications | Motivation |
| C2 (23%) | Threat intel research reports | Motivation |
| C3 (52%) | Generic attacks, hacks, DDoS | **Exposure** |
| C4 (7%)  | Pure ransomware incidents | Motivation |

**Traceability and Systems Update do not emerge as distinct clusters.**

Root cause: all available sources (VCDB, Hackmageddon, CISSM, EuRepoC)
are external incident reports describing *what happened*. Traceability
requires vocabulary about detection failures (SIEM gaps, log coverage,
audit trails) and Systems Update requires vocabulary about patch failures
(CVE, unpatched, legacy systems). These describe internal control failures,
not externally observable events.

The paper's Traceability and Systems Update clusters likely reflect the
complete Hackmageddon archive (2011-2024), which we could only partially
reproduce (2011-2012 via Abbiati + 2020-2024 via main file, missing
2013-2019 — roughly 8,000-10,000 entries).

---

## Output files after full pipeline

| File | Description |
|---|---|
| `merged_corpus.csv` | Raw three-source corpus |
| `five_source_corpus.csv` | Raw five-source corpus |
| `phrase_table.py` | Empirical collocation table (imported by 02) |
| `collocations_accepted.tsv` | Ranked collocations with NPMI and G² scores |
| `corpus_normalized.pkl` | Normalized corpus |
| `tfidf_matrix.npz` | Sparse TF-IDF matrix |
| `tfidf_vectorizer.pkl` | Fitted vectorizer |
| `svd_embeddings.npy` | Document embeddings Z = U_k Σ_k |
| `cluster_labels.npy` | Cluster assignment (0-3) per document |
| `cluster_centers.npy` | L2-normalized cluster centroids |
| `term_centroids.npy` | Mean TF-IDF per cluster |
| `corpus_clustered.pkl` | Corpus with cluster and construct fields |
| `silhouette_scores.json` | Silhouette scores for K=2..9 |
| `pipeline_results.json` | Summary statistics |
| `unified_graph.pkl` | NetworkX MultiDiGraph (Artifact A1) |
| `unified_graph.json` | Same graph as node-link JSON |

---

## Citations

Manning & Schütze (1999). *Foundations of Statistical NLP*, ch. 5.

Dunning (1993). Accurate Methods for the Statistics of Surprise and
Coincidence. *Computational Linguistics* 19(1).

Harry, C. & Gallagher, N. (2018). Classifying Cyber Events.
*Journal of Information Warfare* 17(3), 17-31.

Passeri, P. (2011-2024). Hackmageddon: Cyber attacks statistics.
https://www.hackmageddon.com/

Zettl-Schabath et al. (2025). Global Dataset of Cyber Incidents (1.3.2).
European Repository of Cyber Incidents. https://doi.org/10.5281/zenodo.14965395
