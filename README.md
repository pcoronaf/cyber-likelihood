# Measuring Likelihood in Cybersecurity
## Corona-Fraga et al. (2026)

---

## Scripts — run in order

| Script | What it does | Input | Output |
|---|---|---|---|
| `01_merge.py` | Merge VCDB + HM_MAIN + HM_ABBIATI + CASIE + SIEM | Raw CSVs/JSONs | `merged_corpus.csv/pkl` |
| `02a_extract_collocations.py` | Extract empirical phrase collocations via NPMI + G² | `*_corpus.pkl` | `phrase_table.py`, `collocations_*.tsv` |
| `02_nlp_pipeline.py` | NLP normalization (fixed lemmatizer, phrase promotion) | `merged_corpus.pkl` | `corpus_normalized.pkl` |
| `03_clustering.py` | TF-IDF → SVD → spherical k-means K=4 | `corpus_normalized.pkl` | `corpus_clustered.pkl`, arrays |
| `04_graph.py` | Unified knowledge graph (Artifact A1) | ATT&CK + D3FEND + clustered corpus | `unified_graph.pkl/json` |

### Two corpus options

Use `01_merge.py` for the **corpora** :
```
Comment the sources in 01_merge.py to select datasets to be processed.
```

Then set `INPUT_PKL` at the top of `02_nlp_pipeline.py` accordingly.

---

## Requirements

Run in virtual environment
```bash
python3 -m venv ~/.venvs/cyber-likelihood
source ~/.venvs/cyber-likelihood/bin/activate

```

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
| `silhouette_scores.json` | Silhouette scores for K=2..12 |
| `pipeline_results.json` | Summary statistics |
| `unified_graph.pkl` | NetworkX MultiDiGraph (Artifact A1) |
| `unified_graph.json` | Same graph as node-link JSON |

---

## Metric registry (Artifact A3)
`metric_registry.yaml` — the complete metric registry: 27 metrics across
the four constructs (E=8, T=7, M=7, U=5) with gathering methods, formulas,
orientations, normalization conventions, the confidence model
(c_i = kappa_i * phi_i * s_i), and the aggregation and likelihood rules.

