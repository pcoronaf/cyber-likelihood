# Cyber likelihood | ETMU

## Consolidated thesis release · A–F

Use [ETMU_F/README.md](ETMU_F/README.md) for the integrated reproduction workflow and [the phase A notes](reproduction/README.md) for historical provenance. This branch builds on the phase B corpus tools below. The reference environment uses 64-bit CPython 3.12.14. Start from the repository root in a fresh virtual environment.

```sh
python -m pip install -r ETMU_F/requirements.txt
python ETMU_F/reproducir.py demo --salida ../etmu-demo
```

The offline demo runs 68 tests and produces synthetic examples for graph extraction, scoring, control prioritization and statistical evaluation. Use a new destination outside the checkout for every run. The public demo replaces the individual field profile in the academic package with synthetic inputs. The `campo` mode reconstructs that example from authorized local inputs. The `corpus` mode requires the two April archives. Neither mode downloads research data.

| Phase | Entry point | Purpose |
| --- | --- | --- |
| A | [History audit](reproduction/audit_history.py) | Coverage and provenance of the study |
| B | [Text replication](ETMU_F/ETMU_B/replica.py) | Independent April replication and clustering |
| C | [Profile query](ETMU_F/ETMU_C/perfil.sql) and [model](ETMU_F/ETMU_C/modelo.py) | Graph extraction and calculation of L |
| D | [Prioritization](ETMU_F/ETMU_D/priorizar.py) | Control ranking and retrospective comparison |
| E | [Evaluation](ETMU_F/ETMU_E/evaluar.py) | Paired changes, correlations and sensitivity checks |
| F | [Reproduction runner](ETMU_F/reproducir.py) | Integrated checks and isolated output directories |

The organizational indicator tracks conditions at two observation dates. Ranking agreement measures computational reproducibility. The study provides no causal estimate of control effectiveness or calibrated probability of a future incident.

---

## Reproducing the text analysis

The organizational assessment and the text experiment have different populations. See [field documentation](reproduction/README.md). A text cluster is not evidence of the condition of an organization. Keep source data, manifests, record identifiers, text, outputs and field notes outside the repository.

## Controlled text runs

The historical snapshots remain available in Git. The new entry point is `run_corpus.py`. The profile names indicate the target design. A new execution does not authenticate a historical run. Use one clean checkout, an isolated Python environment, a new private output directory and a manifest for each run. Run the following commands from the root.

```bash
python -m pip install numpy scipy scikit-learn datasketch threadpoolctl
python -m unittest discover -s tests -p test_corpus.py
python -c "import platform,importlib.metadata as m; print(platform.python_version()); print({p:m.version(p) for p in ['numpy','scipy','scikit-learn','datasketch','threadpoolctl']})"
git rev-parse HEAD
python run_corpus.py ../private/public.json ../private/experiment-01
```

Record the actual versions and full commit in the manifest. Pin the same versions for subsequent comparisons. Preserve the full environment separately with `python -m pip freeze`. Example with placeholders to replace before use

```json
{
  "profile": "august-public",
  "revision": "<full commit>",
  "python": "<version>",
  "packages": {
    "numpy":"<version>", "scipy":"<version>", "scikit-learn":"<version>",
    "datasketch":"<version>", "threadpoolctl":"<version>"
  },
  "dedup": "verified",
  "dimensions": [150],
  "sources": {
    "VCDB": {"path":"./VCDB/data/json","version":"<snapshot>"},
    "HM_MAIN": {"path":"../data/hackmageddon_merged.csv","version":"<snapshot>"},
    "HM_ABBIATI": {"path":"../data/hackmageddon_merged_abbiati.csv","version":"<snapshot>"}
  }
}
```

| Profile | Required inputs | Silhouette sweep |
|---|---|---|
| april-combined | Public three plus SIEM_STH_CSV | 2–9 |
| august-combined | Public three plus SIEM_STH_CSV | 2–12 |
| august-public | VCDB, HM_MAIN, HM_ABBIATI | 2–12 |
| august-contrast | Combined four plus CASIE, CASIE_SYSUPDATE, NVD and KEV | 2–12 |

Paths are relative to the launch directory. Use an actual snapshot or release identifier for each source. SIEM_STH_CSV points to the auxiliary narrative CSV. Its name alone establishes neither origin in operational logs nor a link to the field cases. For the contrast profile, `00a_download_casie.py` prepares the two CASIE inputs, `00b_download_nvd.py` prepares NVD and `00c_download_kev.py` prepares KEV. CISSM and EuRepoC are excluded. Run acquisition separately and preserve the dated files. Graph acquisition in setup.sh is optional for this text-only path.

The runner checks sources and versions, logs input and code hashes and creates a fresh phrase table. The verified rule checks exact Jaccard ≥ 0.92 on lowercase, whitespace-collapsed character 5-grams after MinHash LSH proposes a pair. Both greedy passes retain the earliest surviving record in profile order, sorted VCDB paths and CSV order. The lsh option drops candidates without verification. This reconstructs a rule, not the original file-system enumeration. Each run logs both passes and a deterministic 256-row sample for missed candidates. A null recall means the sample has no qualifying pair. Candidate verification cannot recover missed pairs.

`run.json` must say `complete: true` before use. Inspect counts.json, raw_keys.csv, the pair logs and dedup_delta.json. The modeled.csv file retains text and must stay private. The normalizer uses 127 stop words and 91 lemma keys. Phrase extraction uses its own 131 stop words and 253 seed terms. Refit phrases for each configuration and archive the phrase table. Any sensitivity study should vary the SVD dimensions explicitly, for example [100,150,200].

The analysis uses word TF-IDF, randomized SVD, L2-normalized rows and Lloyd KMeans minimizing Euclidean inertia. Centers are normalized after fitting. Selection uses cosine silhouette on five subsamples with stored inner and outer indices. For each even K from 4 through the ceiling, full fits use 25 initializations. Each dimension folder contains analysis.json, cluster sizes, terms, row indices, source counts, scores and labels. Numeric cluster IDs are local to the fit. Match topics by content and source composition. This replaces the previously referenced separate public K sweep. The legacy 01–03 entry points remain for inspection and do not enforce the controlled manifest.

## Independent checks

```bash
python corpus_audit.py profile ../data/SIEM_logs_STH_2025.csv
python corpus_audit.py compare ../private/combined/modeled.csv ../private/public/modeled.csv ../private/differences.csv
```

The profile checks the metadata, including whether organization codes span multiple sectors. The opening diagnostic uses the first eight whitespace-delimited words in lowercase. Codes 1–60 provide the lookup and codes above 60 form the check set. Count only uniquely matching correct classes. This descriptive test measures repetition of wording, not predictive performance or actual organization identity.

Comparison restricts both inputs to public rows and counts multiplicities of (source, legacy ID, SHA-256 of the cleaned summary). A text edit or ID change produces a removal and an addition. Inspect unmatched rows before attributing a cause. The two published totals alone cannot identify the symmetric difference.

## Separate graph and registry resources

`04_graph.py` and `05_visualize_graph.py` are separate legacy steps that require their own artifacts and dependencies. The text runner does not instantiate organizational graphs. See `metric_registry.yaml` and `metric_registry_likelihood_v1.0thesis.xlsx` for the historical metric definitions and the reproduction notes for evaluation-specific adaptations.
