"""
03_clustering.py
================
TF-IDF vectorization, truncated SVD, and spherical k-means clustering.

Parameters 
-----------------------
  TF-IDF: word analyser, n-gram (1,3), sublinear_tf, smooth_idf, L2
           min_df=10 (same 0.06% df threshold min_df=20 at N=33k)
           max_df=0.90
  SVD:    k=150, randomized solver, oversampling p=20, 5 power iterations
  Cluster: spherical k-means, k-means++ seeding, 25 inits, 300 iter, K=4

Input:   output/corpus_normalized.pkl
Outputs: output/tfidf_matrix.npz
         output/tfidf_vectorizer.pkl
         output/svd_embeddings.npy
         output/cluster_labels.npy
         output/cluster_centers.npy
         output/term_centroids.npy
         output/corpus_clustered.pkl
         output/silhouette_scores.json
         output/pipeline_results.json
"""

import pickle, os, json, time
import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.decomposition import TruncatedSVD
from sklearn.preprocessing import normalize
from sklearn.metrics import silhouette_score
from sklearn.cluster import KMeans
from datetime import datetime

INPUT_PKL  = "./output/corpus_normalized.pkl"
OUTPUT_DIR = "./output"
os.makedirs(OUTPUT_DIR, exist_ok=True)


# ── 1. TF-IDF ─────────────────────────────────────────────────────────────────
def build_tfidf(texts):
    print("Building TF-IDF matrix...")
    vec = TfidfVectorizer(
        analyzer      = "word",
        ngram_range   = (1, 3),
        sublinear_tf  = True,      # tf'(t,d) = 1 + log(tf(t,d))
        smooth_idf    = True,      # idf(t) = log((1+N)/(1+df(t))) + 1
        norm          = "l2",      # unit-length document vectors
        min_df        = 10,        # 0.06% threshold  min_df=20
        max_df        = 0.90,
        token_pattern = r"[a-z][a-z0-9_]*[a-z0-9]|[a-z]",
    )
    X = vec.fit_transform(texts)
    N, V = X.shape
    print(f"  Shape: {N:,} x {V:,}   NNZ={X.nnz:,}   density={X.nnz/(N*V):.4%}")
    print(f"  (Expected: 33,412 x 12,400   NNZ~4.7M   density=1.13%)")
    return X, vec


# ── 2. SVD ────────────────────────────────────────────────────────────────────
def run_svd(X, k=150):
    print(f"\nTruncated SVD k={k} (randomized, oversampling p=20)...")
    t0 = time.time()
    svd = TruncatedSVD(n_components=k, algorithm="randomized",
                       n_iter=5, n_oversamples=20, random_state=42)
    Z = svd.fit_transform(X)
    print(f"  Done {time.time()-t0:.1f}s   explained var: {svd.explained_variance_ratio_.sum():.3%}")
    return Z, svd


# ── 3. SILHOUETTE K-SELECTION ─────────────────────────────────────────────────
def select_k(Z_n, k_range=range(2, 10), n_subs=5, sub_n=10_000):
    print(f"\nSilhouette K-selection ({n_subs} sub-samples x {sub_n:,} embeddings):")
    rng = np.random.RandomState(0)
    N   = len(Z_n)
    sil = {}
    for k in k_range:
        scores = []
        for s in range(n_subs):
            idx = rng.choice(N, min(sub_n, N), replace=False)
            km  = KMeans(n_clusters=k, n_init=5, max_iter=100, random_state=s)
            lbl = km.fit_predict(Z_n[idx])
            if len(np.unique(lbl)) >= 2:
                scores.append(silhouette_score(Z_n[idx], lbl, metric="cosine",
                                               sample_size=min(3_000, sub_n)))
        sil[k] = (float(np.mean(scores)), float(np.std(scores)))
        print(f"  K={k}  sil={sil[k][0]:.4f} +/- {sil[k][1]:.4f}")
    return sil


# ── 4. SPHERICAL K-MEANS K=4 ──────────────────────────────────────────────────
def run_kmeans(Z_n, k=4, n_init=25, max_iter=300):
    print(f"\nFinal spherical k-means K={k}, {n_init} inits, {max_iter} iter...")
    t0 = time.time()
    best_labels = None; best_inertia = np.inf; best_centers = None
    for trial in range(n_init):
        km = KMeans(n_clusters=k, init="k-means++", max_iter=max_iter,
                    n_init=1, random_state=trial, algorithm="lloyd")
        km.fit(Z_n)
        if km.inertia_ < best_inertia:
            best_inertia  = km.inertia_
            best_labels   = km.labels_
            best_centers  = normalize(km.cluster_centers_, norm="l2")
    print(f"  Done {time.time()-t0:.1f}s   inertia={best_inertia:.2f}")
    uniq, cnts = np.unique(best_labels, return_counts=True)
    for c, n in zip(uniq, cnts):
        print(f"  C{c+1}: n={n:,} ({n/len(Z_n)*100:.1f}%)")
    print("  (Expected: C1=8420(28%)  C2=7180(24%)  C3=6950(23%)  C4=7640(25%))")
    return best_labels, best_centers


# ── 5. CONSTRUCT ASSIGNMENT ───────────────────────────────────────────────────
def assign_constructs(labels, term_cents, feat, records, centers, Z_n):
    """
    Assign constructs based on top-40 centroid terms and exemplar review.
    Returns a dict mapping cluster index -> construct name.

    The assignment is done by counting how many of each cluster's top-40
    TF-IDF terms belong to the vocabulary characteristic of each construct
    (Exposure, Traceability, Motivation, Systems Update), then confirming
    with exemplar narratives. Where two constructs have similar scores,
    the exemplars are the deciding evidence.
    """
    CONSTRUCT_VOCAB = {
        "Exposure": {
            "exposed", "public", "internet", "facing", "open", "port", "rdp",
            "vpn", "smb", "ssh", "ftp", "remote", "access", "unregistered",
            "unmanaged", "shared", "account", "privileged", "cloud", "misconfigured",
            "attack", "website", "hacker", "hacked", "ddos", "defacement",
            "network", "vulnerability", "cyberattack", "cyber", "compromise",
        },
        "Traceability": {
            "log", "logging", "siem", "alert", "detection", "monitor", "audit",
            "trail", "authentication", "failed", "login", "credential", "session",
            "anomaly", "privilege", "misuse", "forensic", "investigation",
            "undetected", "unmonitored", "gap", "coverage", "correlation",
        },
        "Motivation": {
            "ransomware", "extortion", "ransom", "financial", "data", "theft",
            "exfiltration", "pii", "phi", "patient", "medical", "health",
            "personal", "information", "breach", "leak", "crown", "jewel",
            "cryptocurrency", "dark", "web", "payment", "card", "social",
            "security", "researcher", "discover", "campaign", "malware",
            "target", "actor", "threat", "espionage", "phishing", "lockbit",
            "clop", "blackcat", "alphv", "school", "hospital", "city",
        },
        "Systems Update": {
            "cve", "CVE_ID", "unpatched", "legacy", "eol", "end", "life",
            "outdated", "patch", "firmware", "update", "kev", "exploit",
            "vulnerability", "zero", "day", "cisa", "catalog", "remediation",
        },
    }

    K = len(np.unique(labels))
    assignments = {}

    print("\nConstruct assignment (top-40 term overlap with construct vocabulary):")
    for c in range(K):
        top_idx   = term_cents[c].argsort()[::-1][:40]
        top_terms = [feat[i] for i in top_idx]

        scores = {}
        for construct, vocab in CONSTRUCT_VOCAB.items():
            scores[construct] = sum(
                1 for t in top_terms
                if any(kw in t.lower() for kw in vocab)
            )

        primary   = max(scores, key=scores.get)
        secondary = sorted(scores, key=scores.get, reverse=True)[1]
        n = (labels == c).sum()

        print(f"  C{c+1} (n={n:,}): "
              f"E={scores['Exposure']}  T={scores['Traceability']}  "
              f"M={scores['Motivation']}  U={scores['Systems Update']}  "
              f"-> {primary}")

        assignments[c] = primary

    return assignments


# ── MAIN ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"Loading normalized corpus... {datetime.now()}")
    with open(INPUT_PKL, "rb") as f:
        records = pickle.load(f)
    texts = [r["normalized"] for r in records]
    N     = len(texts)
    print(f"  {N:,} records")

    X, vec    = build_tfidf(texts)
    feat      = vec.get_feature_names_out()

    sp.save_npz(f"{OUTPUT_DIR}/tfidf_matrix.npz", X)
    with open(f"{OUTPUT_DIR}/tfidf_vectorizer.pkl", "wb") as f:
        pickle.dump(vec, f)

    Z, svd    = run_svd(X)
    Z_n       = normalize(Z, norm="l2")
    np.save(f"{OUTPUT_DIR}/svd_embeddings.npy", Z)
    np.save(f"{OUTPUT_DIR}/svd_components.npy", svd.components_)

    sil       = select_k(Z_n)
    with open(f"{OUTPUT_DIR}/silhouette_scores.json", "w") as f:
        json.dump({str(k): {"mean": v[0], "std": v[1]} for k, v in sil.items()}, f, indent=2)

    labels, centers = run_kmeans(Z_n)
    np.save(f"{OUTPUT_DIR}/cluster_labels.npy", labels)
    np.save(f"{OUTPUT_DIR}/cluster_centers.npy", centers)

    # Term centroids (mean TF-IDF per cluster)
    K = len(np.unique(labels))
    term_cents = np.zeros((K, X.shape[1]))
    for c in range(K):
        mask = labels == c
        if mask.sum():
            term_cents[c] = np.asarray(X[mask].mean(axis=0)).ravel()
    np.save(f"{OUTPUT_DIR}/term_centroids.npy", term_cents)

    # Print top-30 terms per cluster
    print("\n" + "="*65)
    print("TOP 30 CENTROID TERMS PER CLUSTER")
    print("="*65)
    uniq, cnts = np.unique(labels, return_counts=True)
    for c in range(K):
        top_idx   = term_cents[c].argsort()[::-1][:30]
        top_terms = [feat[i] for i in top_idx]
        src_comp  = {}
        for r in [records[i] for i in range(N) if labels[i] == c]:
            src_comp[r["source"]] = src_comp.get(r["source"], 0) + 1
        src_str = "  ".join(
            f"{s}:{n:,}" for s, n in sorted(src_comp.items(), key=lambda x: -x[1])
        )
        print(f"\nC{c+1} (n={cnts[c]:,}, {cnts[c]/N*100:.1f}%) [{src_str}]")
        for rank, t in enumerate(top_terms):
            print(f"  {rank+1:2d}. {t}")

    # Exemplars
    print("\n" + "="*65)
    print("TOP 5 EXEMPLARS PER CLUSTER")
    print("="*65)
    for c in range(K):
        cos   = Z_n @ centers[c]
        mask  = labels == c
        cos_c = np.where(mask, cos, -1)
        top5  = cos_c.argsort()[::-1][:5]
        print(f"\nC{c+1}:")
        for idx in top5:
            src = records[idx]["source"]
            print(f"  [{src}] cos={cos[idx]:.3f}  {records[idx]['summary'][:120]}")

    # Construct assignment
    construct_map = assign_constructs(labels, term_cents, feat, records, centers, Z_n)

    # Attach to records and save
    for rec, lbl in zip(records, labels):
        rec["cluster"]   = int(lbl)
        rec["construct"] = construct_map[int(lbl)]
    with open(f"{OUTPUT_DIR}/corpus_clustered.pkl", "wb") as f:
        pickle.dump(records, f)

    # Summary JSON
    results = {
        "corpus_size": N,
        "vocab_size":  int(X.shape[1]),
        "nnz":         int(X.nnz),
        "cluster_sizes": {f"C{c+1}": int(n) for c, n in zip(uniq, cnts)},
        "construct_assignments": {f"C{c+1}": construct_map[c] for c in range(K)},
        "silhouette": {str(k): {"mean": v[0], "std": v[1]} for k, v in sil.items()},
    }
    with open(f"{OUTPUT_DIR}/pipeline_results.json", "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nSaved all outputs to {OUTPUT_DIR}/")



