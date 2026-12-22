"""Controlled reruns of the text analysis. Always use a fresh directory."""
import argparse
import ast
import csv
import importlib.util
import json
import os
import pickle
import platform
import subprocess
import sys
from collections import Counter
from importlib.metadata import version
from pathlib import Path

from corpus_audit import PROFILES, audit_sample, decisions, require, row_key, sha, shingles

ROOT = Path(__file__).resolve().parent
SCRIPTS = ("01_merge.py", "02a_extract_collocations.py", "02_nlp_pipeline.py",
           "03_clustering.py", "corpus_audit.py", "run_corpus.py")
PACKAGES = ("numpy", "scipy", "scikit-learn", "datasketch", "threadpoolctl")
LIMIT = {"VCDB": 20, "HM_MAIN": 20, "HM_ABBIATI": 20, "SIEM_STH_CSV": 40,
         "CASIE": 50, "CASIE_SYSUPDATE": 50, "NVD": 30, "KEV": 20}


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False),
                          encoding="utf8")


def inputs(config):
    profile = config["profile"]
    require(profile in PROFILES, "Unknown profile")
    require(set(config["sources"]) == set(PROFILES[profile]), "Incorrect source list")
    for name in PROFILES[profile]:
        spec = config["sources"][name]
        require(str(spec.get("version") or "").strip() and not str(spec["version"]).startswith("<"), "Missing source version: " + name)
        p = Path(spec["path"]).resolve(strict=True)
        files = sorted(p.rglob("*.json")) if name == "VCDB" else [p]
        require(files and all(q.is_file() for q in files), "Empty source: " + name)
        yield name, p, files


def load(module, name, base, paths):
    """Match historical loaders. Count every rejection and retain legacy IDs."""
    stats = Counter(received=0, invalid=0, empty=0, short=0, valid=0)
    rows = []

    def accept(key, text):
        text = text.strip()
        if not text:
            stats["empty"] += 1
        elif len(text) < LIMIT[name]:
            stats["short"] += 1
        else:
            rows.append(dict(source=name, id=key, summary=text))
            stats["valid"] += 1

    if name == "VCDB":
        for p in paths:
            stats["received"] += 1
            try:
                obj = json.loads(p.read_text(encoding="utf8", errors="replace"))
                key = obj.get("incident_id", p.relative_to(base).as_posix())
                accept(module.uid("VCDB", key), module.clean(obj.get("summary")))
            except (ValueError, AttributeError, TypeError):
                stats["invalid"] += 1
    else:
        with base.open(encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for i, r in enumerate(reader):
                stats["received"] += 1
                if None in r:
                    stats["invalid"] += 1
                    continue
                if name in ("HM_MAIN", "HM_ABBIATI"):
                    import re
                    main = name == "HM_MAIN"
                    s = module.clean((r.get("Event Description") if main else None)
                                     or r.get("Description"))
                    if main:
                        s = re.sub(r"\[(?:Attack|Country):[^\]]*\]", "", s).strip()
                    target = module.clean(r.get("Target"))
                    if len(s) >= 20 and target and target.lower() not in s.lower():
                        s = f"{target}: {s}"
                    key = (module.uid("HM", module.clean(r.get("Record ID")) or str(i))
                           if main else module.uid("HMA", module.clean(r.get("Source_File")) + str(i)))
                elif name == "SIEM_STH_CSV":
                    s = module.clean(r.get("narrative") or r.get("summary"))
                    key = module.uid("STH_id", module.clean(r.get("record_id") or r.get("id") or str(i)))
                else:
                    s = (r.get("summary") or "").strip()
                    key = r.get("id") or module.uid(name, s)
                accept(key, s)
    require(rows, "No valid records: " + name)
    return rows, stats


def module(script):
    spec = importlib.util.spec_from_file_location("stage_" + script[:2], ROOT / script)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def dedup(rows, mode, stats):
    from datasketch import MinHash, MinHashLSH
    lsh = MinHashLSH(threshold=.92, num_perm=256)
    # Recompute on query to keep memory bounded for larger profiles.
    def signature(i):
        m = MinHash(num_perm=256, seed=1)
        m.update_batch([s.encode() for s in sorted(shingles(rows[i]["summary"]))])
        return m
    for i in range(len(rows)):
        lsh.insert(i, signature(i))

    def neighbors(i):
        return lsh.query(signature(i))

    with open("sample.csv", "w", newline="", encoding="utf8") as f:
        w = csv.writer(f)
        w.writerow(["i", "j", "jaccard", "retrieved"])
        dump("sample.json", audit_sample(rows, neighbors, w))
    # A rejected LSH candidate changes which rows can later act as survivors.
    # Run the two greedy passes independently using an identical source order.
    dropped = {}
    for rule in ("lsh", "verified"):
        with open(rule + "_pairs.csv", "w", newline="", encoding="utf8") as f:
            w = csv.writer(f)
            w.writerow(["kept_index", "candidate_index", "source", "candidate_source", "score", "removed"])
            dropped[rule] = decisions(rows, neighbors, rule == "verified", w)
        for i in dropped[rule]:
            stats[rows[i]["source"]]["removed_" + rule] += 1
    dump("dedup_delta.json", {name: sorted(dropped[name] - dropped[other])
                              for name, other in (("lsh","verified"), ("verified","lsh"))})
    return [r for i, r in enumerate(rows) if i not in dropped[mode]]


def normalize(rows, stats):
    # Only deserialize pickles created here in an empty private workspace.
    with open("output/merged_corpus.pkl", "xb") as f:
        pickle.dump(rows, f)
    subprocess.run([sys.executable, str(ROOT / "02a_extract_collocations.py")], check=True)
    p = Path("output/phrase_table.py")
    assignments = [s for s in ast.parse(p.read_text(encoding="utf8")).body
                   if isinstance(s, ast.Assign) and getattr(s.targets[0], "id", "") == "PHRASES"]
    require(len(assignments) == 1 and ast.literal_eval(assignments[0].value), "Empty phrase table")
    nlp = module("02_nlp_pipeline.py")
    require(nlp.PHRASES == ast.literal_eval(assignments[0].value), "Unexpected phrase table")
    out = []
    for r in rows:
        r["normalized"] = nlp.normalize(r["summary"])
        if len(r["normalized"].split()) >= 4:
            out.append(r)
            stats[r["source"]]["modeled"] += 1
        else:
            stats[r["source"]]["short_nlp"] += 1
    for s in stats.values():
        require(s["modeled"], "Source absent after normalization")
    return out


def sweep(rows, dimensions, ceiling):
    import numpy as np
    from sklearn.cluster import KMeans
    from sklearn.metrics import silhouette_score
    from sklearn.preprocessing import normalize as unit
    from threadpoolctl import threadpool_limits
    model = module("03_clustering.py")
    X, vec = model.build_tfidf([r["normalized"] for r in rows])
    names = vec.get_feature_names_out()
    require(dimensions and min(dimensions) > 0 and max(dimensions) <= min(X.shape),
            "Invalid SVD dimension")
    require(len(rows) > ceiling, "Too few rows")
    with threadpool_limits(limits=1):
        for d in dimensions:
            folder = Path("d" + str(d))
            folder.mkdir()
            Z, svd = model.run_svd(X, k=d)
            Z = unit(Z, norm="l2")
            rng = np.random.RandomState(0)
            results = {"svd": d, "explained": float(svd.explained_variance_ratio_.sum()),
                       "nnz": int(X.nnz), "vocabulary": len(names), "k": {}}
            for k in range(2, ceiling+1):
                scores = []
                for s in range(5):
                    idx = rng.choice(len(rows), min(len(rows), 10000), replace=False)
                    lab = KMeans(n_clusters=k, n_init=5, max_iter=100, random_state=s,
                                 algorithm="lloyd").fit_predict(Z[idx])
                    seed = 1000*k + s
                    sub = np.random.RandomState(seed).permutation(len(idx))[:3000]
                    np.savez_compressed(folder / f"indices_{k}_{s}.npz", outer=idx,
                                        inner_global=idx[sub], inner_seed=seed)
                    require(1 < len(np.unique(lab[sub])) < len(sub), "Degenerate silhouette")
                    scores.append(float(silhouette_score(Z[idx[sub]], lab[sub], metric="cosine")))
                entry = {"scores": scores, "mean": float(np.mean(scores)), "sd": float(np.std(scores))}
                results["k"][k] = entry
                if k not in (4, 6, 8, 10, 12):
                    continue
                labels, centers = model.run_kmeans(Z, k=k, n_init=25, max_iter=300)
                require(len(np.unique(labels)) == k, "Empty cluster")
                np.save(folder / f"labels_{k}.npy", labels)
                entry["clusters"] = {}
                means = np.stack([np.asarray(X[labels == j].mean(axis=0)).ravel() for j in range(k)])
                for j in range(k):
                    members = np.flatnonzero(labels == j)
                    closest = members[np.argsort(-(Z[members] @ centers[j]), kind="stable")[:5]]
                    entry["clusters"][int(j)] = {
                        "n": len(members), "sources": dict(Counter(rows[i]["source"] for i in members)),
                        "terms": names[np.argsort(-means[j], kind="stable")[:40]].tolist(),
                        "example_indices": closest.tolist()}
                entry["automatic_labels"] = model.assign_constructs(labels, means, names, rows, centers, Z)
            dump(folder / "analysis.json", results)


def run(config, out):
    specs = list(inputs(config))
    mode = config["dedup"]
    require(mode in ("verified", "lsh"), "Invalid deduplication rule")
    actual = {p: version(p) for p in PACKAGES}
    require(config.get("packages") == actual, "Package version mismatch: " + str(actual))
    require(config.get("python") == platform.python_version(), "Python version mismatch")
    require(config.get("revision"), "Missing code revision")
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(config["revision"] == rev, "Code revision mismatch")
    subprocess.run(["git","diff","--quiet","HEAD","--",*SCRIPTS],cwd=ROOT,check=True)
    out.mkdir(parents=True, exist_ok=False)
    os.chdir(out)
    Path("output").mkdir()
    manifest = {"config": config, "code": {k: sha(ROOT/k) for k in SCRIPTS},
                "inputs": {}, "complete": False}
    dump("run.json", manifest)
    merge = module("01_merge.py")
    rows, stats = [], {}
    for name, path, files in specs:
        manifest["inputs"][name] = {str(q.relative_to(path.parent)): sha(q) for q in files}
        part, stats[name] = load(merge, name, path, files)
        rows.extend(part)
    dump("run.json", manifest)
    with open("raw_keys.csv", "x", encoding="utf8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source","id","summary_sha256"])
        w.writerows(map(row_key, rows))
    kept = dedup(rows, mode, stats)
    selected = normalize(kept, stats)
    for name, counts in stats.items():
        require(counts["received"] == sum(counts[k] for k in ("empty","short","invalid","valid"))
                and counts["valid"] == counts["removed_"+mode]+counts["short_nlp"]+counts["modeled"],
                "Reconciliation failed: " + name)
    for counts in stats.values():
        for k in ("removed_lsh", "removed_verified", "short_nlp", "modeled"):
            counts.setdefault(k, 0)
    dump("counts.json", stats)
    with open("modeled.csv", "x", encoding="utf8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["source","id","summary","normalized"])
        w.writeheader()
        w.writerows(selected)
    ceiling = 9 if config["profile"] == "april-combined" else 12
    sweep(selected, config["dimensions"], ceiling)
    manifest.update(complete=True, phrase_table_sha256=sha("output/phrase_table.py"),
                    modeled_sha256=sha("modeled.csv"))
    dump("run.json", manifest)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("config", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    run(json.loads(args.config.read_text(encoding="utf-8-sig")), args.output.resolve())
