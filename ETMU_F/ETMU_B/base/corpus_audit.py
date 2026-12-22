"""Corpus auditing utilities. No network access. All input and output stays local."""
import argparse
import csv
import hashlib
import itertools
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

PUBLIC = ("VCDB", "HM_MAIN", "HM_ABBIATI")
COMBINED = PUBLIC + ("SIEM_STH_CSV",)
PROFILES = {
    "april-combined": COMBINED,
    "august-combined": COMBINED,
    "august-public": PUBLIC,
    "august-contrast": PUBLIC + ("CASIE", "CASIE_SYSUPDATE", "NVD", "KEV", "SIEM_STH_CSV"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with Path(path).open("rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def row_key(row):
    return (row["source"], row["id"], hashlib.sha256(row["summary"].encode("utf8")).hexdigest())


def keys(path):
    out = Counter()
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        require({"source", "id", "summary"} <= set(reader.fieldnames or []), "Missing fields")
        for row in reader:
            if row["source"] in PUBLIC:
                require(row["id"] and row["summary"], "Missing ID or summary")
                out[row_key(row)] += 1
    require(out, "No public rows")
    return out


def compare(left, right, destination):
    a, b = keys(left), keys(right)
    with Path(destination).open("x", encoding="utf8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["side", "source", "id", "summary_sha256", "multiplicity"])
        for side, delta in (("left", a - b), ("right", b - a)):
            for key, n in sorted(delta.items()):
                w.writerow([side, *key, n])
    return {"left_only": sum((a-b).values()), "right_only": sum((b-a).values()),
            "shared": sum((a & b).values()), "net_right_minus_left": sum(b.values())-sum(a.values())}


def profile(path):
    ids, texts, groups, months, families = set(), set(), Counter(), set(), set()
    sectors = defaultdict(set)
    openings = defaultdict(set)
    examples = []
    short = 0
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"record_id", "org_id", "sector", "source_class", "attack_family",
                    "observation_month", "narrative"}
        require(required <= set(reader.fieldnames or []), "Missing source metadata")
        for r in reader:
            require(all(r[k] for k in required), "Incomplete row")
            text = r["narrative"].strip()
            ids.add(r["record_id"])
            texts.add(hashlib.sha256(text.encode()).digest())
            sectors[r["org_id"]].add(r["sector"])
            months.add(r["observation_month"])
            families.add(r["attack_family"])
            groups[r["source_class"]] += 1
            short += len(text) < 40
            key = tuple(text.lower().split()[:8])
            match = re.fullmatch(r"ORG(\d+)", r["org_id"])
            if match and int(match[1]) <= 60:
                openings[key].add(r["source_class"])
            elif match:
                examples.append((key, r["source_class"]))
    return dict(rows=sum(groups.values()), classes=groups, distinct_ids=len(ids),
                syn5_ids=sum(k.startswith("SYN5_") for k in ids), distinct_texts=len(texts),
                codes=len(sectors), sectors_per_code=Counter(map(len, sectors.values())),
                months=len(months), families=len(families), under_40=short,
                opening_diagnostic={"test_rows": len(examples),
                    "unique_correct": sum(openings[k] == {g} for k, g in examples)})


def shingles(text):
    t = re.sub(r"\s+", " ", text.lower().strip())
    return {t[i:i+5] for i in range(len(t)-4)} or {t}


def jaccard(a, b):
    return len(a & b) / len(a | b)


def decisions(rows, neighbors, verify, writer):
    """Earlier retained row wins. Compare on original cleaned text, before NLP."""
    removed = set()
    for i, row in enumerate(rows):
        if i in removed:
            continue
        a = shingles(row["summary"])
        for j in sorted(set(neighbors(i))):
            if j <= i or j in removed:
                continue
            score = jaccard(a, shingles(rows[j]["summary"]))
            drop = not verify or score >= .92
            writer.writerow([i, j, row["source"], rows[j]["source"], score, int(drop)])
            if drop:
                removed.add(j)
    return removed


def audit_sample(rows, neighbors, writer, size=256):
    # Stable sample independent of input ordering for distinct keys.
    sample = sorted(range(len(rows)), key=lambda i: hashlib.sha256(
        json.dumps(row_key(rows[i])).encode()).digest())[:size]
    grams = {i: shingles(rows[i]["summary"]) for i in sample}
    hits = {i: set(neighbors(i)) for i in sample}
    found = missed = 0
    for i, j in itertools.combinations(sample, 2):
        v = jaccard(grams[i], grams[j])
        if v >= .92:
            found += 1
            missed += int(j not in hits[i])
            writer.writerow([i, j, v, int(j in hits[i])])
    return {"indices": sample, "qualified": found, "missed": missed,
            "recall": (found-missed)/found if found else None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("profile").add_argument("file")
    cmp = sub.add_parser("compare")
    for name in ("left", "right", "destination"):
        cmp.add_argument(name)
    args = parser.parse_args()
    result = profile(args.file) if args.mode == "profile" else compare(
        args.left, args.right, args.destination)
    print(json.dumps(result, indent=2, sort_keys=True))
