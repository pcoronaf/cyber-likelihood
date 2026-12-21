"""Audit committed sources without importing the pipeline or reading input data."""
import ast
from datetime import datetime, timezone
from importlib import metadata
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HISTORY = ROOT / "reproduction" / "source_history.json"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, encoding="utf-8")


def k_limits(source):
    fn = next(n for n in ast.parse(source).body
              if isinstance(n, ast.FunctionDef) and n.name == "select_k")
    defaults = dict(zip(reversed([a.arg for a in fn.args.args]),
                        reversed(fn.args.defaults)))
    call = defaults["k_range"]
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == "range" and len(call.args) == 2):
        raise ValueError("Unexpected k_range, review manually")
    lower, stop = [ast.literal_eval(a) for a in call.args]
    return [lower, stop - 1]


def verify(entry, blobs, source):
    for name, expected in entry["tracked_blobs"].items():
        if blobs.get(name) != expected:
            raise ValueError("Missing or changed source: " + name)
    limits = k_limits(source)
    if limits != entry["default_k_inclusive"]:
        raise ValueError("Unexpected default K range")
    return limits


def check_history():
    history = json.loads(HISTORY.read_text(encoding="utf-8"))
    for item in history["revisions"]:
        ref = item["commit"]
        rows = git("ls-tree", ref).splitlines()
        blobs = {row.split("\t", 1)[1]: row.split()[2] for row in rows}
        source = git("show", ref + ":03_clustering.py")
        limits = verify(item, blobs, source)
        print(ref[:7], "source OK, default K", *limits)


def environment():
    deps = {}
    for name in ("numpy", "scipy", "scikit-learn", "datasketch", "networkx", "rdflib"):
        try:
            deps[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            deps[name] = None
    return {
        "record_type": "environment_only_not_execution_evidence",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "commit": git("rev-parse", "HEAD").strip(),
        "tracked_changes": bool(git("status", "--porcelain", "--untracked-files=no")),
        "python": platform.python_version(),
        "packages": deps,
        "run_id": None, "started_utc": None, "completed_utc": None,
        "data_cutoff": None, "source_snapshots": [], "configuration": None,
        "seeds_used": {}, "output_digests": {}, "verification": "pending"
    }


if __name__ == "__main__":
    if sys.argv[1:] == ["--environment"]:
        print(json.dumps(environment(), indent=2))
    elif not sys.argv[1:]:
        try:
            check_history()
        except subprocess.CalledProcessError:
            sys.exit("Git history unavailable. Use a full clone with the recorded commits.")
    else:
        sys.exit("Usage: python reproduction/audit_history.py [--environment]")
