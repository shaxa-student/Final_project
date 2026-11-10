"""Evaluate the APK regression corpus; never discard failures to improve metrics."""

import concurrent.futures
import hashlib
import json
from pathlib import Path

from services.analysis.android import is_apk
from services.analysis.benchmark import evaluate
from services.analysis.extract import score
from services.worker.tasks import compute

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "var/apk-holdout"


def analyze(row):
    path = Path(row["path"])
    assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
    if not is_apk(path):
        return {
            **row,
            "input_valid": False,
            "score": None,
            "independent_score": None,
            "analysis_complete": False,
            "failures": {"intake": "Not an Android APK; rejected before analysis"},
            "coverage_warnings": {},
        }
    previous, failures = {}, {}
    for name in ["metadata", "android", "antivirus", "yara", "heuristics"]:
        try:
            previous[name] = compute(name, path, previous)
        except Exception as exc:
            failures[name] = type(exc).__name__ + ": " + str(exc)[:250]
    combined = score(
        previous.get("metadata", {}),
        previous.get("yara", {}),
        previous.get("antivirus", {}),
        previous.get("heuristics", {}),
        previous.get("android", {}).get("known_malware", {}),
        previous.get("android", {}).get("learned_classifier", {}),
    )["score"]
    independent = (
        score(
            previous.get("metadata", {}),
            {},
            {},
            previous["heuristics"],
            {},
            previous.get("android", {}).get("learned_classifier", {}),
        )["score"]
        if "heuristics" in previous
        else None
    )
    result = {
        **row,
        "score": combined if previous else None,
        "independent_score": independent,
        "input_valid": True,
        "analysis_complete": not failures and not any(v.get("coverage_warnings") for v in previous.values()),
        "failures": failures,
        "detections": previous.get("antivirus", {}).get("detections", []),
        "catalog": previous.get("android", {}).get("known_malware", {}),
        "learned_classifier": previous.get("android", {}).get("learned_classifier", {}),
        "coverage_warnings": {
            k: v.get("coverage_warnings", []) for k, v in previous.items() if v.get("coverage_warnings")
        },
        "independent_findings": previous.get("heuristics", {}).get("findings", []),
    }
    (OUT / (row["sha256"] + ".result.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(row["family"], row["label"], combined, independent, "failures", list(failures), flush=True)
    return result


def main():
    manifest = json.loads((OUT / "manifest.json").read_text()) + json.loads(
        (OUT / "benign-manifest.json").read_text()
    )
    # This corpus has informed prior implementation and model comparisons.
    manifest = [{**row, "split": "regression"} for row in manifest]
    fingerprint = hashlib.sha256(
        b"".join(p.read_bytes() for p in sorted((ROOT / "services/analysis").glob("*.py")))
    ).hexdigest()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        rows = list(pool.map(analyze, manifest))
    report = {
        "evaluation_type": "regression",
        "detector_source_sha256": fingerprint,
        "combined": evaluate(rows),
        "independent": evaluate(rows, "independent_score"),
        "samples": [{k: v for k, v in r.items() if k not in {"path", "independent_findings"}} for r in rows],
        "scope": "Static pipeline on a small historical malware / current open-source convenience corpus. No population-wide accuracy, safety or bypass-resistance claim.",
    }
    (ROOT / "docs/android-holdout-evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ["combined", "independent"]}, indent=2), flush=True)


if __name__ == "__main__":
    main()
