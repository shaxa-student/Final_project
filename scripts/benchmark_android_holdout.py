"""Frozen-detector APK benchmark; preserves failures, abstentions and prior-use exclusions."""

import argparse
import concurrent.futures
import hashlib
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from services.analysis.android import is_apk
from services.analysis.benchmark import evaluate
from services.analysis.extract import score
from services.analysis.storage import inspect_zip
from services.worker.tasks import compute

ROOT = Path(__file__).resolve().parents[1]


def verify_freeze(freeze):
    changed = [
        name
        for name, digest in freeze["files"].items()
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest
    ]
    if changed:
        raise ValueError("Frozen detector changed: " + ", ".join(changed))


def analyze(row, output):
    start = time.monotonic()
    path = ROOT / row["path"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
        raise ValueError("Sample digest mismatch")
    previous, failures, timings = {}, {}, {}
    valid = is_apk(path)
    if valid:
        for name in ["metadata", "android", "antivirus", "yara", "heuristics"]:
            began = time.monotonic()
            try:
                previous[name] = compute(name, path, previous)
            except Exception as exc:
                failures[name] = type(exc).__name__ + ": " + str(exc)[:600]
            timings[name] = round(time.monotonic() - began, 3)
    else:
        failures["intake"] = "Not an Android APK"
    intake_error = None
    if valid:
        try:
            inspect_zip(path)
        except Exception as exc:
            intake_error = type(exc).__name__ + ": " + str(exc)[:600]
            failures["intake_policy"] = intake_error
    android = previous.get("android", {})
    warnings = {
        key: value["coverage_warnings"] for key, value in previous.items() if value.get("coverage_warnings")
    }
    combined = (
        score(
            previous.get("metadata", {}),
            previous.get("yara", {}),
            previous.get("antivirus", {}),
            previous.get("heuristics", {}),
            android.get("known_malware", {}),
            android.get("learned_classifier", {}),
        )
        if valid
        else {}
    )
    independent = (
        score(
            previous.get("metadata", {}),
            {},
            {},
            previous["heuristics"],
            {},
            android.get("learned_classifier", {}),
        )
        if "heuristics" in previous
        else {}
    )
    result = {
        **row,
        "input_valid": valid,
        "intake_policy": {"accepted": valid and not intake_error, "reason": intake_error},
        "score": combined.get("score") if not intake_error else None,
        "independent_score": independent.get("score") if not intake_error else None,
        "analysis_complete": valid and not failures and not warnings,
        "failures": failures,
        "coverage_warnings": warnings,
        "seconds": round(time.monotonic() - start, 3),
        "stage_seconds": timings,
        "score_evidence": combined,
        "independent_score_evidence": independent,
        "package": android.get("manifest", {}).get("package"),
        "deep_analysis": previous.get("heuristics", {}).get("deep_analysis", {}),
        "learned_classifier": android.get("learned_classifier", {}),
        "behavior_findings": android.get("behavior_findings", []),
        "catalog": android.get("known_malware", {}),
        "detections": previous.get("antivirus", {}).get("detections", []),
    }
    (output / (row["sha256"] + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {
                k: result[k]
                for k in [
                    "sha256",
                    "label",
                    "family",
                    "score",
                    "independent_score",
                    "seconds",
                    "analysis_complete",
                ]
            }
        ),
        flush=True,
    )
    return result


def analyze_safely(row, output):
    """A detector crash on one sample is recorded as an abstention, never a clean result."""
    try:
        return analyze(row, output)
    except Exception as exc:
        result = {
            **row,
            "input_valid": False,
            "intake_policy": {"accepted": False, "reason": "Detector crashed: " + type(exc).__name__},
            "score": None,
            "independent_score": None,
            "analysis_complete": False,
            "failures": {"detector_crash": type(exc).__name__ + ": " + str(exc)[:600]},
            "coverage_warnings": {},
            "seconds": None,
            "stage_seconds": {},
            "score_evidence": {},
            "independent_score_evidence": {},
        }
        (output / (row["sha256"] + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        print(
            json.dumps(
                {
                    "sha256": row["sha256"],
                    "label": row["label"],
                    "detector_crash": result["failures"]["detector_crash"][:200],
                }
            ),
            flush=True,
        )
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--freeze", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2, choices=[1, 2])
    args = parser.parse_args()
    freeze = json.loads(args.freeze.read_text())
    verify_freeze(freeze)
    manifest = json.loads(args.manifest.read_text())
    rows = manifest["samples"]
    if len({r["sha256"] for r in rows}) != len(rows):
        raise ValueError("Duplicate input hashes")
    args.output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda r: analyze_safely(r, args.output), rows))
    verify_freeze(freeze)
    untouched = [r for r in results if not r["prior_overlap"]]
    summary = {
        "schema": "android-prospective-static-benchmark-v1",
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Static APK pipeline only. Runtime and AI are not evaluated by these detection metrics.",
        "source": manifest["source"],
        "manifest_sha256": hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
        "detector_freeze_sha256": hashlib.sha256(args.freeze.read_bytes()).hexdigest(),
        "detector_unchanged": True,
        "wall_seconds": round(time.monotonic() - started, 3),
        "sample_median_seconds": statistics.median(r["seconds"] for r in results if r["seconds"] is not None),
        "detector_crashes": [
            {"sha256": r["sha256"], "label": r["label"], "error": r["failures"]["detector_crash"][:300]}
            for r in results
            if "detector_crash" in r.get("failures", {})
        ],
        "combined": evaluate(untouched),
        "signature_independent": evaluate(untouched, "independent_score"),
        "excluded_prior_overlap": [
            {"sha256": r["sha256"], "label": r["label"], "overlap": r["prior_overlap"]}
            for r in results
            if r["prior_overlap"]
        ],
        "limitations": [
            "External published corpus, not an independent laboratory audit or a representative random deployment sample.",
            "Exact-hash overlap checked against all available LAMDA training/evaluation rows and prior local records; family/lineage overlap is not eliminated.",
            "Malware report hash corroboration is recorded per sample; benign labels are inherited from the dataset, not independently re-certified.",
            "Failures and coverage-limited negatives count as abstentions, never clean results.",
            "No detector/rule/threshold changes made after freezing; future tuning on these outcomes converts this corpus to regression data.",
        ],
        "samples": results,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "samples"}, indent=2), flush=True)


if __name__ == "__main__":
    main()
