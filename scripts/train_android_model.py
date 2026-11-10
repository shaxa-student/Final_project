"""Reproducible offline training. Never executes APKs or deserializes Python objects.

Training: LAMDA 2013–2023. Selection: 2024. Locked temporal test: 2025.
The upstream vocabulary was selected across years; see the emitted limitations.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pyarrow.parquet as pq

from services.analysis.benchmark import wilson

FEATURE_PREFIXES = (
    "RequestedPermissionList_android.permission.",
    "HardwareComponentsList_android.",
    "IntentFilterList_android.",
    "UsedPermissionsList_android.permission.",
    "RestrictedApiList_android.",
    "SuspiciousApiList_",
)


def metrics(y, probabilities, threshold):
    positive, negative = y == 1, y == 0
    detected = probabilities >= threshold
    tp, fp = int((detected & positive).sum()), int((detected & negative).sum())
    p, n = int(positive.sum()), int(negative.sum())
    return {
        "samples": len(y),
        "malware": p,
        "benign": n,
        "true_positives": tp,
        "false_positives": fp,
        "recall": tp / p if p else None,
        "specificity": (n - fp) / n if n else None,
        "recall_95ci": wilson(tp, p),
        "specificity_95ci": wilson(n - fp, n),
        "threshold": float(threshold),
    }


def fingerprints(x):
    return [hashlib.sha256(row.tobytes()).hexdigest() for row in np.packbits(x, axis=1)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("var/ml-research"))
    parser.add_argument("--output", type=Path, default=Path("var/tools/android-model-candidate"))
    parser.add_argument("--split-policy", choices=["temporal", "grouped"], default="temporal")
    parser.add_argument("--feature-profile", choices=["semantic", "full"], default="semantic")
    args = parser.parse_args()
    pinned = json.loads(Path("docs/android-model-training-inputs.json").read_text())
    if (args.dataset / "revision.txt").read_text().strip() != pinned["revision"]:
        raise ValueError("Unrecognized research dataset revision")
    for entry in pinned["files"]:
        if hashlib.sha256((args.dataset / entry["path"]).read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError("Research input digest mismatch: " + entry["path"])
    args.output.mkdir(parents=True, exist_ok=True)
    mapping = list(csv.DictReader((args.dataset / "Baseline/feature_mapping.csv").open()))
    selected = [
        r for r in mapping if args.feature_profile == "full" or r["feature_name"].startswith(FEATURE_PREFIXES)
    ]
    columns = [r["mapped_name"] for r in selected]
    vocabulary = [r["feature_name"] for r in selected]
    excluded: set[str] = set()
    for file in (Path("var/apk-holdout/manifest.json"), Path("var/apk-holdout/benign-manifest.json")):
        if file.exists():
            excluded.update(r["sha256"].lower() for r in json.loads(file.read_text()))
    quarantine = Path("var/quarantine")
    if quarantine.exists():
        excluded.update(p.name.lower() for p in quarantine.rglob("*") if len(p.name) == 64)
    split: dict[str, list[Any]] = {"train": [], "validation": [], "test": []}
    seen = set()
    audit = []
    for file in sorted((args.dataset / "Baseline").glob("*/*.parquet")):
        year = int(file.parent.name)
        key = "train" if year <= 2023 else "validation" if year == 2024 else "test"
        table = pq.read_table(file, columns=["hash", "label", "vt_count", "family", *columns])
        hashes = [str(h).lower() for h in table["hash"].to_pylist()]
        labels = table["label"].to_numpy()
        vt = table["vt_count"].to_numpy()
        keep = []
        for i, h in enumerate(hashes):
            if (
                h in excluded
                or h in seen
                or not ((labels[i] == 0 and vt[i] == 0) or (labels[i] == 1 and vt[i] >= 4))
            ):
                continue
            seen.add(h)
            keep.append(i)
        raw = np.column_stack([table[c].to_numpy() for c in columns])[keep]
        assert np.isfinite(raw).all() and (raw >= 0).all(), "Invalid feature values"
        x = (raw > 0).astype(np.uint8)
        split[key].append(
            (
                x,
                labels[keep].astype(np.uint8),
                [hashes[i] for i in keep],
                [table["family"][i].as_py() for i in keep],
            )
        )
        audit.append(
            {
                "path": str(file.relative_to(args.dataset)),
                "included": len(keep),
                "excluded": len(hashes) - len(keep),
                "split": key,
            }
        )
        print(audit[-1], flush=True)
    datasets: dict[str, Any] = {}
    for key, parts in split.items():
        datasets[key] = (
            np.concatenate([p[0] for p in parts]),
            np.concatenate([p[1] for p in parts]),
            sum((p[2] for p in parts), []),
            sum((p[3] for p in parts), []),
        )
    split.clear()
    if args.split_policy == "grouped":
        all_x = np.concatenate([d[0] for d in datasets.values()])
        all_y = np.concatenate([d[1] for d in datasets.values()])
        all_hashes: list[str] = sum((d[2] for d in datasets.values()), [])
        all_families: list[str] = sum((d[3] for d in datasets.values()), [])
        # Feature-identical variants MUST stay in one partition, independent of labels.
        buckets = np.array([int(h[:8], 16) % 100 for h in fingerprints(all_x)])
        for key, mask in (
            ("train", buckets < 70),
            ("validation", (buckets >= 70) & (buckets < 85)),
            ("test", buckets >= 85),
        ):
            ids = np.flatnonzero(mask)
            datasets[key] = (
                all_x[mask],
                all_y[mask],
                [all_hashes[i] for i in ids],
                [all_families[i] for i in ids],
            )
        del all_x
    # Identical vectors are common variants. Remove multiplicity from fitting and
    # report the future novel-vector slice separately; never hide full-test failures.
    train_x, train_y, train_hashes, train_families = datasets["train"]
    train_fp = fingerprints(train_x)
    _, unique, inverse = np.unique(np.array(train_fp), return_index=True, return_inverse=True)
    positives = np.bincount(inverse, weights=train_y)
    totals = np.bincount(inverse)
    conflicting = (positives > 0) & (positives < totals)
    unique = unique[~conflicting]
    unique.sort()
    train = lgb.Dataset(train_x[unique], label=train_y[unique], feature_name=columns)
    val_x, val_y, _, _ = datasets["validation"]
    params = {
        "objective": "binary",
        "metric": "binary_logloss",
        "learning_rate": 0.05,
        "num_leaves": 31,
        "min_data_in_leaf": 80,
        "lambda_l2": 5.0,
        "feature_fraction": 0.9,
        "num_threads": 4,
        "seed": 20261020,
        "deterministic": True,
        "force_col_wise": True,
        "verbosity": -1,
    }
    print("training", len(unique), "unique vectors;", len(vocabulary), "features", flush=True)
    model = lgb.train(
        params,
        train,
        num_boost_round=1200,
        valid_sets=[lgb.Dataset(val_x, label=val_y, reference=train)],
        callbacks=[lgb.early_stopping(80), lgb.log_evaluation(100)],
    )
    val_p = model.predict(val_x, num_threads=4)
    # A permissive balanced threshold generated unacceptable false alarms.
    # Require <=0.5% validation FPR and a >=99% specificity confidence bound.
    choices = [metrics(val_y, val_p, t) for t in np.linspace(0.5, 0.999, 500)]
    eligible = [m for m in choices if m["specificity"] >= 0.995 and m["specificity_95ci"][0] >= 0.99]
    if not eligible:
        raise ValueError("No candidate threshold meets the false-positive deployment limit")
    choice = max(eligible, key=lambda m: (m["recall"], m["specificity"]))
    threshold = choice["threshold"]
    model.save_model(str(args.output / "model.txt"))
    model_sha = hashlib.sha256((args.output / "model.txt").read_bytes()).hexdigest()
    report = {
        "schema": "android-learned-evaluation-1",
        "dataset_revision": (args.dataset / "revision.txt").read_text().strip(),
        "model_sha256": model_sha,
        "feature_count": len(vocabulary),
        "feature_profile": args.feature_profile,
        "train_rows": len(train_y),
        "train_unique_vectors": len(unique),
        "conflicting_training_vectors_excluded": int(conflicting.sum()),
        "fit_iterations": model.best_iteration,
        "parameters": params,
        "excluded_apk_hashes": sorted(excluded),
        "inputs": audit,
        "selection_policy": "2024 maximum recall subject to <=0.5% FPR, specificity CI lower bound >=99%, threshold >=0.5",
        "evaluation_status": "Exploratory temporal evaluation; a prior permissive operating policy was inspected and rejected",
        "validation": choice,
        "limitations": [
            "Research feature benchmark, not an APK-to-verdict safety validation.",
            "Upstream feature vocabulary/variance selection used all years, including 2025; temporal isolation is imperfect.",
            "Labels are VirusTotal-derived (0 versus >=4 detections), not independent behavioral ground truth.",
            "Families and app lineages may overlap across years; this is not an unseen-family guarantee.",
            "Static features can be hidden or manipulated; runtime coverage and parser failures remain separate.",
            "Model score is uncalibrated and is not a probability that an APK is malware.",
        ],
    }
    test_x, test_y, test_hashes, test_families = datasets["test"]
    test_p = model.predict(test_x, num_threads=4)
    report["split_policy"] = args.split_policy
    test_key = "temporal_test_2025" if args.split_policy == "temporal" else "grouped_test_2013_2025"
    report[test_key] = metrics(test_y, test_p, threshold)
    known = set(train_fp) | set(fingerprints(val_x))
    novel = np.array([f not in known for f in fingerprints(test_x)])
    report["novel_vector_test"] = metrics(test_y[novel], test_p[novel], threshold)
    if args.split_policy == "grouped":
        report["selection_policy"] = (
            "Feature-fingerprint groups 70/15/15%; threshold selected only on validation groups with <=0.5% FPR"
        )
        report["evaluation_status"] = (
            "Retrospective grouped research benchmark, not a prospective temporal test"
        )
        assert novel.all(), "Identical feature vectors leaked across partitions"
        # Report contemporary samples separately from the historical majority.
        dates: dict[str, str] = {}
        for file in sorted((args.dataset / "Baseline").glob("*/*.parquet")):
            table = pq.read_table(file, columns=["hash", "year_month"])
            dates.update(zip(table["hash"].to_pylist(), table["year_month"].to_pylist(), strict=True))
        for year in (2023, 2024, 2025):
            mask = np.array([str(dates[h]).startswith(str(year)) for h in test_hashes])
            report[f"grouped_test_{year}"] = metrics(test_y[mask], test_p[mask], threshold)
    families_seen = set(train_families)
    new_family = np.array([f not in families_seen for f in test_families])
    report["unseen_family_malware"] = metrics(
        test_y[new_family & (test_y == 1)], test_p[new_family & (test_y == 1)], threshold
    )
    report["target_90_percent_product_validated"] = False
    (args.output / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    with (args.output / "test-predictions.jsonl").open("w") as stream:
        for h, y, p, f, n in zip(test_hashes, test_y, test_p, test_families, novel, strict=True):
            stream.write(
                json.dumps(
                    {
                        "sha256": h,
                        "label": int(y),
                        "raw_score": float(p),
                        "family": f,
                        "novel_vector": bool(n),
                    }
                )
                + "\n"
            )
    manifest = {
        "schema": "android-learned-model-1",
        "version": f"lamda-{args.feature_profile}-2025-grouped-v1"
        if args.split_policy == "grouped"
        else f"lamda-{args.feature_profile}-2023-v1",
        "model_sha256": model_sha,
        "feature_profile": args.feature_profile,
        "features": vocabulary,
        "threshold": threshold,
        "training_end_year": 2025 if args.split_policy == "grouped" else 2023,
        "dataset_revision": report["dataset_revision"],
        "limitations": report["limitations"],
        "evaluation": {k: report[k] for k in ("validation", test_key, "novel_vector_test")},
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(
        json.dumps({k: v for k, v in report.items() if k not in {"inputs", "excluded_apk_hashes"}}, indent=2)
    )


if __name__ == "__main__":
    main()
