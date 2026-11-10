"""Retrain the learned APK classifier with recent (2024) data. Offline; never executes APKs.

The deployed model (lamda-semantic-2023-v1) trained on 2013–2023 and used all of 2024 only to
choose its threshold; on 2025 it detected 1/23 malware. This experiment moves the cut-off:

  train      : LAMDA 2013 … 2024-08
  validation : 2024-09 … 2024-12  (variant and threshold selection ONLY)
  test       : 2025               (evaluated once, for the selected variant and the deployed model)

Variants differ only in the sample weight of 2023–2024 training rows (concept drift). The
threshold rule is unchanged from the original: validation FPR <= 0.5 % and specificity 95 %
lower bound >= 99 %. The candidate is written to var/tools/android-model-recent and is never
promoted automatically.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pyarrow.parquet as pq

from scripts.train_android_model import FEATURE_PREFIXES, fingerprints, metrics

CUTOFF = "2024-08"
PARAMS = {
    "objective": "binary",
    "metric": "binary_logloss",
    "learning_rate": 0.05,
    "num_leaves": 31,
    "min_data_in_leaf": 80,
    "lambda_l2": 5.0,
    "feature_fraction": 0.9,
    "num_threads": 6,
    "seed": 20261110,
    "deterministic": True,
    "force_col_wise": True,
    "verbosity": -1,
}


def load(dataset, columns, excluded):
    parts = {"train": [], "validation": [], "test": []}
    seen = set()
    for file in sorted((dataset / "Baseline").glob("*/*.parquet")):
        year = int(file.parent.name)
        table = pq.read_table(file, columns=["hash", "label", "vt_count", "year_month", *columns])
        hashes = [str(h).lower() for h in table["hash"].to_pylist()]
        labels, vt = table["label"].to_numpy(), table["vt_count"].to_numpy()
        months = [str(m)[:7] for m in table["year_month"].to_pylist()]
        raw = np.column_stack([table[c].to_numpy() for c in columns])
        for i, h in enumerate(hashes):
            if (
                h in excluded
                or h in seen
                or not ((labels[i] == 0 and vt[i] == 0) or (labels[i] == 1 and vt[i] >= 4))
            ):
                continue
            seen.add(h)
            key = "test" if year >= 2025 else "train" if year <= 2023 or months[i] <= CUTOFF else "validation"
            parts[key].append((raw[i] > 0, labels[i], year))
        print(file.parent.name, {k: len(v) for k, v in parts.items()}, flush=True)
    out = {}
    for key, rows in parts.items():
        out[key] = (
            np.array([r[0] for r in rows], dtype=np.uint8),
            np.array([r[1] for r in rows], dtype=np.uint8),
            np.array([r[2] for r in rows], dtype=np.int16),
        )
    return out


def select_threshold(y, p):
    choices = [metrics(y, p, t) for t in np.linspace(0.5, 0.999, 500)]
    eligible = [m for m in choices if m["specificity"] >= 0.995 and m["specificity_95ci"][0] >= 0.99]
    return max(eligible, key=lambda m: (m["recall"], m["specificity"])) if eligible else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("var/ml-research"))
    parser.add_argument("--output", type=Path, default=Path("var/tools/android-model-recent"))
    parser.add_argument("--weights", default="1,3,10")
    args = parser.parse_args()
    pinned = json.loads(Path("docs/android-model-training-inputs.json").read_text())
    for entry in pinned["files"]:
        if hashlib.sha256((args.dataset / entry["path"]).read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError("Research input digest mismatch: " + entry["path"])
    mapping = list(csv.DictReader((args.dataset / "Baseline/feature_mapping.csv").open()))
    selected = [r for r in mapping if r["feature_name"].startswith(FEATURE_PREFIXES)]
    columns, vocabulary = [r["mapped_name"] for r in selected], [r["feature_name"] for r in selected]
    deployed = json.loads(Path("rules/android-model/manifest.json").read_text())
    if deployed["features"] != vocabulary:
        raise ValueError("Feature vocabulary differs from the deployed model; comparison would be invalid")
    excluded: set[str] = set()
    for file in (Path("var/apk-holdout/manifest.json"), Path("var/apk-holdout/benign-manifest.json")):
        if file.exists():
            excluded.update(r["sha256"].lower() for r in json.loads(file.read_text()))
    quarantine = Path("var/quarantine")
    if quarantine.exists():
        excluded.update(p.name.lower() for p in quarantine.rglob("*") if len(p.name) == 64)
    data = load(args.dataset, columns, excluded)
    train_x, train_y, train_year = data["train"]
    fp = fingerprints(train_x)
    _, unique, inverse = np.unique(np.array(fp), return_index=True, return_inverse=True)
    positives, totals = np.bincount(inverse, weights=train_y), np.bincount(inverse)
    unique = np.sort(unique[~((positives > 0) & (positives < totals))])
    val_x, val_y, _ = data["validation"]
    test_x, test_y, _ = data["test"]
    report = {
        "schema": "android-learned-recent-experiment-1",
        "split": {"train": f"2013..{CUTOFF}", "validation": "2024-09..2024-12", "test": "2025"},
        "counts": {
            k: {"malware": int(v[1].sum()), "benign": int((v[1] == 0).sum())} for k, v in data.items()
        },
        "train_unique_vectors": int(len(unique)),
        "selection_rule": "validation FPR <= 0.5% and specificity 95% lower bound >= 99%; max recall",
        "variants": [],
    }
    booster_deployed = lgb.Booster(model_file="rules/android-model/model.txt")
    dep_val = booster_deployed.predict(val_x)
    report["deployed_on_validation"] = metrics(val_y, dep_val, deployed["threshold"])
    report["deployed_reselected_on_validation"] = select_threshold(val_y, dep_val)
    best = None
    args.output.mkdir(parents=True, exist_ok=True)
    for w in [float(x) for x in args.weights.split(",")]:
        weight = np.where(train_year[unique] >= 2023, w, 1.0)
        model = lgb.train(
            PARAMS,
            lgb.Dataset(train_x[unique], label=train_y[unique], weight=weight, feature_name=columns),
            num_boost_round=1500,
            valid_sets=[lgb.Dataset(val_x, label=val_y)],
            callbacks=[lgb.early_stopping(80), lgb.log_evaluation(200)],
        )
        choice = select_threshold(val_y, model.predict(val_x))
        variant = {"recent_weight": w, "iterations": model.best_iteration, "validation": choice}
        report["variants"].append(variant)
        print(
            "variant",
            w,
            json.dumps(choice and {k: choice[k] for k in ("recall", "specificity", "threshold")}),
            flush=True,
        )
        if choice and (
            best is None
            or (choice["recall"], choice["specificity"]) > (best[1]["recall"], best[1]["specificity"])
        ):
            best = (w, choice, model)
    if best is None:
        raise ValueError("No variant meets the false-positive limit on validation")
    w, choice, model = best
    report["selected_variant"] = w
    # The locked 2025 test is evaluated exactly once per model, after selection.
    report["test_2025_selected"] = metrics(test_y, model.predict(test_x), choice["threshold"])
    report["test_2025_deployed"] = metrics(test_y, booster_deployed.predict(test_x), deployed["threshold"])
    model.save_model(str(args.output / "model.txt"))
    sha = hashlib.sha256((args.output / "model.txt").read_bytes()).hexdigest()
    manifest = {
        **{
            k: deployed[k]
            for k in (
                "schema",
                "features",
                "dataset_revision",
                "mapping_sha256",
                "mapping_source_sha256",
                "source",
            )
        },
        "version": "lamda-semantic-2024-08-v1",
        "model_sha256": sha,
        "threshold": choice["threshold"],
        "training_end_year": 2024,
        "limitations": deployed["limitations"]
        + ["2024 malware is scarce (794) and 2025 has only 23 malware samples; test intervals are wide."],
        "evaluation": {"validation": choice, "temporal_test_2025": report["test_2025_selected"]},
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    report["model_sha256"] = sha
    (args.output / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "variants"}, indent=2, default=str))


if __name__ == "__main__":
    main()
