# Learned Android detection — 2026-10-20

The APK pipeline now has an additional classifier that does not use antivirus
signatures, hashes, family labels, or reputation responses as model inputs.
It uses 621 permission, Android API, hardware, and platform intent features.
It supplements existing checks; a negative prediction never clears an APK.

## What is deployed

`rules/android-model` contains locally trained LightGBM text weights, a feature
manifest, and a factual API-to-permission mapping. The app verifies artifact hashes
before inference. Missing/corrupt models, missing DEX invocations, and insufficient
recognized features cause an explicit abstention. Partial parsing remains visible.
No downloaded Python pickle/model object is deserialized.

An alert adds 75 triage points. The decision threshold is **0.506**, selected on
2024 validation data with a false-positive ceiling of 0.5% and a specificity
confidence lower bound of at least 99%. Raw model values are uncalibrated and are
not malware probabilities. Feature contributions explain the statistical decision;
they do not establish malicious intent or execution.

The model result is included in Android evidence, the main risk score, automatic
AI observations, the detailed Android UI, and PDF/JSON reports. AV and catalog
positives cannot be overridden by a negative model result.

## Evidence and limits

The initial APK regression improved from **5/11 to 10/11** malware-labelled files
at the high-risk threshold. Signature-independent detection improved from
**0/11 to 7/11**. No high-risk false alert occurred among five benign controls.
Four benign controls had other coverage limitations and were not certified clean.
The malware sensitivity confidence interval is **62.3–98.4%**. These are previously
used regression samples with provisional labels, not an independent population
test. The `fake_bankers` sample still escaped high-risk classification.

The much larger research benchmark is less reassuring:

| Evaluation | Malware detected | Benign false alerts |
|---|---:|---:|
| Selected model, 2024 validation | 458 / 794 (57.7%) | 178 / 47,633 (0.37%) |
| Selected model, exploratory 2025 temporal test | 1 / 23 (4.3%) | 120 / 44,640 (0.27%) |
| Alternative semantic model, disjoint feature groups | 38,067 / 60,746 (62.7%) | 611 / 95,731 (0.64%) |
| Alternative full-feature model, disjoint feature groups | 32,049 / 52,450 (61.1%) | 451 / 95,340 (0.47%) |

The selected model is an additional historical-pattern detector, chosen after
exploratory comparisons and regression checks. It is not a validated detector of
current malware. Alternatives using more recent training samples and component/
domain features did not establish the requested reliability. They are retained
as research results, not combined into an ensemble that would invalidate their
holdouts. A permissive initial threshold was rejected for excessive false alarms.

**The project does not have a validated 90–98% detection rate.** The low recent
malware counts, missed samples, imperfect labels, and incomplete runtime coverage
are substantive blockers. The assurance gate remains false; the app never
issues a safety-to-install certificate.

## Dataset and leakage controls

Source: [LAMDA dataset](https://huggingface.co/datasets/IQSeC-Lab/LAMDA),
revision `ad9614bdd5556767f97ced2fce797c2f06408ebf`.
The dataset card declares MIT licensing. The compatible extraction semantics and
PScout API facts were reviewed from the
[authors' pinned source](https://github.com/IQSeC-Lab/LAMDA/tree/7728bfafcd5539a286b5f8c47b6f1e3b2d1f4249/code/dataset_preparation/drebin-feature-extractor).
Our APK extractor is independently implemented using Androguard.

Training includes 915,288 accepted pre-2024 records, reduced to 517,089 distinct
non-conflicting feature vectors. Known local APK regression hashes are excluded.
Labels use zero VirusTotal detections for the benign reference and at least four
for malware. Metadata fields are never model inputs. Published count features are
binarized. All downloaded table hashes are pinned.

The upstream vocabulary/variance filter used all years, including 2025; therefore
even temporal model training does not eliminate all future-information leakage.
Research labels are not independent behavioral ground truth. Family and lineage
overlap remain possible. The alternative grouped models place identical feature
vectors in one partition, including evaluation variants, and report recent-year
cohorts separately. Selection and failed experiments are disclosed.

On two APKs that also had reference feature rows, the deployed extractor matches
all selected features exactly after repairing recovered manifest namespaces.
Those APK hashes were excluded from training. Two parity examples do not prove
universal equivalence, especially for malformed or obfuscated packages.

## Reproduce and review

```sh
.bootstrap/bin/uv sync --frozen
.venv/bin/python -m scripts.fetch_android_training_data
.venv/bin/python -m scripts.train_android_model
.venv/bin/python -m scripts.package_android_model
# Produces a candidate under var/tools; does not auto-promote it.
.venv/bin/python -m scripts.evaluate_apks
```

The existing APK manifests and quarantine exclusions must be retained for exact
training reproduction; the selected evaluation JSON records their hashes.
Training requires substantial RAM (the full-feature experiment peaked above
16 GiB). The running app only needs the packaged model.

Machine-readable evidence:

- `android-model-training-inputs.json`: pinned inputs.
- `android-model-temporal-evaluation.json`: selected model and temporal results.
- `android-model-grouped-semantic-evaluation.json`: alternative semantic model.
- `android-model-grouped-full-evaluation.json`: alternative structural model.
- `android-model-rejected-threshold.json`: rejected permissive threshold.
- `android-model-extractor-parity.json`: actual APK feature parity.
- `android-learned-apk-regression.json`: end-to-end static APK results.

Further progress requires recent, independently labelled APKs across families,
validated decrypted/native-code coverage, and prospective tests that count every
timeout and abstention. Larger displayed scores or an LLM's confidence cannot
substitute for that evidence.

## Deployed verification

The final suite passes **139 backend tests**, four frontend tests, Python/frontend
lint and typing, and the production build. The benchmark gate explicitly rejects
previously used regression records as proof of independent reliability, even for
a large, perfect regression result.

Native and Compose browser uploads of xHelper both produce the learned 75/100
alert, automatic local AI observations, a refreshed PDF download, and a detailed
feature explanation without browser errors or mobile overflow. Both deployed
models pass artifact integrity checks.

The runtime jobs finish, but their **instrumentation is partial**: launcher/UI
exercise failures, no surviving app process, and a bounded observer detach timeout
are explicitly reported. These runs verify workflow completion and honest coverage
reporting, not full malicious payload execution. The PDFs preserve those warnings.

Exact run IDs, model/report hashes, test counts, coverage warnings, and download
locations are in `android-learned-validation.json`. Screenshots are in
`android-learned-native*.png` and `android-learned-compose*.png`.
