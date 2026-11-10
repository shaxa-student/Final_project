# Detection and coverage improvements — 2026-11-10

Continuation of [2026-11-09](IMPROVEMENTS_2026-11-09.md). Each change was measured before
and after; artifacts are in the ignored `var/validation-20261110/`. These are development
results; the independent benchmark (separate, final step) has not been run yet.

## 1. Learned model: add a drift-adapted 2024 model

The deployed LightGBM model (`lamda-semantic-2023-v1`) trained on LAMDA 2013–2023 and
detected 1/23 malware from 2025. LAMDA contains little recent malware (2024: 794;
2025: 23), so a second model was trained with a monthly temporal split
(`scripts/retrain_android_recent.py`):

- train: 2013 … 2024-08 (recent 2023–2024 rows weighted ×10, chosen on validation only)
- validation: 2024-09 … 2024-12 (variant and threshold selection; original FPR rule:
  ≤ 0.5 % and specificity 95 % lower bound ≥ 99 %)
- test: 2025, evaluated once per model after selection

Alone, the new model is better on recent data but loses 4 older detections on the APK
regression corpus (Lucy, Octo, 2× SpyNote; Simplocker is still caught by the ransomware
rule). It is therefore **combined** with the deployed model: an alert from either model
raises the learned signal (75 points, counted once). Results:

| | Deployed only | Deployed OR recent |
|---|---:|---:|
| LAMDA validation 2024-09…12: malware | 14/134 (10.4 %) | **35/134 (26.1 %)** |
| LAMDA validation: false alarms | 58/17,167 (0.34 %) | 61/17,167 (0.36 %) |
| LAMDA 2025: malware *(exploratory for the combined rule)* | 1/23 (4.3 %) | **4/23 (17.4 %)**, 95 % CI 7–37 % |
| LAMDA 2025: false alarms | 120/44,640 (0.27 %) | 129/44,640 (0.29 %) |
| APK regression, 110 malware: score ≥ 70 | 92 | **93** (0 lost; HiddenAd gained) |
| APK regression, signature-independent | 87 | **88** |
| APK regression, 35 benign: score ≥ 70 | 0 | 0 |

The combination rule was defined after both models' 2025 results were seen, so its 2025
row is exploratory, not an untouched test. Recall on recent malware remains low in
absolute terms. Models are in `rules/android-model` and `rules/android-model-recent`
(both integrity-checked); results show each model's score, threshold and the decision
rule. `android_model_extra_roots` configures additional models.

## 2. ARM-only apps now run in the sandbox

9 of the 110 regression malware (CallerSpy, Necro, ZNIU, MobOk, ROOTSTV, Vo1d,
PlainGnome) ship only ARM native code and failed to install on the x86_64 AOSP guests
(`INSTALL_FAILED_NO_MATCHING_ABIS`). APKs whose packaged native libraries are ARM-only
(and minimum SDK ≤ 30) now run on the Android 11 Google APIs x86_64 image, which
includes `libndk_translation`. Everything else keeps the existing API 28 / 36 profiles.
The image is pinned in `scripts/install_android_tools.py` (SHA-1 verified;
`--only`/`--archive` install one package and merge provenance).

| Check | Result |
|---|---|
| Benign ARM-only app (F-Droid `com.github.msx80.retrodrawing`, SHA-256 verified), host, API 36 default | `INSTALL_FAILED_NO_MATCHING_ABIS` (control) |
| Same app, API 30 google_apis | installed, running after 20 s, native library loaded via `libndk_translation.so` |
| Real CallerSpy (`armeabi` only) in the isolated sandbox | **installed and launched** (previously always failed); 12 hooks, runtime URL `http://52.21.5.241:2000/user/schedule/<device id>` captured (not contacted), 3 delays shortened; coverage partial (process exited after 24 s) |

Malware was executed only inside the network-isolated sandbox container; host checks
used a benign app. Requires the sandbox image rebuild (`android.Dockerfile`).

## 3. Fewer "inconclusive" verdicts on benign apps

17 of the 26 inconclusive benign controls carried the gap "FlowDroid found no reachable
configured source/sink roots". In that case FlowDroid did search the call graph for every
configured source and sink and found none on one side, so no modeled flow can exist. It
is now a completed negative recorded as a note, not a coverage gap. Timeouts, missing
results, missing library summaries and the separate reflection/dynamic-loading/native
warnings still count as gaps.

- Benign (ledger projection): complete results **9/35 → 24/35**.
- Malware side, measured by running FlowDroid on the 3 missed malware without other gaps:
  FakeApp and Bahamut stay inconclusive; **Ghimob `80c29c…` changes from inconclusive to
  "no detection — safety unverified"**. Its miss is a detection miss, not a coverage gap;
  the verdict still states safety is unverified and recommends isolation.

## 4. Polish

- Machine verdict label `high_risk` for scores ≥ 70 (red badge); the machine never labels
  a sample `malicious`, and analyst reviews are never overwritten (also on runtime updates).
- Apps "crashing under Frida" (e.g. Amaze) crash identically in the uninstrumented
  baseline phase; the cause is the app in the emulator, not instrumentation. Granting
  "All files access" was tested on a fresh guest and did not change behaviour, so it was
  not added.

## Checks

341 backend tests (ruff, format and mypy clean), 13 frontend tests, ESLint, TypeScript
and the production build pass.
