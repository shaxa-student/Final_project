# Independent benchmark — fresh unseen samples (2026-12-14)

Second independent measurement. All detector changes since the 2026-11-10 benchmark were made
before these samples were collected, and every malware sample was first seen after that date.
The detector was frozen before acquisition (`var/benchmark-20261214/detector-freeze.json`,
`detector_unchanged: true` verified before and after the run, 0 detector crashes).
Raw results: `var/benchmark-20261214/results/` (ignored; APKs stay in quarantine).

## Corpus

- **56 malware files** from MalwareBazaar, first seen 2026-11-16 … 2026-12-14. Families:
  BtmobRAT 5, SpyNote 5, IRATA 5, BankBot 5, Mirai 2, NGate 2, AhMyth 1, SilentNet 1,
  unattributed 30. Selection: `scripts/acquire_android_benchmark_2026.py` (newest listing, ≤ 5
  per family). The recent listing returned only 100 rows (20 usable), so the documented
  `--supplement` step added per-family signature queries, restricted with `--since 2026-11-11`
  to samples newer than the previous corpus. All of this happened before any analysis.
- **100 benign APKs** from F-Droid (versions added 2025–2026, 1–60 MB), SHA-256 verified
  against the F-Droid index; 65 apps already used in earlier work were skipped.
- Exclusions: 2,308 SHA-256 values in earlier project records and 1,008,381 in the LAMDA
  tables. Labels are community submissions and are not independently re-verified.
- The SilentNet file is a Java JAR (no `AndroidManifest.xml`), as in November; intake rejects
  it as "not an Android APK". It is excluded from the denominator below: **55 Android malware**.

## Results (threshold ≥ 70)

| | Result |
|---|---:|
| Malware detected, signature-independent | **50 / 55 (90.9 %, 95 % CI 80.4–96.1 %)** |
| Malware detected, counting the JAR as a miss | 50 / 56 (89.3 %) |
| Malware detected, combined (with antivirus and catalog) | 50 / 55 — identical |
| False alarms on 100 benign | **0 (95 % CI 0–3.7 %)** |
| Benign at review level (20–69) | 4 (scores 50, 30, 30, 30) |
| Median seconds per APK | 69.5 (2 workers; whole run 1 h 43 min) |

The combined and signature-independent rates are identical: ClamAV detected none of these
samples and the offline reputation catalog had no match. So this number shows the project's
own detection without help from known signatures.

### Where the detections came from

| Signal | Detections it contributed to | Sole reason for detection |
|---|---:|---:|
| Deliberately malformed APK archive | 43 | 36 |
| Learned model (2023 or 2024 model) | 11 | 4 |
| Remote-control capability stack (Accessibility + device control) | 6 | 3 |
| SMS-forwarding data flow | 1 | 0 |

**The result depends heavily on one signal.** 36 of the 50 detections rest on the
malformed-archive finding alone; 14 would remain without it (25 %). Currently most malware on
MalwareBazaar tampers with the ZIP structure to break analysis tools; none of the 100 benign
apps here (and none of 483 earlier benign/control APKs) does. If malware authors stop doing
this, detection falls towards the 14-of-55 level unless the other signals improve.

### Misses (5 Android + 1 JAR)

- **NGate ×2** — NFC relay; its manifest matches legitimate card-reader apps (known limit).
- **SpyNote ×1** — scored 50 (review level), below the threshold.
- **Unattributed ×2** (`e985cac8fa7d…`, `27eb1208ef1d…`) — the Android analyzer stopped with
  "APK entry/expansion budget exceeded" (a safety limit), so the content was not inspected. Not
  fixed during the test; this is the next improvement.
- **SilentNet ×1** — Java JAR, not an Android app.

### Benign review-level results

App Manager (`io.github.muntashirakon.AppManager`, 50): Accessibility plus three device-control
capabilities, which a legitimate app manager really has. Three apps scored 30. None reached 70.
All 100 benign results carry "reputation catalog unavailable", so the strict harness counts
none as a complete, gap-free negative.

## Limits

- 55 malware and 8 named families are fewer than the harness requires to validate a 90 %
  target (≥ 100 per class, ≥ 10 families); the confidence interval is wide.
- The corpus reflects what MalwareBazaar received in four weeks, not a random sample of
  malware reaching users.
- Static pipeline only (same as earlier benchmarks); the sandbox and AI are not part of these
  numbers.

## Comparison with earlier measurements

| | 2026-11-10 (independent) | 2026-11-18 (dev re-run, not independent) | 2026-12-14 (independent) |
|---|---:|---:|---:|
| Malware, signature-independent | 52 / 129 (40.3 %) | 102 / 124 (82.3 %) | **50 / 55 (90.9 %)** |
| False alarms | 0 / 100 | 0 / 100 | **0 / 100** |
