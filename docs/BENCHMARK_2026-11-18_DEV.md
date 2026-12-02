# Development re-run on the 2026-11-10 corpus (2026-11-18)

**Regression data, not an independent measurement.** The changes below were designed while
studying this corpus, so these rates are optimistic. A fresh, untouched corpus is required for
the next independent figure (see `BENCHMARK_2026-11-10.md` for the original measurement).

Run: `var/benchmark-20261110/results-dev3/`, freeze `detector-freeze-dev3.json`
(`detector_unchanged: true`, 0 detector crashes), 2 workers, deep analysis on.

## Corpus correction

5 samples tagged "SilentNet"/"Silentnet" on MalwareBazaar are Java JAR files (Fabric mod
classes, no `AndroidManifest.xml`), not Android apps. They are excluded: 124 Android malware,
100 benign.

## Results (threshold ≥ 70)

| | 2026-11-10 | 2026-11-18 (dev) |
|---|---:|---:|
| Malware, signature-independent | 52 / 124 (41.9 %) | **102 / 124 (82.3 %, CI 74.6–88.0 %)** |
| Malware, combined (incl. catalog hash) | 75 / 124 (60.5 %) | 119 / 124 (96.0 %, CI 90.9–98.3 %) |
| False alarms, 100 F-Droid benign | 0 | **0 (CI 0–3.7 %)** |
| Benign at review level (20–69) | 2 | 2 (same apps, same existing rule) |
| Malware not analysable | 50 | 0 |
| Previously detected, now missed | — | 0 |
| Median seconds per APK | 55 | 50 |

## What changed

1. **Tolerant APK reader** (`services/analysis/apk_repair.py`): reads deliberately malformed
   archives the way Android does — false encryption flags, invalid compression methods,
   falsified sizes/CRCs (accepted only when content is self-verifying), corrupt extra fields,
   decoy and traversal entry names (skipped, never extracted), padding entries, and manifests
   padded to hundreds of MB (streamed, junk strings dropped, real XML byte-exact). Static tools
   analyse a private CRC-verified copy; hashing, antivirus and the sandbox use the original.
2. **Malformed-archive evidence** (75 points, strong tampering types only): 0 of 483 local
   benign/control APKs trigger it.
3. **Remote-control capability stack** (`services/analysis/android_capabilities.py`):
   Accessibility service + ≥ 4 of {install, uninstall, device admin, screen capture, lock
   screen, overlay, SMS} = 75; exactly 3 = 50 (review). Validated on 284,749 LAMDA/AndroZoo
   benign apps (2020–2025): 0.015–0.05 % (≥ 4) and 0.07–0.15 % (3) of benign apps match.
   Known legitimate match: KDE Connect (review level only).

Fixed after this run (not reflected above): one SpyNote sample hid a 5 MB padding file under a
fake `resources.arsc/` folder and crashed the strict analyzer; it is now repaired and detected.

## Remaining misses (22)

NGate ×5 (NFC relay; manifest identical to benign card readers — needs runtime evidence),
BankBot ×4 and GodFather ×3 (Accessibility with a small declared stack; target lists are
fetched or encrypted, not embedded), Joker ×2 (runtime-loaded subscription fraud), BtmobRAT and
CECbot at review level (50), SpyNote ×1 (fixed after the run), GhostRAT, IRATA, TrickMo and 2
unattributed samples.

## Runtime investigation of the remaining misses (negative result)

Question: do the missed banking trojans reveal themselves at runtime by opening sensitive
settings (Accessibility, device admin, overlay permission)? The sandbox now records activity
starts requested by the app's own uid (`app_launches`). Run: 22 missed malware + 10 benign
controls chosen for risky capabilities (`var/runtime-investigation-20261118/`).

- No missed malware opened Accessibility, device-admin or overlay settings during the
  ~3-minute observation (Internet blocked); BankBot/GodFather/TrickMo opened nothing.
- A benign app (`dev.cena.whyiamhere`) opened Accessibility settings, and a benign app
  (Dhizuku) requested the same battery-optimisation exemption as two malware samples.
- 4 malware could not run: Joker ×2 are incomplete split-APK uploads
  (`INSTALL_FAILED_MISSING_SPLIT`), one SpyNote breaks Android's own installer
  (`NO_CERTIFICATES`), IRATA has no readable package name.

Decision: no runtime "settings lure" rule — it would raise false alarms and catch nothing.
These families stay dormant without their command server or real user interaction; catching
them needs longer or C2-simulating observation, which is out of scope for this static-first
release. The ML thresholds were also kept: they were fixed in advance by a ≤ 0.5 % benign
false-alarm rule on LAMDA, and lowering them to fit these samples would overfit the test.
