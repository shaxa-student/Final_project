# Independent benchmark — recent unseen malware and benign apps (2026-11-10)

First evaluation of the project on samples it had never seen, measured once with a frozen
detector (commit `43c0544` state; `detector_unchanged: true` verified before and after).
Raw results: `var/benchmark-20261110/results-run2/` (ignored; APKs stay in quarantine).

## Corpus

- **129 malware APKs** from MalwareBazaar, first seen 2025-01-16 … 2026-11-10: 26 named
  families (≤ 5 each: SpyNote, Hook, Coper, TrickMo, Crocodilus, Herodotus, Antidot,
  BtmobRAT, Copybara, NGate, IRATA, Joker, BankBot, AhMyth, Mirai, SilentNet, …) plus 30
  unattributed samples. Selection rules were fixed before analysis (see
  `scripts/acquire_android_benchmark_2026.py`); the first listing pass yielded only 25
  samples, so family-diverse signature queries were added before any sample was analysed.
- **100 benign APKs** from F-Droid (versions added 2025–2026, 1–60 MB), SHA-256 verified
  against the F-Droid index.
- Exclusions: every SHA-256 in prior project records (1,454) and the LAMDA
  training/evaluation tables (1,008,381). Labels are not independently re-verified.

## Results (threshold ≥ 70)

| | Combined | Signature-independent |
|---|---:|---:|
| Malware detected (of 115 analysable) | 75 (65.2 %, CI 56.1–73.3 %) | **52 (45.2 %, CI 36.4–54.3 %)** |
| Malware detected (of all 129, unanalysable = missed) | 75 (58.1 %) | **52 (40.3 %)** |
| False alarms on 100 benign | **0** | **0** |
| Benign with a complete, gap-free result | 0 / 100 | 0 / 100 |

Median 55 s per APK (2 workers, deep analysis enabled); 2 h 8 min total.

### How to read these numbers

- **The combined rate is inflated.** 59 of the 75 combined detections include a hash match
  in the local public catalog, which is built from MalwareBazaar — the same source as the
  malware. Brand-new malware would not be in that catalog. The **signature-independent
  45 %** (40 % counting unanalysable samples as misses) is the honest measure of the
  project's own detection on recent, unseen malware.
- **No benign app was flagged** (highest benign score 30; two scored ≥ 20 = "review").
- **"0 / 100 complete" is mainly environmental:** 98 benign results carry "antivirus
  signatures stale" (the host's `clamav-freshclam` service is stopped) and 97 carry
  "reputation catalog unavailable" (the MalwareBazaar full-export URL returns HTTP 410).
  Real coverage limits remain as well (native code not decompiled in 69, native budget
  reached in 31, FlowDroid without structured result in 17).

### Where detections came from (malware, analysable samples)

| Contribution | Samples |
|---|---:|
| Public catalog hash match | 59 |
| Learned model (2023 + 2024 models) | 51 |
| Independent static correlation | 6 |
| Antivirus signature | 5 |

### Biggest weakness: malformed APK archives

**50 of 129 malware (39 %)** were wholly or partly unanalysable because of ZIP
manipulation that Android tolerates but strict parsers reject: corrupt extra fields
(9 detector crashes), fake encryption flags (`Heuristics.Encrypted.Zip`, 20), fake
expansion sizes (36 rejected at intake). Families SilentNet, Copybara and Herodotus were
0/5 for this reason alone. Benign apps essentially never do this. A tolerant parser — and
treating deliberate malformation as evidence — is the highest-value next improvement.

## Status

Target of 90 % not met. Any change made using these outcomes turns this corpus into
regression data; a further fresh corpus is needed for the next independent measurement.
