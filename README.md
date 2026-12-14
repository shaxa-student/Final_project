<p align="center"><img src="docs/brand/DroidLens-logo-light.png" alt="DroidLens" width="360"></p>

# DroidLens — Android malware analysis

An Android APK workbench with private workspaces, bounded manifest/DEX/resource inspection, independent code-flow checks, a learned Android feature classifier, local antivirus, an isolated Android VM, automatic local AI assessments, and downloadable PDF/HTML/JSON reports.

The current product accepts **Android APKs only**. Desktop analyzers, desktop upload formats, function-decompiler views and the desktop sandbox adapter have been removed. The original master prompt is retained as project history; the user's Android-only direction supersedes its desktop requirements.

## Running here

- Native interface: http://localhost:3000 · API: http://127.0.0.1:8000
- Compose interface: http://localhost:3001 · API: http://127.0.0.1:8001
- Local AI: Ollama, `qwen3:4b`.
- Android dynamic analysis: authenticated host broker, Docker-contained KVM emulator, fresh Android 9/API 28 or Android 16/API 36 x86_64 guest per run, network disabled.

Upload an APK to start static analysis, automatic AI assessment and a formatted report. This installation also automatically queues the isolated Android VM; other installations must explicitly enable `AUTOMATIC_ANDROID_SANDBOX=true` after sandbox setup. **More »** opens permissions, code findings, URLs, behavior rules, runtime observations and evidence. **Dynamic Behavior → Run dynamic analysis** launches the local VM. Completion automatically queues an updated AI assessment and a new report version. Reports preserve earlier snapshots.

**November 9 update:** upload-to-report time roughly halves (Simplocker 419 s → 201 s) through iGPU inference and parallel sandbox phases; reproducible runtime file destruction is scored separately from the static score; the static ransomware rule reads every screen of an Activity (no new benign alerts across 145 APKs); an API 36 sandbox bug that blocked dynamic analysis of modern apps is fixed; and the interface has a dark theme. [Measurements and limits](docs/IMPROVEMENTS_2026-11-09.md). **November 10:** a second ML model trained on 2024 data raises recent-malware detection (10 % → 26 % on late-2024 data) with no lost detections, ARM-only apps now run in the sandbox, and fewer benign apps end up 'inconclusive'. [Details](docs/IMPROVEMENTS_2026-11-10.md).

Risk is a deterministic 0–100 triage scale, not a calibrated probability. Android security weaknesses have a separate review score. Missing/limited checks produce an inconclusive assessment, and a low score never authorizes installation. See [current assurance and measured limitations](docs/ANDROID_ASSURANCE.md). No detector can guarantee that every APK is safe or impossible to bypass.

The learned classifier adds statistical evidence without antivirus or hash inputs. Its packaged historical model improves the small APK regression, but larger and recent-year evaluations still fall below the requested reliability target. [Training, failed experiments, and measured results](docs/ANDROID_LEARNED_DETECTION.md) are published; **90–98% real-world reliability is not validated**.

The October 23 benign-control fixes improve comparable static coverage from **6/35 to 25/35** complete, with **zero high-risk alerts** and all 35 APKs accepted by intake. Production deep analysis still leaves coverage gaps in **26/35**; those results are not relabelled clean. The comparable static count excludes only the additional deep-pass gaps and is not a production safety verdict. The 110-malware scoring regression retains **92/110** detections overall and **87/110** without signatures/reputation, with no prior detections lost. Termux now passes its 108.6 MiB browser upload; the runtime storage-readiness fix verifies all three fresh guest scenarios, followed by automatic AI and PDF generation. [Benign-control evaluation](docs/android-benign-evaluation.html) and [full ledger](docs/android-benign-evaluation.json) preserve the distinctions and remaining limits.

The preserved October 22 object-flow evaluation raised the main development set from **32/40 to 33/40**, and from **31/40 to 32/40** with signatures/reputation excluded. Across all 100 previously tested malware APKs, detections rose from **82 to 84** combined and **77 to 79** independently. The two recovered cases were FakeApp and Simplocker. The earlier 30 remained **29/30** combined and **25/30** independent; the previous 20 improved to **13/20** in both modes, and the previous ten remained **9/10**. A further ten APKs selected after freezing those changes scored **8/10** in both modes. Known exact training/prior hashes were excluded from that check; family overlap, older research sampling and unverified labels remain. That release had zero high-risk alerts among 35 benign controls but 29 inconclusive results, including oversized Termux rejection. No prior positives were lost. [Flow evaluation and all 145 cases](docs/android-flow-evaluation.html), [135-case regression ledger](docs/android-flow-regression.json), [additional ten-sample check](docs/android-flow-fresh10.json), and [miss investigation](docs/android-flow-investigation.json) preserve the evidence. The [previous deeper release](docs/android-deep-evaluation.html) and [original 24/40 baseline](docs/android-maleval-fresh.json) remain unchanged.

The interface now uses a responsive white/slate/blue workspace, local Manrope typography, animated upload/status visuals and compact assessments with expandable detail. APK uploads through the Next proxy support the same 128 MiB bound as the API and sandbox broker. Static archive inspection has a separate 256 MiB expanded-data limit; member, entry-count, compression-ratio and CRC safeguards still apply. Both deployed interfaces pass browser checks at widths from 320 to 1440 pixels, keyboard navigation and PDF download.

The [documented Zazdi miss and fix](docs/ANDROID_REAL_MALWARE_BENCHMARK.md) preserves the original 0/100 failure. The same real APK now scores 75/100 from linked static behavior, with quarantine, 90 seconds of API observation and a downloaded final report in 9 min 33 sec under CPU load. Runtime coverage remains partial; this regression does not establish population-wide reliability.

The automatic AI also reads bounded Android disassembly and runtime API observations. It presents cited hypotheses, legitimate alternatives and verification steps in the overview and reports. Ordinary API references remain informational; stronger unresolved execution patterns can require review. [AI reverse-engineering behavior, validation and limits](docs/ANDROID_AI_REVERSE.md) distinguish these fallible hypotheses from confirmed detections.

An actual CPU LoRA fine-tuning pilot is complete. It lowered target-text loss but did not improve the 12 excerpt checks and regressed on a longer SMS-related case, so the trained weights remain experimental and the application keeps its original model. [Training data, reproducible scripts and measured results](docs/ANDROID_LLM_FINETUNING.md) document the failed promotion.

## Checks and setup

```sh
make doctor
make local-up
make verify
```

[Installation](docs/INSTALL.md) · [Android sandbox](docs/ANDROID_SANDBOX.md) · [Detection and limits](docs/DETECTION_UPDATE.md) · [Validation](docs/VALIDATION.md) · [Security](docs/SECURITY.md) · [Rule provenance](docs/RULES.md) · [Reputation](docs/THREAT_INTEL.md) · [Backup](docs/BACKUP_RESTORE.md)

No shared default password is installed. Create a private account or use `make local-bootstrap-admin`. Credentials remain in environment secrets or ignored private files.


The hybrid-analysis iteration adds separate clean-boot runtime scenarios with synthetic file hashes, bounded UI exploration, offline HTTP responses, and automatic FlowDroid/Ghidra follow-up for selected APKs. New evidence reaches the local AI and PDF/JSON reports. These tools improve inspection coverage; they do not establish a higher detection percentage. [Implemented scope and remaining work](IMPLEMENTATION_PLAN.md#implemented-hybrid-analysis-iteration--october-22) · [Setup and limits](docs/ANDROID_SANDBOX.md#reproducible-scenarios-and-deeper-static-follow-up).

[Hybrid capability validation](docs/android-hybrid-validation.json) records the final 275-test release, recovered review paths, clean-boot runtime evidence and unchanged accuracy-claim limits.
