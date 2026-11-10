# Android assurance and release evidence — updated 2026-10-23

## Decision

This project is an analysis and quarantine aid. It has not demonstrated 90–98% detection and must not be the sole basis for allowing an untrusted APK onto a personal or production device. No detection does not establish safety. This is a measured limitation, not a claim that adding more tools makes the project trustworthy by itself.

## October 23 benign-control fixes

All 35 selected controls are now accepted by intake and produce zero high-risk alerts. Comparable static coverage improves from **6/35 to 25/35** complete: resource-backed manifest booleans resolve only when every packaged configuration agrees, larger initializers retain bounded field-write records, and exact reverse reachability removes unrelated branches and roots before applying traversal limits. No package, hash or family allowlist was added.

The comparable count is an explicitly labelled projection excluding the newly enabled deep-pass gaps. With production deep analysis included, **9/35** have no reported static/deep coverage gaps; **26/35** still have gaps. Missing source/sink roots, unsupported models, unresolved loading/native code and actual resource/time limits remain visible. An empty missing-summary XML file no longer creates a false library-model warning. Neither count measures runtime coverage or certifies safety. F-Droid retains its 35/100 review score, below the unchanged 70/100 high-risk threshold.

The 108.6 MiB Termux APK now passes a real browser upload and all eight static stages. Upload/API/broker limits are aligned at 128 MiB, with a separate 256 MiB expanded-data budget and existing entry/member/ratio/CRC safeguards. Its initial full workflow exposed a fresh-guest storage-mount race, which is preserved in the original report. A bounded writable-storage check fixes fixture setup; the retry verifies fresh state in baseline, synthetic HTTP and instrumented phases with no runtime coverage warnings. Native/size/static gaps still make the overall Termux verdict inconclusive. The new automatic AI assessment is bound to that retry, and the downloaded PDF retains prior runtime history separately from the current assessment.

The full 110-malware scoring regression retains **92/110 (83.6%)** combined detections and **87/110 (79.1%)** with signatures/reputation excluded, with no prior detections lost. Deep analysis was disabled for that scoring-preservation batch; its score effect remains zero. These figures do not measure AI or runtime accuracy. Median per-APK time was 29.9 seconds for benign static/deep checks and 34.9 seconds for the malware scoring batch under concurrent CPU load. Termux's upload-to-PDF run took 703.9 seconds; its repaired runtime-to-AI/PDF retry took 499.0 seconds, excluding earlier static analysis.

Validation passes 289 backend and six frontend tests, lint, typing and production build. Both deployments are updated, with backend/guest source hashes and readiness verified. The [complete regression ledger](android-benign-evaluation.json) and [readable evaluation](android-benign-evaluation.html) retain all failures, scoped completeness counts and timing caveats. These reused APKs are regression data, not an independent validation of 90–98% reliability.

## October 22 hybrid capability update

Separate fresh guest boots and synthetic fixtures now expose Simplocker file replacement in separate baseline and instrumented runs, with before/after hashes. FlowDroid recovers six modeled paths in the remaining FakeApp variant; Ghidra exports bounded JNI evidence for Haken and MobOk. These results are capability validation on known samples, not newly established detections. Native strings, static paths and synthetic responses do not independently prove malicious intent or actual C2. The prior detection-rate table below remains the last full frozen evaluation.

Automatic AI and reports include the new evidence and limitations. Ordinary Notes, Voice Recorder and KDE Connect controls also select deeper analysis; timeout/no-result outcomes remain inconclusive. Full JNI taint, ARM runtime coverage, remote payloads/keys and complete UI/event exploration remain unsupported. Backend verification passes 275 tests. The final clean-boot Simplocker run records three original-file removals and three `.enc` creations in all three phases, with verified reset state and no coverage warnings. Runtime-to-AI/report completion takes 400.4 seconds; the 15-page PDF sample hash and scenario evidence are verified. The harmless HTTP fixture receives synthetic 200 responses while its files remain unchanged. [Exact hybrid validation](android-hybrid-validation.json) retains selected checks, timings, deployment hashes and failed snapshot experiments. See [implemented scope](../IMPLEMENTATION_PLAN.md#implemented-hybrid-analysis-iteration--october-22).

## October 22 object-flow update

| Evaluation | All detection layers | Signatures/reputation excluded |
|---|---:|---:|
| Main 40 — development regression | 33/40 (previously 32) | 32/40 (previously 31) |
| Earlier 30 — regression | 29/30 | 25/30 |
| Previous 20 — regression | 13/20 (previously 12) | 13/20 (previously 12) |
| Previous ten — now regression | 9/10 | 9/10 |
| All prior 100 malware APKs | 84/100 (previously 82) | 79/100 (previously 77) |
| Ten additional APKs selected after freeze | 8/10 | 8/10 |

No prior positive was lost. All 35 benign controls remain below the high-risk threshold, but 29 are inconclusive, including oversized Termux rejection. The complete ledger retains all 145 cases. The additional ten excluded known exact training/prior hashes and were not used to change this frozen detector; family overlap, historical sampling and unverified labels prevent a deployment-accuracy claim. Seven main-set misses remain. Static scores do not measure runtime or AI accuracy.

Two investigated misses now produce independent high-risk evidence. FakeApp notification values pass through exact object setters and serializable getters into cloud writes, alongside notification suppression and separate form-data uploads. Simplocker loads payment-to-unlock text and starts background paths reaching shared-storage enumeration, encryption-mode file writes and deletion. These are bounded static correlations, not proof of execution, consent, destination identity or identical file arguments. No sample hash, family name, package or domain was added as a rule; model weights, signatures and the 70/100 threshold remain unchanged.

The new checks reject overwritten or branch-disagreeing object values, unknown object mutations, wrong receivers, private getters, unstarted Threads, unloaded ransom text, decryption-only operations and ordinary payment pages. Backend validation passes 260 tests plus lint and typing. General queue, StringBuilder, virtual-dispatch, native/JNI and remote-input provenance remain incomplete.

A fresh Simplocker browser upload reaches 75/100 in 25.3 seconds and downloads the automatic VM/CPU-AI/PDF result in 9 minutes under concurrent benchmark load. The VM installed and launched the APK, but recorded no encryption events. AI cited the new finding and withheld confirmation of actual encryption; its hypotheses do not change the score. The ten-page PDF preserves the original hash and evidence limitations, and runtime-to-AI binding was verified.

The runtime audit found a possible state-dependent blind spot: the sample sets an encryption-done preference after iterating eligible files, even if that list is empty. That earlier instrumented follow-up reused baseline guest state; the hybrid iteration now cold boots a verified fresh guest. Neither an empty target list nor this preference was verified as the cause in this run. Future scenarios should seed harmless documents and use separate fresh state for baseline and instrumented execution. A completed runtime job does not mean every payload ran.

The [flow evaluation](android-flow-evaluation.html), [regression ledger](android-flow-regression.json), [additional ten-sample check](android-flow-fresh10.json), [frozen detector](android-flow-detector-freeze.json), [miss investigation](android-flow-investigation.json) and [release validation](android-flow-release-validation.json) retain the new evidence and all failures. Earlier measurements below remain historical records.

## October 21 deeper-analysis evaluation — preserved

| Evaluation | All detection layers | Signatures/reputation excluded |
|---|---:|---:|
| Original 40-APK baseline, preserved | 24/40 | 23/40 |
| Previous recall update, preserved | 30/40 | 29/40 |
| Deeper update on those 40 — regression | 32/40 | 31/40 |
| Earlier 30 — regression | 29/30 | 25/30 |
| Previous 20-sample check — now regression | 12/20 | 12/20 |
| Ten previously untested APKs — post-freeze check | 9/10 | 9/10 |

The full regression includes all 90 previously tested malware APKs and 35 benign controls. No prior positive was lost. The benign controls produce 0 high-risk alerts, but 29 results are inconclusive, including oversized Termux rejection. The new unresolved-loader warning makes coverage limitations more explicit; a zero score is not a verified clean result. Some benign controls overlap available training records. Zero alerts does not establish specificity.

General analysis changes resolve single-writer provider URI fields, correlate scheduled AsyncTask lifecycle fields, connect a loaded extortion page to its native personal-data bridge, and recognize DEX bytes under misleading filenames. New behavior evidence reaches automatic AI review. No family, sample hash, package or domain was added as a detection rule. Learned weights, signatures and the ≥70 threshold are unchanged. Unresolved loading/reflection adds coverage warnings without malware points.

The 125 previous cases are development regression data. The ten additional APKs were selected only after freezing the detector, excluding known exact LAMDA training/prior hashes, with a deterministic first-SHA-per-family selection and seeded family ordering. The detector was not modified after observing their results. These older research samples are not family/lineage-separated, independently relabelled or representative of deployment. Static-only detection rates cannot establish 90–98% reliability or bypass resistance.

[Deep evaluation and all 135 cases](android-deep-evaluation.html), [regression ledger](android-deep-regression.json), [new ten-sample check](android-deep-fresh10.json), [frozen detector](android-deep-detector-freeze.json), [per-miss investigation](android-deep-miss-investigation.json), and [release validation](android-deep-release-validation.json) preserve the evidence. The [previous release](android-recall-evaluation.html), [original evaluation](android-detection-evaluation.html), and [24/40 baseline](android-maleval-fresh.json) remain unchanged. APK bytes remain in private ignored quarantine.

The fresh LeakerLocker browser upload scores 100/100, completes static analysis in 45 seconds, and downloads its automatic AI/report result in 4 min 20 sec. Android rejects installation because the research APK declares a missing v2 signature (`INSTALL_PARSE_FAILED_NO_CERTIFICATES`). The AI and 13-page PDF preserve that failure; this is not runtime malware observation. AI reviews the extortion finding but overstates some private-data categories in its hypothesis. The deterministic evidence establishes image-provider access, not every threatened category; AI prose remains unverified and cannot change the score.

Eight target misses remained in that release. The audit identified cloud/object data flow, native/JNI paths, opaque loaders, remote configuration and delayed/WebView interactions as specific missing capabilities. Where remote content or decryption values are absent, the APK alone cannot establish the executed payload. These unresolved cases must not be turned into detections by assigning labels or lowering thresholds.

## Changes

- Failed, missing or limited checks produce explicit coverage gaps. A low score with a gap becomes inconclusive. No assessment returns `safe_to_install=true`.
- The UI and reports show a triage score out of 100, not a probability of malware. Security weaknesses remain separate from malware evidence.
- Method-level decryption/loading, delay and emulator/debugger checks expose concealment concerns. APKiD fingerprints known packers and anti-analysis mechanisms. Encryption, ordinary timers and packing alone do not prove malware.
- A normal Android execution is followed by bounded Java instrumentation, plaintext/DEX capture and selected delay acceleration. Network isolation remains enforced. Unhandled native code, child processes, login/server triggers, emulator-aware paths and other unexecuted behavior remain unresolved.
- Automatic runtime jobs and automatic local AI summaries follow uploads. Runtime failures also produce a fresh AI assessment and report. The LLM selects and ranks validated observations; it cannot invent scores, suppress mandatory high-priority evidence or certify safety.
- A separate local public Android hash catalog supplements antivirus/signatures. Its exact matches are excluded from independent detection metrics.
- ClamAV archive-entry limits now match the APK intake limit; Quark diagnostic stdout is kept out of the structured result channel.

## Evaluation rules

[`android-holdout-evaluation.json`](android-holdout-evaluation.json) records the earlier static evaluation, including failures and abstentions. The earlier [`android-holdout-static-baseline.json`](android-holdout-static-baseline.json) is retained as iteration history. One research repository file named APK was actually a desktop executable; the corrected evaluation rejects it before Android analysis and excludes it from Android detection denominators.

The convenience corpus contains 11 valid historical malware-labelled APKs from distinct repository families and five current open-source benign APKs. Repository malware labels are provisional, not independently confirmed consensus labels. The corpus is too small and too old on the malware side to establish deployment accuracy. It is now a regression corpus, not an untouched future test set. Do not add sample-specific rules and present the result as generalization.

Both combined and signature-independent results are published. Coverage-limited negatives count as abstentions rather than successful clean detections. Wilson 95% confidence intervals are included. The release gate requires at least 100 independently labelled samples in each class, at least ten malware families, a representative recent corpus, and lower 95% confidence bounds of at least 90% for sensitivity and specificity including abstentions. Passing even that gate would establish performance only for the evaluated population, not impossible bypass resistance.

The harmless encrypted-delay probe tests whether a particular runtime observation mechanism works. It does not count as a malware true positive. The original Dendroid examples are regression checks, not evidence of 90–98% detection.

## Measured results

The earlier static pipeline flagged 5/11 malware-labelled APKs, with 0/11 signature-independent detections. The additional learned classifier improves this regression to 10/11 combined and 7/11 signature-independent detections. None of the five benign controls crossed the high-risk threshold, but limited coverage means this is not five verified clean outcomes. The much larger research evaluations still fall short of the reliability target; see [the complete model results and limitations](ANDROID_LEARNED_DETECTION.md). These figures are not estimates of accuracy for all Android APKs.

The harmless encrypted-delay probe completed its instrumentation pass on both API 28 and API 36, recovering the hidden `.invalid` URL and the loaded DEX, with the 120-second sleep shortened and recorded as a two-second intervention. This demonstrates those specific observation hooks, not general bypass resistance.

The earlier sandbox release passed 130 backend tests, four frontend tests, Python/frontend lint and typing, and the production build. Native and Compose browser workflows passed automatic runtime → local AI → PDF download, including mobile overflow checks. A non-installable control produced a new inconclusive AI/report with the actual runtime failure. Learned-classifier verification is recorded separately in `ANDROID_LEARNED_DETECTION.md`.

The standard Dendroid regression exposed a hanging observer detach; the final bounded rerun preserved observations and reported the cleanup timeout. Protected Dendroid captured decrypted buffers but still reported service startup and DEX-checksum failures. Neither run establishes complete payload execution or confirmed C2.

## Evidence and remaining work

The current machine-readable runtime/deployment summary is `android-assurance-validation.json`; downloaded reports contain exact evidence and coverage warnings. Full checks are logged in ignored `var/log/android-assurance-final-checks.log`. APK bytes remain in ignored private validation/quarantine directories.

A credible accuracy claim still needs a separately acquired and independently labelled recent corpus, family/time-separated testing, documented false-positive and abstention rates, ARM-compatible runtime coverage, and independent security review of the application and sandbox. Neither this implementation nor an LLM removes those requirements.

## Primary references

- [Frida Android setup](https://frida.re/docs/android/) and [Java/API bridge documentation](https://frida.re/docs/javascript-api/)
- [Android Monkey UI exercise](https://developer.android.com/studio/test/other-testing-tools/monkey)
- [APKiD upstream](https://github.com/rednaga/APKiD)
- [MalwareBazaar public service](https://bazaar.abuse.ch/faq/)
- [TESSERACT: spatial and temporal bias in malware evaluation](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury)
