# Android implementation

1. Remove desktop ingestion, analyzers, UI views, queues and dependencies.
2. Strengthen APK manifest/DEX/resource/asset and signature-independent flow checks.
3. Install and validate a disposable Android VM sandbox with bounded observations.
4. Connect runtime results to automatic local AI and versioned reports.
5. Verify negative controls, ordinary/obfuscated real malware, browser uploads and downloads on both stacks.

See PROGRESS.md and docs/VALIDATION.md for actual verification and remaining limits.

## Evidence-driven detection follow-up — October 22

The object-flow update adds conservative control-flow joins, exact object setter/getter summaries, notification-to-cloud provenance, concrete Thread/Runnable edges and loaded-layout/file-operation correlation. It recovers the investigated FakeApp and Simplocker misses without identity rules, threshold changes or new model weights. Automatic AI receives the new evidence. See the published flow evaluation for the completed regression and post-freeze check; do not tune the frozen release against that check.

Next capabilities, in order of locally recoverable evidence:

1. Extend the implemented object-flow tracking through StringBuilder, queues and receiver-specific virtual calls into cloud SDK writes or WebView arguments. MobOk exposes the concrete gap: notification records enter a queue, a subclass returns their value, and a WebView bridge calls the base method. Establish the selected receiver and actual submission; never add edges to every subclass. Resolve password-widget semantics and destination identity before calling ordinary form uploads credential theft.
2. Resolve bounded constant decoders and reflective calls. Track remotely supplied values into decryption keys and loaders; preserve an unresolved result when the key or payload is absent.
3. Connect JNI entry points to native behavior and Java callbacks. Inspect opaque assets by content and recover payloads only when their decoding inputs are available; namespace and filename alone must never imply safety or malware.
4. Add reproducible isolated scenarios for notification events, consent dialogs, scheduled callbacks and subscription/WebView interaction. Keep network isolation; substitute only recorded or controlled responses, and identify simulated evidence explicitly.
5. Validate each new capability against capability-matched legitimate apps, then freeze it before new family/time-separated malware checks. Retain all failures and inconclusive results. A result of 40/40 on this development set would still not establish general detection accuracy.

Per-sample code witnesses and missing evidence are recorded in `var/android-flow-20261022/investigation.json` and the published flow-evaluation report. Prior releases and their original scores remain preserved. English/Russian payment text, bounded Java heap tracking and API 28 x86_64 runtime coverage are limited subsets, not complete language, native-code or execution coverage.

## Research-backed next iteration — October 22

This research sequence is partially implemented by the hybrid-analysis iteration below. Items not listed as completed remain proposals; no new detection-rate increase has been established. The published baseline remains 33/40 on the main regression, 84/100 across prior malware, and 8/10 on the separate post-freeze check. The priorities below are engineering judgments based on the local miss investigation and upstream documentation read on October 22, 2026.

### What comparable tools contribute

| Tool / research | Documented capability | Fit for this project |
|---|---|---|
| [FlowDroid](https://github.com/secure-software-engineering/FlowDroid) | Android data-flow analysis with source/sink definitions, StubDroid library summaries and separate analysis/callback/result timeouts | Prototype a second pass for unresolved Java data flows. Configure notification/provider/input sources and cloud/network/WebView sinks; verify required SDK summaries rather than assuming default coverage. |
| [DroidBot](https://github.com/honeynet/droidbot) | GUI-model exploration, scripted input and UI transition graphs | Exercise meaningful screens and reproducible event sequences instead of relying only on Monkey. Compatibility with our guest and accessibility setup needs testing. |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) and [unidbg](https://github.com/zhkl0228/unidbg) | Automated compiled-code analysis; ARM32/ARM64 native-library emulation with JNI support and tracing | Recover Java/native call boundaries and selected decoder outputs. Decompilation or emulation alone does not classify malware; native framework dependencies may require substantial modeling. |
| [Argus-SAF / JN-SAF](https://github.com/arguslab/Argus-SAF) | Android flow analysis, JNI analysis and NativeDroid symbolic analysis | Reference implementation and comparison candidate for cross-language flows. Its documented Java 10 setup requires a compatibility investigation before adoption. |
| [MobSF](https://mobsf.github.io/Mobile-Security-Framework-MobSF/) | Static inspection plus interactive instrumented runtime/network analysis | Useful comparison engine. Many features overlap our existing pipeline; installing it is not evidence of additional detection. Compare actual missed observations. |
| [JEB](https://www.pnfsoftware.com/jeb/android) | Dalvik/native debugging, obfuscated APK decompilation and scripting | Optional commercial analyst reference. No purchase or detection-rate claim is justified by this research alone. |

### 1. Make runtime scenarios reproducible

Start with the concrete Simplocker state issue. Create a pristine guest snapshot before installing the sample, populate only synthetic documents and dummy private data, and give baseline and instrumented runs separate disposable copies of the same starting state. Record fixture hashes, mutations, scenario events, attachment duration and process restarts. Preserve the existing offline scenario. Android snapshots retain application state and user data, so only explicitly prepared pristine snapshots should be reused. [Android snapshot documentation](https://developer.android.com/studio/run/emulator-snapshots).

Add deterministic notification, permission-dialog, boot, foreground/background and UI-navigation scenarios selected from actual manifest/code evidence. DroidBot-style exploration can help reach screens; it cannot supply missing credentials or guarantee payload execution. This directly addresses our empty-storage/one-time-state issue and provides testable scenarios for MobOk, Click and Mapin.

Acceptance: demonstrate fixture mutation or a recorded absence under the specified scenario; prove each phase starts from fresh state; compare observations against the existing Monkey run on the same APKs. A completed job, installed hook or synthetic scenario is never counted as a real-malware detection by itself.

### 2. Add a bounded FlowDroid experiment

Run FlowDroid separately from the fast scanner and normalize its findings into immutable source, sink, call-path and configuration evidence. First investigate MobOk queue/subclass dispatch, the remaining FakeApp StringBuilder variant and provider wrappers in Bahamut/PlainGnome. Include legitimate notification-sync, login/profile and encryption apps with similar capabilities. Track unresolved library summaries and unsupported reflection/native boundaries explicitly.

FlowDroid documents potentially long runtimes and additive stage timeouts. Use a total process deadline and memory cap as well as stage limits; partial output remains partial. The local machine has Java and an Android platform JAR, but a supported pinned tool/runtime/platform combination still needs a smoke test. A source-to-sink path is evidence of a possible data transfer, not by itself evidence of theft or malicious intent. [FlowDroid configuration](https://github.com/secure-software-engineering/FlowDroid#configuring-flowdroid-for-performance).

Acceptance: recover a manually checked missing flow with exact argument provenance, preserve all existing positives and report added benign alerts and abstentions. Validate collection, callback and dispatch semantics on capability tests before treating the real APK result as established. Older independent experiments found failures and false positives in all tested taint analyzers; those historical results motivate testing, not a claim about current versions. [Independent analyzer study](https://resess.github.io/artifacts/ISSTA2018.html).

### 3. Resolve native boundaries and available decoders

For Haken and HiddenAd, index native exports, JNI_OnLoad/RegisterNatives links, Java callers and cross-references to loading, file, network and input-dispatch APIs. Feed bounded native disassembly/decompilation into the same evidence graph. Only emulate selected decoding functions with known inputs inside isolation; preserve input/output hashes and execution traces. Inspect recovered bytes recursively under existing budgets. Haken already contains x86 builds, so ARM support alone does not explain or solve that miss.

Acceptance: establish an actual Java-to-native-to-behavior chain, or recover a payload with reproducible provenance. Native libraries, suspicious strings and successful emulation alone must not add malware points. Consider an additional isolated ARM environment only for demonstrated ABI/behavior coverage gaps.

### 4. Test controlled network responses where evidence exists

An optional internal service-simulation scenario could use [INetSim](https://www.inetsim.org/features.html), which provides DNS, HTTP/HTTPS and other simulated services. Add a dedicated guest-to-simulator network with no internet/LAN route; this requires an explicit containment implementation and tests, not merely enabling guest networking. Log all responses and distinguish simulated traffic from observed real infrastructure. Replay preserved relevant content only when available.

This may expose remote-config branches in Click/Mapin or response handling in FraudBot. Generic HTTP replies cannot reconstruct an unavailable payload, secret key, valid signed configuration or pinned TLS peer. Remote URLs remain indicators until attributable behavior establishes their role.

### 5. Use AI to request evidence and control expensive work

Keep the fast deterministic result available immediately. Let a bounded planner select existing evidence slices, request a defined deeper analysis or choose from predefined isolated scenarios. [AutoDroid](https://github.com/MobileLLM/AutoDroid) demonstrates research on LLM-guided smartphone task automation; it does not establish malware-detection accuracy. APK text and UI content must remain untrusted inputs, and the planner must not gain arbitrary host commands or outbound network access. Machine-checked witnesses determine findings; AI hypotheses retain zero numeric score authority.

Cache deterministic extraction by APK hash, engine/configuration version and relevant platform/model/rule versions. Cache runtime observations only with the complete scenario/environment identity; refresh time-sensitive reputation separately. Run expensive native/data-flow passes when coverage or evidence warrants them, with a sampled deep audit of apparently ordinary APKs so routing does not conceal misses. Keep the final comprehensive AI synthesis after evidence collection to avoid repeatedly generating the same explanation. The last measured CPU AI stage took about 322 seconds; this single run supports prioritizing inference profiling, not a general speed claim.

### Measurement before promotion

Use all 145 existing cases as regression once they inform new development. Add capability-matched benign controls and independently reviewed newer malware, with exact duplicate checks, family/lineage separation and chronological splits. Freeze code, rules, thresholds, routing and scenario definitions before the next untouched evaluation. Report combined and signature-independent recall, false positives, abstentions, failures, median/p95 latency and memory; show each added engine's contribution separately.

[TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) explains how population and time-split bias inflate malware-classifier results. The March 2026 revision of [Beyond the TESSERACT](https://arxiv.org/abs/2506.23814v2) identifies additional dataset-curation factors even after basic space/time constraints. Therefore, repeated improvement on the same 40 APKs must remain a regression result. No numeric gain from the proposed tools is assumed before measurement.


## Implemented hybrid-analysis iteration — October 22

- Separate clean cold boots isolate baseline, instrumented and optional HTTP scenarios. Each reset verifies the target package is absent and all three synthetic fixture hashes match. Software-renderer snapshot corruption was reproduced; repeated snapshot loading is not used. The guest records file mutations and bounded target-widget UI taps. Simplocker removed the original files and created matching `.enc` files in independent runs.
- Pinned FlowDroid 2.15.1 with default StubDroid runs automatically for unresolved sensitive paths and a deterministic audit sample. It retains source/sink/path witnesses, missing summaries and bounded-process failures. The remaining FakeApp variant yields six modeled paths, including notification-to-Firebase; this is not proof of unauthorized transfer.
- Pinned Ghidra 12.1.4 and Java 25 inspect up to two native libraries, exporting JNI decompilation, imports, direct calls and referenced strings. Haken and MobOk produce native evidence. Full JNI taint and decoder emulation remain incomplete.
- Proxy-aware plain HTTP receives fixed synthetic JSON in a separate clean-boot scenario, inside the existing network-none container. CONNECT is rejected; no DNS impersonation, external forwarding or live C2 is added.
- Routing is deterministic and bounded. AI automatically reviews the new immutable evidence with zero numeric score authority. Versioned evidence caching includes the APK, rules, code, tool manifests, platform and budget. Quark/deep/simulator failures preserve independent evidence and explicit warnings.
- Reports show deeper-analysis coverage, modeled paths, native entries and scenario file differences. The previous benchmark remains preserved; selected malware/benign capability checks do not constitute an independent accuracy estimate.

Remaining research: scripted notification/boot/consent scenarios, receiver-specific queue and JNI flow resolution, selected decoder emulation when inputs are available, ARM runtime compatibility, and a recent independently labelled family/time-separated benchmark. No installation of JEB, MobSF, Argus-SAF or unidbg is claimed. Their installation alone would not satisfy these remaining evidence requirements.
