# Android detection scope

The pipeline contains eight stages: identity/metadata, ClamAV, Android structure/code inspection, extracted strings, indicator candidates, YARA, independent behavior correlations, and deterministic scoring. AI and report generation follow automatically.

Android parsing covers bounded manifests, permissions/components, multidex strings and selected code checks, resources, assets and native-library strings. It keeps archive/member/method locations and literal-decoding transformations. Non-namespaced manifest attributes are recovered with an explicit runtime-verification warning. URLs are candidates, not confirmed C2.

Independent checks use 280 pinned Quark rules with the DexTrace backend. Only complete five-stage matches with source methods can enter the documented correlations. SDK-like package names do not exempt code, because malware can impersonate those namespaces. The upstream aggregate “High Risk” label is not used: it produced false positives on a benign control. The scorer considers a receiver/background/network/message/recording control combination and specific sensitive SMS/HTTP/SMS-send flow pairs. Embedded shell download-execute and JavaScript decode/evaluate correlations are checked separately. Isolated permissions and API names do not prove malware. Legitimate administration/messaging applications may still match suspicious combinations.

Two real Dendroid research APKs, including an obfuscated variant, produce **70/100 without antivirus or YARA**, compared with 0 before this change. Their combined static score is 100 because ClamAV separately flags them. This is a small regression result, not a detection-rate benchmark. Hello World remains 0 for independent checks. See the current machine-readable validation artifacts for exact outcomes.

Both malware APKs have installed and launched in real isolated Android VM runs. The protected variant reports a runtime DEX checksum mismatch and service startup failure. The standard sample starts its background service. Captured network requests in these runs are Android background DNS; no C2 connection is confirmed. The ordinary APK contains a decoded endpoint literal; the protected variant's endpoint has not been recovered. Runtime limitations are displayed rather than converted into a clean verdict.

No universal detection, bypass resistance, malicious-percentage calibration, exhaustive Android version/ABI coverage or complete encrypted/native-code analysis is claimed.
