# Earlier Android validation — 2026-10-19

**Superseded for readiness decisions by [Android assurance](ANDROID_ASSURANCE.md) and the broader holdout evaluation.** The results below describe the earlier two-malware-sample regression and must not be generalized to all Android malware.

Current verification separates deterministic tests, real static APK analysis, live provider queries, browser flows and real VM execution.

| Check | Evidence / result |
|---|---|
| Backend tests | 111 passed, covering Android parsing/scoring, namespace impersonation, upload scope, auth/CSRF, migrations, provider/AI/report contracts and runtime gaps |
| Frontend | Four component tests; lint, TypeScript and production build pass |
| Static APK regression | 12 cases pass: source-located URLs, permissions/code, three benign APKs, multidex, encoded assets and malformed DEX |
| Independent controls | Hello World, TestActivity and PoliteDroid score 0; ordinary SDK flow matches alone do not score |
| Real Android malware | Ordinary and protected Dendroid APKs score 70/100 without antivirus/YARA; combined static score 100 |
| Real Android VM | Fresh benign and malware guests installed/launched successfully; processes, logs, services and network attempts captured; guests discarded |
| Modern guest | Android 16/API 36 control APK installed, launched, and observed for 45 seconds with no coverage warnings; isolated container removed afterward |
| Runtime limitation | Protected Dendroid reports DEX checksum mismatch and a service startup failure; no confirmed C2 connection in either run |
| Local AI | Upload and runtime completion trigger real Ollama assessments with cited evidence and automatic report versions |
| Public reputation | Live recent APK hash lookup returns a MalwareBazaar feed match without keys; CIRCL unknown responses and old-sample feed misses remain unknown |
| Restricted container | 280-rule control scan passed with read-only root, no network and dropped capabilities after provisioning Quark's configuration directory |

Native and Compose browser results are recorded in `dendroid-native-validation.json` and `dendroid-compose-validation.json`; these include exact run/report IDs, independent scores, AI state, download paths and browser errors. The final rerun shows all eight stages completed on both deployments; earlier failed iterations are not counted as successful verification. Runtime evidence is frozen in the downloaded report JSON, with coverage warnings and network attribution limits.

Source provenance and raw testing artifacts remain in ignored `var/apk-validation`; user-facing PDFs are saved in Downloads. `var/log/android-final-checks.log` records the full verification command; `var/log/android-final-python-tests.log` records the final 111-test backend rerun after correcting runtime service-failure attribution. No global detection percentage, bypass guarantee or production security certification is claimed.
