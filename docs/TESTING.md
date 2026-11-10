# Android testing

`make verify` runs deterministic backend and frontend checks. Core tests use a fresh SQLite database, inert APK-shaped upload archives and mocked integration responses. They cover scope/CSRF/quota, desktop rejection, APK parsing, indicators, sensitive flow scoring, namespace impersonation, runtime gaps, provider contracts, AI citations, report snapshots and migration roundtrips.

`scripts/android_validation.py` runs the real static APK regression matrix from ignored `var/apk-validation`. `scripts/android_malware_browser.py` performs fresh real malware uploads, waits for automatic AI/report completion and downloads PDFs on native or `--compose`. It never executes APKs itself. Runtime jobs are submitted separately to the isolated VM.

Real research samples and control APKs retain hashes/source provenance under ignored var directories. Test outcomes distinguish control assertions, real static detection and real VM observations. A handful of samples is not a universal detection benchmark.
