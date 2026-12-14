# Third-party notices

DroidLens application code uses the root MIT license. Cantarell Variable is under the SIL Open Font License 1.1; the font license is in `apps/web/app/fonts/`.

Android parsing uses Androguard 4.1.4 (Apache-2.0). Quark Engine 26.10.1 is GPL-3.0 and retains its package license; DexTrace and all transitive dependencies retain the licenses included in their distributions. Quark rules are downloaded separately at the revision recorded in `var/tools/quark-rules/provenance.json`, with upstream author attribution. Distribution must respect the dependency licenses.

The Android SDK, emulator and AOSP system image retain the upstream licenses and NOTICE files included in `var/tools/android-sdk/`. Downloads are verified against official repository checksums. Ollama and the installed model retain their upstream licenses.

`tldextract` uses BSD-3-Clause and bundled Public Suffix List data (MPL-2.0). Resolved dependency versions are in `uv.lock`. Downloaded research APKs remain in ignored quarantine/validation directories with provenance; they are not redistributed as application code. `fixtures/ingestion.apk` is a self-authored inert archive for intake tests, not an installable application.

Two unmodified historical Android YARA files from Yara-Rules/rules are distributed under GPL-2.0, with author headers and `rules/yara/community/LICENSE`. Exact source revision and digests are in the adjacent manifest. These signatures are supplemental and do not represent a current threat feed.

APKiD 3.1.0 and its rule database retain upstream GPL-3.0/commercial licensing terms; review the installed distribution before redistribution or commercial deployment. yara-python-dex uses Apache-2.0. Frida 17.24.3 uses the wxWindows Library Licence 3.1; frida-java-bridge, Buffer and esbuild retain their package licenses. The public MalwareBazaar catalog is imported separately as hash metadata, with source URL, export digest and import time recorded; no APK payloads are included in that catalog.

The learned Android classifier uses LightGBM 4.7.0 (MIT). Its text weights were trained locally on IQSeC-Lab's LAMDA feature dataset, whose dataset card declares MIT licensing, at revision `ad9614bdd5556767f97ced2fce797c2f06408ebf`. The feature vocabulary and factual PScout API-to-permission mapping are attributed to the LAMDA authors and the PScout project. Source links, hashes, extraction compatibility, and evaluation limitations are recorded in `docs/ANDROID_LEARNED_DETECTION.md` and `rules/android-model/manifest.json`. Research APK payloads and the training tables are not included in the application distribution.

FlowDroid 2.15.1 and its bundled dependencies are optional separately downloaded artifacts; retain the upstream license files embedded in the JAR. Ghidra 12.1.4 retains its Apache-2.0 license and bundled dependency notices. The backend includes Eclipse Temurin Java 25 with its original license/legal files. Download URLs and SHA-256 pins are in `scripts/setup_android_deep.py`; extracted tool licenses remain under ignored `var/tools`, not application-owned code.
