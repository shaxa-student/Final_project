# Android runtime analysis

The sandbox has Android 9/API 28 and Android 16/API 36 x86_64 AOSP guest profiles. It selects API 36 for apps targeting or requiring API 29 or newer, otherwise API 28. Each run starts a fresh guest. APKs execute inside the guest, never as host programs. The emulator runs as UID 10001 in a disposable container with `--network none`, read-only root, all capabilities dropped, no-new-privileges, 5 GiB memory (AEGIS_SANDBOX_MEMORY), two CPU cores and a 512-task process/thread limit, and only `/dev/kvm` plus read-only SDK/input mounts. Guest userdata and captures live in disposable tmpfs.

A root-owned broker at `/opt/aegis-sandbox/broker.py` accepts authenticated APK jobs on Docker's private bridge, port 8092. It exposes fixed submit/status operations, not arbitrary commands or host paths. API/worker containers do not receive the Docker socket. `/etc/aegis-sandbox/token` is private; matching app credentials are in `.env`. The systemd service is `aegis-android-sandbox`. Jobs are serialized and bounded; broker restart discards outstanding guests. Repeated submission of one UUID reuses the same job.

Health becomes available only after a successful real validation run. Installation checks alone are not considered runtime validation.

## Installation

```sh
.venv/bin/python scripts/install_android_tools.py
sudo docker build -f infra/docker/backend.Dockerfile -t aegisre-api:android .   # base of the sandbox image: keep this tag
sudo docker build -f infra/docker/android.Dockerfile -t aegisre-android-sandbox:local .
sudo /usr/bin/python3 scripts/install_android_sandbox.py
```

The tool installer verifies pinned official Android archive hashes and the pinned Quark rule archive before extraction. SDK packages retain their license/NOTICE files. An initial benign APK run through `LocalSandbox.submit(path, uuid)` validates the broker; the installed machine has passed this check. Restart app services after installing credentials. Check the service with `systemctl status aegis-android-sandbox` and the authenticated app connector endpoint.

## Observations and limits

The runner installs the package, launches its main activity, exercises the UI and observes a 45-second baseline. It cold boots a separate fresh guest, reinstalls the APK, and starts the primary process under pinned Frida 17.24.3 instrumentation for a 90-second follow-up, with another bounded UI exercise. The actual duration of each phase is recorded. Selected Java Cipher byte-array decryptions, in-memory DEX loaders, URLs, process execution and debugger checks are observed. Selected sleeps/handler/timer delays over five seconds are shortened to two seconds, at most 20 times. These interventions are recorded, not hidden. The guest SELinux policy becomes permissive only during instrumentation; host container restrictions remain active. It records package-specific processes, services/permission state, selected logcat events, attempted DNS/IP traffic and capture hashes. The app creates a new AI summary and versioned report afterward. Captured destinations can include Android background services; they are not automatically attributed C2.

Service startup failures, runtime DEX checksum errors, launcher failures and missing processes are surfaced as coverage warnings. Runtime compatibility is limited to these x86_64 profiles; API requirements beyond 36, ARM-only native code, emulator detection, UI/login requirements, unhandled timers and custom/native encryption can still prevent meaningful execution. There is no live internet, interactive C2, real SIM data, complete Java/native API coverage or full taint analysis. A completed observation does not mean every payload ran.

This is a hardened development sandbox, not proof against emulator/kernel vulnerabilities. The broker stores job metadata under `/var/lib/aegis-sandbox`; APK copies are deleted when jobs finish. No sample bytes go to reputation providers.

## Instrumentation verification

The tool installer also downloads the pinned official Frida server and verifies its archive SHA-256. `infra/instrumentation/package-lock.json` pins the Java bridge/bundler. The observer is uploaded in bounded chunks, and captured buffers have transfer, count and byte limits. Any hook failure, premature target detach, truncated capture or unfinished transfer is reported as limited coverage.

`fixtures/android-probe` is a self-authored harmless control: it waits 120 seconds, decrypts an embedded DEX, loads it in memory, and constructs a `.invalid` URL without connecting. `scripts/build_android_probe.py` rebuilds it using locally installed Android build tools. This control verifies capture mechanics; it is not a malware detection benchmark.

After validation, set `AUTOMATIC_ANDROID_SANDBOX=true` and restart API/workers. Every new completed APK analysis then queues one runtime job automatically; retries use the same task identity. Both successful and failed runtime attempts trigger a new automatic AI summary and report. A failed attempt must never reuse an older successful execution as its own evidence.

Frida transport and RPC operations have 30-second cancellation deadlines (ten seconds for detach/cleanup). A blocked instrumentation operation produces a coverage failure while preserving the already captured baseline; the broker still enforces the outer 900-second guest limit. The cancellation path is tested against a real pending Frida operation.


## Reproducible scenarios and deeper static follow-up

Each phase cold boots from the read-only system image, removes the preceding disposable AVD, verifies that the target package is absent, and seeds the same three harmless synthetic files. This avoids the graphics-state corruption reproduced on the second software-renderer snapshot load. File lists and SHA-256 values before/after each phase are preserved. A bounded UIAutomator explorer taps at most four enabled target-package widgets; it does not supply credentials or accept system consent. These are controlled scenarios, not exhaustive interaction coverage.

Apps declaring INTERNET receive a separate clean-boot scenario with a loopback HTTP responder reached through the guest proxy. It returns only fixed empty JSON and never forwards requests. HTTPS CONNECT is rejected. Requests, response provenance and file differences remain separate from baseline observations. Ordinary network failure, certificate pinning, missing server payloads and apps ignoring the proxy remain limitations. `fixtures/android-network-probe` verifies this transport with a reserved `.invalid` hostname; it is not a malware sample.

Install the optional static engines with `.venv/bin/python -m scripts.setup_android_deep`. The helper verifies pinned upstream hashes and preserves Ghidra executable permissions. Host execution needs Java 25 and `var/tools/android-build/android-36/android.jar`; backend containers include Java 25 and mount tools read-only. Set `ANDROID_DEEP_ENABLED=true` and restart API/workers. FlowDroid uses a 120-second outer limit plus CPU, memory and stage budgets; native inspection uses at most two 60-second subprocesses. Partial or missing results remain inconclusive. Completed reusable artifacts are cached by APK/configuration/code/tool fingerprints; timeout results are not cached as successful analysis. The planner does not confer a malware score.

The current execution order is baseline → optional synthetic HTTP → instrumented follow-up, with separate PCAP hashes and verified fixture hashes. Fresh OS-generated identifiers can differ between boots. Clean boots add startup time; bounded observations still do not establish complete payload execution. The failed snapshot experiments and emulator diagnostics remain in `var/android-hybrid-20261022/`. Android documents snapshot limitations with software rendering: [snapshot requirements](https://developer.android.com/studio/run/emulator-snapshots).
