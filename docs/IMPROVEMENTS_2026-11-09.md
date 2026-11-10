# Speed, effectiveness and reliability improvements — 2026-11-09

Every change below was measured before and after on this host (Intel Core 7 240H,
31 GiB RAM, integrated Intel graphics, no discrete GPU). Validation artifacts are in
the ignored `var/validation-20261109/` directory. These are development results on
known samples, not an independent accuracy benchmark; the 90–98% reliability gate in
[ANDROID_ASSURANCE.md](ANDROID_ASSURANCE.md) remains unmet.

## Summary

| # | Change | Measured result |
|---|---|---|
| 1 | Ollama offloads to the integrated GPU (Vulkan) | AI request 148 s → 87 s (−41 %) |
| 2 | Parallel sandbox phases (one hardened container per phase) | Observation 197 s → 100 s, same evidence |
| 3 | Optional early static AI summary | First AI opinion ~7 min → 85–103 s (superseded by #2 in final config) |
| 4 | Runtime-confirmed ransomware behaviour is scored | Fires on 3/3 Simplocker runs (2 variants); 0 of 21 other stored runs |
| 5 | Static ransomware rule reads all screens of an Activity | +1 detection (Simplocker), 0 new benign alerts on 145 APKs |
| + | API 36 sandbox storage-readiness bug fixed (code) | Fresh API 36 guests: old probe 2/3, new probe 3/3 |
| + | Runtime evidence on the Overview; structured Dynamic tab; dark theme | UI only |
| + | iGPU hang under parallel load: bounded AI retry + inference gate | 0 hangs in final run |

## 1. Integrated-GPU inference

`OLLAMA_IGPU_ENABLE=1` (native stack, `.env`) lets Ollama 0.40.5 use the Intel iGPU
through Vulkan; all 37 layers of `qwen3:4b` are offloaded. Same 3.2k-token prompt,
same options as the application (context 8192, temperature 0.1, 300 output tokens),
two runs each after a warm-up load:

| | CPU only | iGPU | Change |
|---|---:|---:|---:|
| Prompt processing | 34.9 tok/s | 81.7 tok/s | 2.3× |
| Generation | 5.5 tok/s | 6.4 tok/s | +16 % |
| Wall time per request | 147.6 s | 86.5 s | −41 % |

Weights and prompts are unchanged; numerical results on GPU can differ slightly from
CPU, so AI prose is still validated by the existing citation checks. The setting is
opt-in in `.env.example` because other machines may have no usable Vulkan device.

## 3. Early static AI summary

With `EARLY_STATIC_AI=true`, the static AI assessment starts as soon as the static
stages finish instead of waiting for the automatic VM run. It is labelled
"Early AI judgment from verified static findings; the isolated VM run is still in
progress". It never cites, or binds to, the unfinished runtime task (previously that
path would have described a running VM as a "coverage failure"). The runtime
assessment and a new report version still follow. Default remains `false`. It is **off in the final configuration**: with the parallel sandbox the VM finishes in about two minutes, and the iGPU inference gate (below) holds AI until then, so an early summary would only duplicate the runtime assessment. It remains useful with sequential sandboxing or CPU inference.

## 4. Runtime-confirmed scoring

`services/analysis/runtime_findings.py` scores one observed behaviour: synthetic user
files destroyed and replaced by derived files (`name.ext` → `name.ext.*`) **with
different content**, affecting ≥ 2 files in ≥ 2 independently cold-booted phases
whose fresh state the sandbox verified. Renames with identical bytes, single phases,
single files, unrelated new files and unverified guest state do not score.

The finding adds 75 points on top of the static score (capped at 100) and is shown
separately ("Static X/100 + 75 runtime-confirmed"). The static score and its
published regression figures are unchanged. It applies to existing stored runs too.

Validation on all 24 stored completed real runs (7 include file fixtures): all 3
Simplocker runs (2 variants) trigger it; the other 21 (probe ×3, Dendroid,
Zazdi, parental-control, Termux, hello-world, API 36 controls, etc.) do not. Termux's run is excluded because its fresh state was not
verified. Benign runtime coverage is small; this is a narrow rule, not a general
behavioural detector.

## 5. Static ransomware rule: all screens of an Activity

The real Simplocker sample `3c079b47…` shows its lock claim ("This device is locked")
on one layout and its payment demand ("settle the fine with … vouchers … unblocked …
300 USD") on a second layout loaded from a click listener. The rule previously read
only the layout loaded in `onCreate`, one layout at a time, and recognised only the
word "pay". It now:

- accepts framework `setContentView` loads on an Activity subclass from any method
  (an app override of `setContentView` still disqualifies),
- evaluates each screen alone first, then the screens of the same Activity combined
  (per locale), recording which layouts contributed,
- recognises `unblock*`, word suffixes (`unlocked`, `decrypted`) and the payment nouns
  `payment | ransom | voucher | the/a/your fine | fine of/is` — bare "fine" does not count.

The background encryption + deletion + enumeration requirement is unchanged.

A/B over the full 145-APK ledger (same parsed call graph, old vs new rule):

| | Old rule | New rule |
|---|---:|---:|
| Benign controls flagged (of 35) | 0 | 0 |
| Malware flagged by this rule (of 110) | 1 | 2 |
| Lost detections | — | 0 |
| Analysis errors | 0 | 0 |

The published totals (92/110 combined, 87/110 signature-independent) do not change,
because the LightGBM model already flagged `3c079b47`. Its detection now also has an
explainable behavioural basis. This sample was used to find the gap, so it is a
regression fix, not evidence of generalisation.

An additional hard negative, Amaze File Manager 3.11.4 from F-Droid (SHA-256
`627b8cd6…97fd`, verified against the F-Droid index; it has a built-in file-encryption
feature), scores 0/100 statically.

## Sandbox bug: API 36 guests always failed fixture setup

Every Android 16 (API 36) sandbox run since the fixture scenarios were introduced on
2026-10-22 failed with `remote couldn't create file: Operation not permitted`. Apps
targeting SDK ≥ 29 are routed to API 36, so modern apps received no dynamic analysis.
The 2026-10-23 storage fix was verified only on API 28.

Reproduced on a clean API 36 guest (no APK installed): `mkdir` in shared storage
succeeds 1.2 s after `boot_completed`, but creating a file is refused until 6.3 s.
The readiness probe only tested `mkdir`. It now creates and removes a real file
(`services/sandbox/scenarios.py`). Running the real `prepare()` against fresh guests:

| Probe | API 36 fresh boots passed | API 28 |
|---|---:|---:|
| Old (mkdir only), host | 2 / 3 — one fails with the production error | — |
| Old (mkdir only), production sandbox history | 0 / 3 | — |
| New (create + remove file), host | 3 / 3 | 1 / 1 |

The race is timing-dependent (the production container has only 2 CPUs, which
likely explains its consistent failure). These are small samples: they confirm the
cause and that the new probe waits for the right condition, not a failure rate.

**Deployment requires root**, because the guest code is baked into the sandbox image:

```sh
sudo docker build -f infra/docker/android.Dockerfile -t aegisre-android-sandbox:local .
```

The broker is unchanged and need not be reinstalled. After rebuilding, re-run an
API 36 app (for example Amaze) to confirm end to end.

## 2. Parallel sandbox phases

The three phases share no guest state, so the broker now starts them as three
identical hardened containers at once (`AEGIS_PHASE=baseline|synthetic-http|instrumented`;
each: one emulator, `--network none`, read-only root, all capabilities dropped,
no-new-privileges, 6 GiB / 2 CPUs, fresh guest). A fourth container without KVM, SDK
or sample mounts merges the phase results (`AEGIS_PHASE=merge`, JSON on stdin) into
the unchanged runtime-record schema. Sequential mode runs the same phase functions in
one container and stays available with `AEGIS_SANDBOX_PARALLEL=0` in the broker
environment. Failure semantics are unchanged: baseline or instrumented failure fails
the job; a failed synthetic-HTTP phase is reported as inconclusive, never clean.

Evidence parity on the same Simplocker APK (API 28):

| | Sequential | Parallel |
|---|---:|---:|
| Observation wall time | 197 s | 100 s |
| Files removed / encrypted copies, every phase | 3 / 3 | 3 / 3 |
| Captured `POST http://185.14.29.9/1/?1` | yes | yes |
| Fresh state verified (3 phases) | yes | yes |
| Coverage warnings | same 3 | same 3 |
| Runtime finding | yes | yes |

Peak memory with three guests: 11.0 GiB guest RSS; host available memory never fell
below 8.6 GiB (31 GiB host). Per-phase network summaries now start after that phase's
install, so later phases' boot traffic is no longer counted (6 vs 8 connections).
Tested with 10 merge-schema tests and 5 broker tests using a fake `docker` binary
(concurrency, hardening flags on every container, failure handling, sequential mode).

Deployment (root): rebuild the sandbox image, then
`sudo cp scripts/sandbox_broker.py /opt/aegis-sandbox/broker.py && sudo systemctl restart aegis-android-sandbox`.

## Integrated-GPU hang under parallel emulators — found and handled

The first parallel run exposed a new failure: while three emulators kept the CPU
saturated, GPU inference on the shared-power iGPU missed i915 fence deadlines; the
kernel logged `GPU HANG … in llama-server`, reset the GPU, and Ollama aborted with
`vk::DeviceLostError`. The runtime AI review failed with truncated output. Between
11:40 and 17:00 (one emulator at a time) there were no hangs. It was not reproduced
deliberately because a GPU reset also affects the desktop on the same iGPU.

Two changes:

- **Bounded retry** (`services/worker/tasks.py`): an automatic assessment that fails
  with a transient model-server error (connection/timeout, HTTP 5xx, truncated JSON,
  unavailable) is requeued up to twice with backoff, keeping its analysis/runtime
  binding; validation failures and cancellations are never retried, and no report is
  generated while a retry is pending. Verified on the real failed Simplocker review,
  which completed on retry.
- **Inference gate** (`AI_DEFER_DURING_SANDBOX=true`): automatic AI waits (15 s steps,
  at most 10 minutes) while any VM job is running, so iGPU inference never overlaps
  the emulator burst. With the gate, the early static AI would only duplicate the
  runtime assessment, so `EARLY_STATIC_AI` is off in this configuration.

## Dark theme

`scripts/build_dark_theme.py` generates `apps/web/app/theme-dark.css` from
`globals.css`: every colour-related declaration is re-emitted under
`:root[data-theme=dark]`, with colours converted by role (surfaces → raised dark
slate keeping hue, text → light, accents and white-on-accent text kept). Re-emitting
unchanged declarations preserves the light cascade order (otherwise generic dark
button styles override `.primary`/`.link`). A test fails if the generated file is
stale. The top bar toggle cycles System → Light → Dark, persists per browser
(guarded storage access) and an inline boot script applies the theme before first
paint. Browser checks: system dark detection, toggle cycle, persistence across
reload, no page errors, no mobile overflow.

## End-to-end timings

Fresh uploads through the API, one after another. "Morning" is the original
configuration (CPU inference, sequential sandbox). Final configuration: iGPU
inference, parallel sandbox, AI gated during VM runs, early AI off.

| APK | Morning | iGPU + early AI (sequential VM) | **Final** | Final verdict |
|---|---:|---:|---:|---|
| Simplocker `3c079b47` (API 28) | 419 s | 332 s | **201 s** (−52 %) | 100, quarantine, runtime finding |
| Probe, harmless control (API 28) | 376 s | 335 s | **297 s** (−21 %) | 35, review, no runtime finding |
| Amaze, benign (API 36) | failed* | 608 s | **344 s** (−43 %) | 0, inconclusive (instrumentation partial) |

Sandbox time alone (static done → VM done): Simplocker 221 → 121 s, probe 202 → 131 s,
Amaze 391 → 173 s. \* Before the storage fix, every API 36 run failed.

During the final run there were no GPU resets; three i915 fence-timeout warnings
occurred once, after Simplocker's sandbox had finished, without escalating. Peak
guest memory was 10.9 GiB, with at least 7.4 GiB of host memory still available. Amaze reported
more runtime warnings in parallel mode (process exited, fatal exception in guest logs,
instrumentation detached) than in its single sequential run (instrumentation detached
only); with one run each this cannot be attributed to parallelism and should be
re-checked on more apps. All warnings are surfaced and keep the verdict inconclusive.

## Checks

334 backend tests (ruff, format, mypy clean), 12 frontend tests, ESLint, TypeScript
and the production build pass.
