# Automatic AI reverse-engineering review

The automatic local Ollama pass now receives Android code evidence, rather than only choosing prewritten observations. This is retrieval, prompt and validation tuning of the installed `qwen3:4b` model, not training new model weights.

The static extractor retains up to 40 prioritized Dalvik method excerpts. Each records the DEX member, full method signature, byte offsets, API groups, instruction count and omitted instructions. Selection covers all namespaces: an SDK-looking package name does not exempt code. The AI context selects up to eight methods with API-group diversity, within a 10,000-character evidence budget. Where available, a URL reference from a reviewed method and up to three captured-buffer records (hashes, type and recovered URLs) and four distinct runtime API event kinds are included. Raw payload bytes are not sent to the model. Existing records without disassembly use their stored method-level API references; reanalysis is needed to obtain new excerpts.

The server derives eligible review topics from the code, then the model reads the excerpts and chooses up to three hypotheses about encrypted/dynamic payloads, delayed sensitive behavior, analysis evasion, command execution, sensitive access plus networking, accessibility control, SMS sending, or captured runtime content. These topics are possibilities, not automatic detections. Each selected hypothesis includes:

- Source evidence IDs and the exact structured excerpts supplied to the model.
- A short explanation of the possible behavior.
- A possible legitimate explanation.
- A concrete verification step.

This runs automatically after static analysis and again after the sandbox completes or fails. The overview and PDF/HTML/JSON reports show the review, with details expandable in the overview.

## Validation boundaries

The server checks IDs, response shape, text budgets and the minimum evidence needed for each hypothesis category. Encrypted-execution and delayed-execution categories require the relevant API groups in one method. Permissions or URL strings cannot substitute for code. A sensitive-access/networking hypothesis does not establish a data-flow connection.

Accepted hypotheses can raise the decision to **analyst review required** only for unresolved payload/loading behavior, delayed sensitive execution, or sensitive-access/network and command/network combinations in one method. Ordinary accessibility, SMS, debugger or command API references, and sensitive access/networking in separate methods, remain informational. They add **zero numeric risk points**, cannot clear a positive detection or quarantine decision, and never establish permission to install. Missing or discarded model output is explicitly reported as incomplete review. Existing antivirus, classifier and deterministic findings remain visible.

These checks validate provenance and minimum evidence types; they do not prove that the model's explanation is correct. All generated prose is labeled as an inference. HTML is escaped, sample content is untrusted data, and no model-produced command or URL is executed or fetched.

## Remaining limits

The excerpts are incomplete disassembly, not full decompilation or interprocedural taint analysis. Native-only behavior, encryption, downloaded code, long delays, rare execution paths and unsupported APIs can still evade this review. Legitimate apps can warrant the same review categories. No additional hypothesis does not mean clean.

The small development evaluation in `android-ai-reverse-evaluation.json` withholds antivirus, catalog, classifier scores and family labels from the model. It measures whether this review produces grounded leads; it is not an independent malware-detection accuracy benchmark and does not establish 90–98% reliability.

The real `qwen3:4b` regression reviewed xHelper, fake_bankers, Fossify Calculator and SECUSO QR Scanner. It produced informational leads on both malware samples and the calculator. The benign QR scanner's dynamic loader also triggered review. **This does not demonstrate improved detection accuracy**; legitimate loaded code can still require inspection. Each isolated static AI request took approximately 165–219 seconds on this CPU. Runtime and automatic executive-summary context can take longer.

The initial unrestricted category selection overinterpreted unrelated crypto and timer APIs; validation discarded those claims. The deployed schema restricts selections to eligible code-backed review topics, deduplicates categories, and prevents ordinary API hypotheses from raising the disposition. The generated prose can still overinterpret evidence, which is why its fixed evidence limitations remain visible.

Final checks passed: 163 backend tests, five UI tests, Python and TypeScript checks, production builds, and readiness on native and Compose deployments. A fresh native Dendroid APK upload completed all eight stages, automatic sandbox and AI follow-up, evidence viewing, mobile layout checks and PDF/JSON download. The PDF checksum matches the stored artifact, and its snapshot contains the latest AI investigation for that runtime task. The final AI request took 466 seconds including waiting for the preceding CPU inference. The observer reported a detach timeout and captured no payload buffers; the report preserves that partial coverage. See `android-ai-reverse-validation.json`.

Runtime timing events have no complete call-stack attribution. An AI explanation that links a timing intervention to a particular static method remains an unverified correlation, even when both values appear in the evidence.

To repeat a local evaluation with an existing manifest:

```sh
.venv/bin/python -m scripts.validate_android_ai \
  --manifest var/apk-holdout/manifest.json \
  --manifest var/apk-holdout/benign-manifest.json \
  --family xHelper --family fake_bankers --family FossifyOrg/Calculator
```

This parses the selected APKs and calls local Ollama. It never installs or runs the samples. Results and bounded model contexts are written under `var/ai-reverse-evaluation/`.
