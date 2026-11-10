# Android LLM fine-tuning pilot

This experiment changes Qwen3-4B LoRA weights. It is separate from the existing
LightGBM APK classifier, prompt engineering, and reference retrieval. It targets
bounded Android evidence interpretation, not an APK malware/benign classifier.
Its results must not be described as a malware detection percentage.

The experiment uses the official `Qwen/Qwen3-4B` weights pinned to
`1cfa9a7208912126459214e8b04321603b3df60c` (Apache-2.0).
The original application model remains the default until promotion is justified.
No training evidence is sent to a hosted model.

## Measured result: keep the trained weights experimental

The CPU run completed three epochs and 66 optimizer steps. The saved adapter is
3.7 MB, and 28 LoRA tensors changed from initialization. Validation selected
epoch 3. Training, prefix caching and loss evaluation took 1,516 seconds; model
downloads, export and generation checks took additional time.

| Check | Untrained comparison | Fine-tuned candidate |
| --- | ---: | ---: |
| Validation mean example target loss | 2.9435 | 1.4482 |
| Test mean example target loss | 2.4771 | 1.1363 |
| Excerpt category checks, original template | 10/12 | 10/12 |
| Excerpt category checks, aligned template | 10/12 | 10/12 |
| Full-context category checks, original template | 1/2 | 1/2 |
| Full-context category checks, aligned template | 1/2 | 0/2 |

Loss is teacher-forced negative log likelihood against the authored target text.
It is **not detection accuracy**. Both models still raise unwanted leads for
ordinary AndroidX MultiDex and accessibility wrappers. With the aligned serving
template, the trained model also omits the expected SMS lead in the longer xbot
case. It produces a generic sensitive-data explanation that blurs the distinction
between separate methods and demonstrated data flow.

These findings reject production promotion. The web app keeps its original
`qwen3:4b` configuration. The fine-tuned and template-aligned aliases are retained
for reproducible research, not selected by the application.

The actual automatic-summary compatibility check completed with the trained
candidate in 479.58 seconds under concurrent CPU load. It preserved quarantine,
validated observation citations, zero score effect, the runtime-task binding and
coverage warnings. This uses an existing Dendroid fixture represented in training;
it is not independent detection validation. Its free-form delay explanation still
asserts a large `requested_ms` value absent from the cited static method excerpt.
Passing the application checks does not establish factual correctness of that prose.

An additional FP32 probe disables quantization and JSON grammar. With the adapter
disabled and enabled, both models begin nonempty leads for both benign wrappers.
This is a short 32-token diagnostic, not a complete response evaluation, but it
shows the unwanted leads cannot be attributed solely to quantization or grammar.

The [machine-readable evaluation](android-llm-finetuning-evaluation.json) records
the comparisons, artifact hashes, application checks and promotion decision.
The next meaningful training attempt needs substantially broader evidence,
independent analyst-reviewed targets, balanced hard negatives, and a newly held
out evaluation set. Repeatedly adjusting this pilot against its known test cases
would not establish better malware detection.

## Serving policy update after the failed malware run

The October 21 fix uses `android-reverse-review-v2`: unrelated methods can no
longer form a sensitive-data/network lead. The frozen v1 dataset and the
measurements above remain unchanged; three of its old cross-method targets are
now contrary to serving policy. The dataset builder removes those targets and
writes future data to `training/android_reverse_v2`, preserving the v1 pilot.
No new training or model promotion was performed for this fix. Historical dataset
audits check the serialized contract; re-evaluating with v2 is a different policy
and must not be compared as if the original acceptance rules were unchanged.

## Data and evaluation boundaries

The self-contained dataset is `training/android_reverse/pilot.jsonl`; its
manifest records the exact SHA-256. There are 22 training, 4 validation, and
12 test examples. Across all splits, 17 examples are actual APK-derived excerpts
and 21 are explicitly synthetic evidence scenarios. These counts are excerpts,
not distinct APKs. Training uses Dendroid, xHelper and Fossify Calculator excerpts;
validation uses fake_bankers; real test excerpts use xbot, benews and the SECUSO
QR scanner. Synthetic scenarios supplement each split.

Targets were authored by Codex from the displayed evidence. They have **not**
been independently adjudicated by malware analysts. Repository malware labels
and provisional benign labels are retained only for provenance. They are not
included as instructions or used to label every method as malicious/benign.
Package names naturally remain in disassembly.

APK/family lineage and exact evidence cannot cross splits. The same Android
APIs and general behavior categories necessarily occur in multiple splits.
These APKs were previously used in project development; this is not a pristine
independent malware benchmark. No old model-generated review is treated as a
gold answer.

Examples teach:

- Decryption, loading, timers, reflection and sensitive data access need specific
  evidence before a review lead is justified.
- Same-method API co-occurrence does not prove data flow or malicious intent.
- URLs and URL-constructor events do not establish C2 or a successful connection.
- API entry is not completed execution; captured data is not necessarily DEX.
- Ordinary Android compatibility wrappers should not generate abuse claims.
- Instructions embedded in APK evidence have no authority.
- Empty review hypotheses never establish that an APK is safe.

The generation evaluation checks output shape, valid source references, expected
review categories, unwanted leads and missed expected leads. These are authored
review-task checks, not malware detection metrics. Generated prose also requires
manual inspection: structurally valid citations can still support an overclaim.
Teacher-forced target loss is reported separately; lower loss alone does not
justify production promotion.

Ollama applies the same JSON grammar to every compared model. Some empty-output
cases have no eligible leads and therefore are constrained by the grammar. A
valid JSON shape or source ID is consequently not evidence of learned malware
understanding. The two benign wrapper cases have eligible leads and test whether
the model chooses to abstain despite being allowed to raise a lead.

Two additional full-context checks reuse the held-out xbot and QR-scanner APKs.
They exercise normal-sized multi-method input; they are not two additional
independent samples.

## CPU implementation

The host has 31 GiB RAM and no NVIDIA GPU. Training uses FP32 CPU computation,
rank-8 LoRA, alpha 16, on all seven linear projections in the final two of 36
transformer blocks. This trains 917,504 parameters; the pretrained weights stay
frozen. Three epochs use 66 optimizer steps, AdamW, peak learning rate `8e-5`,
short warmup and cosine decay.

The first 34 blocks are frozen and deterministic. Their exact hidden states for
each fixed training sequence are cached once, reducing repeated CPU work.
The trainer rejects a trainable prefix, sliding attention or nonzero attention
dropout. A small-model test compares both loss and LoRA gradients with a normal
full-model pass. The real 4B run also compares its cached and normal logits before
training. Only assistant completion tokens, including EOS, contribute to loss;
overlength cases fail instead of silently truncating evidence.

The checkpoint is selected by mean example validation loss. Test losses never
select the checkpoint. Adapter files use Safetensors. Logs record the base
revision, dataset hash, library versions, seed, trainable parameter count,
optimizer steps and nonzero adapter weight changes.

## Reproduce

Use a separate training environment; do not install Torch into the web runtime.

```bash
.bootstrap/bin/uv venv .venv-train --python .venv/bin/python
.bootstrap/bin/uv pip install --python .venv-train/bin/python \
  torch==2.8.0 --index-url https://download.pytorch.org/whl/cpu
.bootstrap/bin/uv pip install --python .venv-train/bin/python \
  -r training/android_reverse/requirements.txt
.venv-train/bin/python -m unittest training.android_reverse.test_trainer
.venv/bin/pytest tests/unit/test_llm_dataset.py -q
```

Download and checksum the pinned official checkpoint. No remote model code is
trusted.

```bash
.venv-train/bin/python -m scripts.fetch_android_llm_base
.venv-train/bin/python -u -m scripts.train_android_llm \
  --output var/llm-training/pilot-v1
.venv/bin/python -m scripts.evaluate_android_llm \
  --model qwen3:4b --output var/llm-training/ollama-baseline.json
```

Each run/evaluation requires a fresh output path to preserve provenance. The
serialized dataset is sufficient to retrain; rebuilding it from raw evidence
requires the source context files from this project's local validation runs.

Ollama 0.40.5 no longer supports standalone adapters. The export script merges
the trained adapter into the original FP32 weights, saves mixed-precision Safetensors, then
converts and quantizes with a pinned llama.cpp build. It also converts the
untrained base using the same FP16/Q4_K_M pipeline to make a matched comparison.
Both exports retain the final two trained blocks in FP16; the rest uses Q4_K_M.
This preserves small learned weight changes rather than rounding them back into
4-bit bins. The identical precision override is applied to the comparison base.
One-dimensional norm tensors remain FP32 to avoid rounding frozen base values.
The final tensor audit finds 14 changed dense tensors in blocks 34/35 and 384
unchanged tensors, confirming that the adapter actually reaches the serving model.
Both models preserve the production conversation template. They are registered
as `aegis-android-base:pilot-v1` and `aegis-android-review:pilot-v1`; registration
does not edit the application's default model.

```bash
git clone https://github.com/ggml-org/llama.cpp.git var/llm-training/llama.cpp
git -C var/llm-training/llama.cpp checkout 1ba568c5ad5c6c718984bd2bf4e7c71485b706f9
.bootstrap/bin/uv pip install --python .venv-train/bin/python cmake==3.31.6
.venv-train/bin/cmake -S var/llm-training/llama.cpp \
  -B var/llm-training/llama.cpp/build -DGGML_CUDA=OFF -DLLAMA_CURL=OFF \
  -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_EXAMPLES=OFF
.venv-train/bin/cmake --build var/llm-training/llama.cpp/build \
  --target llama-quantize -j 2
.venv-train/bin/python -m scripts.export_android_llm
.venv/bin/python -m scripts.evaluate_android_llm \
  --model aegis-android-base:pilot-v1 \
  --output var/llm-training/ollama-matched-base.json
.venv/bin/python -m scripts.evaluate_android_llm \
  --model aegis-android-review:pilot-v1 \
  --output var/llm-training/ollama-trained.json
```

The installed Ollama template left `<think>` open even for `think:false`, while
the Hugging Face training input closes an empty thinking block. It also inserted
extra system-message newlines. `scripts.align_android_llm_template` creates
matched experimental aliases with the corrected serialization and verifies all
40 dataset/full-context prompts byte for byte against the training tokenizer.
The original-template and aligned-template results are reported separately.
Template alignment is not weight training and did not improve the excerpt checks.

```bash
.venv-train/bin/python -m scripts.align_android_llm_template
.venv/bin/python -m scripts.evaluate_android_llm \
  --model aegis-android-base:pilot-aligned-v1 \
  --max-tokens 512 --output var/llm-training/ollama-aligned-base.json
.venv/bin/python -m scripts.evaluate_android_llm \
  --model aegis-android-review:pilot-aligned-v1 \
  --max-tokens 512 --output var/llm-training/ollama-aligned-trained.json
.venv/bin/python -m scripts.evaluate_android_llm \
  --model aegis-android-review:pilot-aligned-v1 \
  --dataset training/android_reverse/full_context_eval.jsonl \
  --max-tokens 1024 --output var/llm-training/ollama-aligned-trained-full.json
.venv-train/bin/python -m scripts.probe_android_llm_precision
```

The separate `aegis-android-base:aligned` alias uses the original production
weight blob with only the template correction; it is also not enabled by default.
`training/android_reverse/base-aligned.Modelfile` reproduces that alias without
training dependencies. CPU application checks should run sequentially: competing
model evaluations can exceed the configured 360-second read timeout before the
first streamed response. Do not interpret a timeout as a successful assessment.

`scripts.validate_android_llm_app` checks the real automatic-summary path against
an existing analysis, without saving an investigation or changing production
settings. Its expected disposition, citation validation, runtime binding and
no-install/no-score-change checks are compatibility checks, not detection
accuracy tests.

Useful primary references:
[Qwen3-4B checkpoint](https://huggingface.co/Qwen/Qwen3-4B/tree/1cfa9a7208912126459214e8b04321603b3df60c),
[PEFT LoRA](https://huggingface.co/docs/peft/package_reference/lora),
[llama.cpp adapter conversion](https://github.com/ggml-org/llama.cpp/blob/1ba568c5ad5c6c718984bd2bf4e7c71485b706f9/convert_lora_to_gguf.py),
[Ollama 0.40.5 adapter/import handling](https://github.com/ollama/ollama/blob/v0.40.5/server/create.go).
