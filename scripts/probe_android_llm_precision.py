"""Diagnose two remaining abstention failures without quantization or JSON grammar.

This is a short generation probe, not a fresh benchmark or a detection score.
Run after releasing idle Ollama models to leave RAM for FP32 weights.
"""

import contextlib
import json
import time
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer


def main():
    root = Path("var/llm-training")
    output = root / "fp32-abstention-probe.json"
    if output.exists():
        raise SystemExit("Preserve the previous probe.")
    torch.set_num_threads(6)
    torch.set_num_interop_threads(1)
    tokenizer = AutoTokenizer.from_pretrained(root / "base", local_files_only=True)
    base = AutoModelForCausalLM.from_pretrained(
        root / "base",
        torch_dtype=torch.float32,
        local_files_only=True,
        trust_remote_code=False,
        attn_implementation="sdpa",
    )
    model = PeftModel.from_pretrained(base, root / "pilot-v1/adapter", local_files_only=True)
    model.eval()
    rows = [
        json.loads(line) for line in Path("training/android_reverse/pilot.jsonl").read_text().splitlines()
    ]
    rows = [r for r in rows if r["id"] in {"test-multidex-library", "test-accessibility-compat"}]
    results = []
    for row in rows:
        tokens = tokenizer.apply_chat_template(
            row["messages"][:-1],
            tokenize=True,
            add_generation_prompt=True,
            enable_thinking=False,
            return_tensors="pt",
        )
        for name, context in [
            ("base-fp32", model.disable_adapter()),
            ("trained-fp32", contextlib.nullcontext()),
        ]:
            start = time.monotonic()
            with context, torch.inference_mode():
                generated = model.generate(
                    input_ids=tokens,
                    attention_mask=torch.ones_like(tokens),
                    do_sample=False,
                    max_new_tokens=32,
                    use_cache=True,
                    logits_to_keep=1,
                    pad_token_id=tokenizer.eos_token_id,
                )
            text = tokenizer.decode(generated[0, tokens.shape[1] :], skip_special_tokens=True)
            result = {
                "id": row["id"],
                "model": name,
                "text": text,
                "seconds": round(time.monotonic() - start, 2),
                "generated_tokens": generated.shape[1] - tokens.shape[1],
                "scope": "32-token diagnostic; a nonempty answer may be deliberately truncated.",
            }
            results.append(result)
            output.write_text(json.dumps(results, indent=2) + "\n")
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
