"""Merge the pilot adapter and register matched local Q4_K_M experimental models.

Ollama 0.40.5 rejects standalone LoRA adapters. Merge into the original weights,
then convert both base and candidate with exactly the same llama.cpp build.
No production configuration is changed; no model is uploaded.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

CONVERTER_REVISION = "1ba568c5ad5c6c718984bd2bf4e7c71485b706f9"


def api(path, data):
    request = urllib.request.Request(
        "http://127.0.0.1:11434" + path,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare_export_dtype(model):
    import torch

    # llama.cpp preserves one-dimensional normalization tensors as FP32. Casting
    # the entire module to FP16 would change frozen norms relative to its base.
    for parameter in model.parameters():
        if parameter.ndim > 1:
            parameter.data = parameter.data.to(torch.float16)


def merge(base_path, adapter_path, output):
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.set_num_threads(6)
    model = AutoModelForCausalLM.from_pretrained(
        base_path,
        torch_dtype=torch.float32,
        local_files_only=True,
        trust_remote_code=False,
    )
    model = PeftModel.from_pretrained(model, adapter_path, local_files_only=True)
    model = model.merge_and_unload(safe_merge=True)
    prepare_export_dtype(model)
    model.save_pretrained(output, safe_serialization=True, max_shard_size="4GB")
    AutoTokenizer.from_pretrained(base_path, local_files_only=True).save_pretrained(output)
    shutil.copyfile(base_path / "LICENSE", output / "LICENSE")


def verify_exported_weights(llama_path, base_path, trained_path, trained_layers):
    sys.path.insert(0, str(llama_path / "gguf-py"))
    from gguf import GGMLQuantizationType, GGUFReader

    before, after = GGUFReader(base_path), GGUFReader(trained_path)
    original = {t.name: t for t in before.tensors}
    assert set(original) == {t.name for t in after.tensors}
    changed, preserved = [], 0
    for tensor in after.tensors:
        base = original[tensor.name]
        block = re.match(r"blk\.(\d+)\.", tensor.name)
        trained = bool(block and int(block.group(1)) in trained_layers)
        assert tensor.tensor_type == base.tensor_type
        assert tensor.shape.tolist() == base.shape.tolist()
        if trained and len(tensor.shape) > 1:
            assert tensor.tensor_type == GGMLQuantizationType.F16
        identical = hashlib.sha256(tensor.data).digest() == hashlib.sha256(base.data).digest()
        if identical:
            preserved += 1
        else:
            assert trained, f"Unexpected change outside trained blocks: {tensor.name}"
            changed.append(tensor.name)
    assert changed, "No weight changes survived export"
    return {
        "changed_tensors": changed,
        "unchanged_tensors": preserved,
        "trained_blocks_preserved_as_fp16": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=Path("var/llm-training/base"))
    parser.add_argument("--run", type=Path, default=Path("var/llm-training/pilot-v1"))
    parser.add_argument("--llama", type=Path, default=Path("var/llm-training/llama.cpp"))
    parser.add_argument("--ollama", type=Path, default=Path("var/tools/bin/ollama"))
    parser.add_argument("--merge-only", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    exported = args.run / "export"
    if args.merge_only:
        merge(args.base, args.run / "adapter", exported / "merged")
        return
    evaluation = json.loads((args.run / "evaluation.json").read_text())
    assert evaluation["status"] == "trained" and evaluation["optimizer_steps"] > 0
    revision = subprocess.check_output(["git", "-C", str(args.llama), "rev-parse", "HEAD"], text=True).strip()
    if revision != CONVERTER_REVISION:
        raise SystemExit("Converter revision changed; explicitly review and pin the new implementation.")
    if exported.exists():
        raise SystemExit("Export exists; preserve it and use a separate run directory.")
    exported.mkdir()
    # Separate process releases full-precision weights before conversion.
    subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.export_android_llm",
            "--merge-only",
            "--base",
            str(args.base),
            "--run",
            str(args.run),
        ],
        check=True,
    )
    base_show = api("/api/show", {"model": "qwen3:4b"})
    adapter_config = json.loads((args.run / "adapter/adapter_config.json").read_text())
    trained_layers = adapter_config["layers_to_transform"]
    # Preserve small learned deltas in the trained blocks rather than rounding them
    # back into 4-bit bins. Apply the identical override to the comparison base.
    tensor_override = r"^blk\.(" + "|".join(str(n) for n in trained_layers) + r")\..*weight$=f16"
    metadata = {
        "converter_revision": revision,
        "quantization": "Q4_K_M with FP16 trained blocks",
        "fp16_blocks": trained_layers,
        "tensor_type_override": tensor_override,
        "base_source": evaluation["base_source"],
        "adapter_sha256": sha256(args.run / "adapter/adapter_model.safetensors"),
        "production_configuration_changed": False,
        "models": [],
    }
    for name, weights, tag in [
        ("base", args.base, "aegis-android-base:pilot-v1"),
        ("trained", exported / "merged", "aegis-android-review:pilot-v1"),
    ]:
        full = exported / f"{name}-f16.gguf"
        quantized = exported / f"{name}-q4_k_m.gguf"
        subprocess.run(
            [
                sys.executable,
                str(args.llama / "convert_hf_to_gguf.py"),
                str(weights),
                "--outtype",
                "f16",
                "--outfile",
                str(full),
            ],
            check=True,
        )
        subprocess.run(
            [
                str(args.llama / "build/bin/llama-quantize"),
                "--tensor-type",
                tensor_override,
                str(full),
                str(quantized),
                "Q4_K_M",
                "6",
            ],
            check=True,
        )
        # Preserve the production model's complete conversation template and parameters.
        lines = base_show["modelfile"].splitlines()
        position = next(i for i, line in enumerate(lines) if line.startswith("FROM "))
        lines[position] = "FROM " + json.dumps(str(quantized.resolve()))
        modelfile = exported / f"{name}.Modelfile"
        modelfile.write_text("\n".join(lines) + "\n")
        subprocess.run([str(args.ollama), "create", tag, "-f", str(modelfile)], check=True)
        shown = api("/api/show", {"model": tag})
        assert shown["details"]["family"] == base_show["details"]["family"]
        assert shown["template"] == base_show["template"]
        metadata["models"].append(
            {
                "name": tag,
                "gguf_sha256": sha256(quantized),
                "details": shown["details"],
                "same_template_as_production": True,
            }
        )
        (exported / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n")
    metadata["weight_application"] = verify_exported_weights(
        args.llama, exported / "base-q4_k_m.gguf", exported / "trained-q4_k_m.gguf", trained_layers
    )
    (exported / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
