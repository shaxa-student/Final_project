"""CPU Qwen3 LoRA pilot with an exactly frozen, cached transformer prefix.

Run in .venv-train. Dataset construction/application tests use the ordinary .venv.
This never edits the production model or sends evidence to an external service.
"""

import argparse
import hashlib
import importlib.metadata
import json
import math
import random
import time
from pathlib import Path

import torch
import torch.nn.functional as F
from peft import LoraConfig, PeftModel, get_peft_model
from safetensors.torch import load_file, save_file
from transformers import AutoModelForCausalLM, AutoTokenizer
from transformers.masking_utils import create_causal_mask


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def tokenize(tokenizer, row, maximum):
    """Supervise only assistant tokens, including EOS; reject any truncation."""
    messages = row["messages"]
    prompt = tokenizer.apply_chat_template(
        messages[:-1],
        tokenize=False,
        add_generation_prompt=True,
        enable_thinking=False,
    )
    # With thinking disabled Qwen's generation prompt includes an empty <think> block.
    # Append the answer to that exact prompt, rather than re-rendering the full dialogue.
    prompt_ids = tokenizer.encode(prompt, add_special_tokens=False)
    completion_ids = tokenizer.encode(messages[-1]["content"], add_special_tokens=False) + [
        tokenizer.eos_token_id
    ]
    ids = prompt_ids + completion_ids
    if len(ids) > maximum:
        raise ValueError(f"{row['id']}: {len(ids)} tokens exceeds {maximum}; refusing silent truncation")
    return torch.tensor([ids]), len(prompt_ids)


class FrozenPrefix:
    """Qwen3-only optimization; equivalence to full-model logits is checked before training."""

    def __init__(self, model, start):
        self.model = model
        self.base = model.get_base_model() if isinstance(model, PeftModel) else model
        self.decoder = self.base.model
        self.start = start
        assert self.base.config.model_type == "qwen3"
        assert not self.decoder.has_sliding_layers
        assert self.base.config.attention_dropout == 0
        for layer in self.decoder.layers[:start]:
            assert not any(p.requires_grad for p in layer.parameters()), "Cached prefix must be frozen"

    def inputs(self, hidden):
        positions = torch.arange(hidden.shape[1], device=hidden.device)
        ids = positions.unsqueeze(0)
        mask = create_causal_mask(
            config=self.base.config,
            input_embeds=hidden,
            attention_mask=None,
            cache_position=positions,
            past_key_values=None,
            position_ids=ids,
        )
        return dict(
            attention_mask=mask,
            position_ids=ids,
            cache_position=positions,
            position_embeddings=self.decoder.rotary_emb(hidden, ids),
            use_cache=False,
            past_key_values=None,
        )

    @torch.no_grad()
    def prefix(self, tokens):
        hidden = self.decoder.embed_tokens(tokens)
        kwargs = self.inputs(hidden)
        for layer in self.decoder.layers[: self.start]:
            hidden = layer(hidden, **kwargs)
        return hidden.detach()

    def logits(self, hidden, positions):
        kwargs = self.inputs(hidden)
        for layer in self.decoder.layers[self.start :]:
            hidden = layer(hidden, **kwargs)
        hidden = self.decoder.norm(hidden[:, positions, :])
        return self.base.lm_head(hidden)

    def loss(self, entry):
        tensors = load_file(str(entry["path"]))
        hidden, tokens = tensors["hidden"], tensors["tokens"]
        begin = entry["prompt_tokens"]
        # Position begin-1 predicts the first assistant token; prompt tokens have no loss.
        positions = torch.arange(begin - 1, tokens.shape[1] - 1)
        logits = self.logits(hidden, positions)
        labels = tokens[:, begin:]
        return F.cross_entropy(logits.reshape(-1, logits.shape[-1]), labels.reshape(-1))

    @torch.no_grad()
    def equivalence(self, tokens):
        self.model.eval()
        # A short actual dataset prefix, not a special synthetic tensor.
        tokens = tokens[:, :32]
        positions = torch.tensor([tokens.shape[1] - 1])
        full = self.model(input_ids=tokens, use_cache=False, logits_to_keep=1).logits
        cached = self.logits(self.prefix(tokens), positions)
        error = (full - cached).abs().max().item()
        if not torch.allclose(full, cached, atol=2e-5, rtol=2e-5):
            raise RuntimeError(f"Frozen-prefix/full-model mismatch: {error}")
        return error


def evaluate(engine, entries, split):
    engine.model.eval()
    results = []
    with torch.no_grad():
        for entry in entries:
            if entry["split"] == split:
                loss = engine.loss(entry).item()
                results.append({"id": entry["id"], "nll": loss, "tokens": entry["completion_tokens"]})
    tokens = sum(r["tokens"] for r in results)
    return {
        "examples": len(results),
        "mean_example_nll": sum(r["nll"] for r in results) / len(results),
        "token_weighted_nll": sum(r["nll"] * r["tokens"] for r in results) / tokens,
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=Path("var/llm-training/base"))
    parser.add_argument("--dataset", type=Path, default=Path("training/android_reverse/pilot.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("var/llm-training/pilot-v1"))
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--layers", type=int, default=2)
    parser.add_argument("--rank", type=int, default=8)
    parser.add_argument("--lr", type=float, default=8e-5)
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--max-length", type=int, default=2304)
    parser.add_argument("--seed", type=int, default=20261020)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("Output exists; choose a fresh run directory to preserve provenance.")
    args.output.mkdir(parents=True)
    (args.output / "cache").mkdir()
    torch.set_num_threads(args.threads)
    torch.set_num_interop_threads(1)
    torch.manual_seed(args.seed)
    random.seed(args.seed)
    rows = [json.loads(line) for line in args.dataset.read_text().splitlines()]
    dataset_hash = hashlib.sha256(args.dataset.read_bytes()).hexdigest()
    tokenizer = AutoTokenizer.from_pretrained(args.base, local_files_only=True, trust_remote_code=False)
    encoded = [(row, *tokenize(tokenizer, row, args.max_length)) for row in rows]
    print("Loading official Qwen3 weights in FP32 for this CPU", flush=True)
    base = AutoModelForCausalLM.from_pretrained(
        args.base,
        torch_dtype=torch.float32,
        local_files_only=True,
        trust_remote_code=False,
        attn_implementation="sdpa",
    )
    base.config.use_cache = False
    start = base.config.num_hidden_layers - args.layers
    if not 0 < start < base.config.num_hidden_layers:
        raise ValueError("Must train a nonempty suffix and keep a frozen prefix")
    config = LoraConfig(
        task_type="CAUSAL_LM",
        r=args.rank,
        lora_alpha=args.rank * 2,
        lora_dropout=0.0,
        bias="none",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        layers_to_transform=list(range(start, base.config.num_hidden_layers)),
    )
    model = get_peft_model(base, config)
    engine = FrozenPrefix(model, start)
    model.print_trainable_parameters()
    equiv = engine.equivalence(encoded[0][1])
    metadata = {
        "base_source": json.loads((args.base.parent / "base-source.json").read_text()),
        "dataset_sha256": dataset_hash,
        "arguments": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
        "versions": {
            p: importlib.metadata.version(p)
            for p in [
                "torch",
                "transformers",
                "peft",
                "accelerate",
                "safetensors",
            ]
        },
        "trainable_parameters": sum(p.numel() for p in model.parameters() if p.requires_grad),
        "total_parameters": sum(p.numel() for p in model.parameters()),
        "prefix_equivalence_max_abs_error": equiv,
        "dtype": "float32",
        "device": "cpu",
        "scope": "Pilot of evidence interpretation; no APK detection accuracy or production promotion.",
    }
    write(args.output / "run.json", metadata)
    entries = []
    started = time.monotonic()
    model.eval()
    for row, tokens, prompt_tokens in encoded:
        then = time.monotonic()
        hidden = engine.prefix(tokens)
        cache = args.output / "cache" / (row["id"] + ".safetensors")
        save_file({"hidden": hidden.contiguous(), "tokens": tokens}, str(cache))
        entry = dict(
            id=row["id"],
            split=row["split"],
            path=str(cache),
            prompt_tokens=prompt_tokens,
            completion_tokens=tokens.shape[1] - prompt_tokens,
            total_tokens=tokens.shape[1],
        )
        entries.append(entry)
        print(
            json.dumps(
                {"cache": row["id"], "tokens": tokens.shape[1], "seconds": round(time.monotonic() - then, 2)}
            ),
            flush=True,
        )
    write(args.output / "cache-index.json", entries)
    baseline = {s: evaluate(engine, entries, s) for s in ("validation", "test")}
    write(args.output / "baseline.json", baseline)
    initial = {n: p.detach().clone() for n, p in model.named_parameters() if p.requires_grad}
    optimizer = torch.optim.AdamW(
        [p for p in model.parameters() if p.requires_grad], lr=args.lr, weight_decay=0.01
    )
    train = [e for e in entries if e["split"] == "train"]
    best, best_epoch = float("inf"), 0
    history = []
    total_steps = len(train) * args.epochs
    step = 0
    for epoch in range(1, args.epochs + 1):
        random.shuffle(train)
        model.train()
        for entry in train:
            then = time.monotonic()
            step += 1
            # Small warmup then cosine decay; no test-set feedback affects training.
            scale = min(1.0, step / 5) * (0.5 + 0.5 * math.cos(math.pi * step / total_steps))
            optimizer.param_groups[0]["lr"] = args.lr * scale
            optimizer.zero_grad(set_to_none=True)
            loss = engine.loss(entry)
            if not torch.isfinite(loss):
                raise RuntimeError("Non-finite loss")
            loss.backward()
            norm = torch.nn.utils.clip_grad_norm_(
                [p for p in model.parameters() if p.requires_grad],
                1.0,
                error_if_nonfinite=True,
            )
            optimizer.step()
            event = {
                "epoch": epoch,
                "step": step,
                "id": entry["id"],
                "loss": loss.item(),
                "gradient_norm": norm.item(),
                "lr": optimizer.param_groups[0]["lr"],
                "seconds": round(time.monotonic() - then, 2),
            }
            with (args.output / "steps.jsonl").open("a") as f:
                f.write(json.dumps(event) + "\n")
            print(json.dumps(event), flush=True)
        validation = evaluate(engine, entries, "validation")
        history.append({"epoch": epoch, "validation": validation})
        write(args.output / "history.json", history)
        model.save_pretrained(args.output / f"epoch-{epoch}", safe_serialization=True)
        score = validation["mean_example_nll"]
        if score < best:
            best, best_epoch = score, epoch
        print("Validation", epoch, score, flush=True)
    # Select by validation only. Evaluate the frozen test partition once for the selected adapter.
    selected = load_file(str(args.output / f"epoch-{best_epoch}" / "adapter_model.safetensors"))
    from peft import set_peft_model_state_dict

    set_peft_model_state_dict(model, selected)
    changed = {
        n: float((p.detach() - initial[n]).norm()) for n, p in model.named_parameters() if p.requires_grad
    }
    if not any(v > 0 for v in changed.values()):
        raise RuntimeError("Adapter did not change; this was not successful weight training")
    final = {s: evaluate(engine, entries, s) for s in ("validation", "test")}
    model.save_pretrained(args.output / "adapter", safe_serialization=True)
    tokenizer.save_pretrained(args.output / "tokenizer")
    report = {
        **metadata,
        "status": "trained",
        "selected_epoch": best_epoch,
        "optimizer_steps": step,
        "baseline": baseline,
        "fine_tuned": final,
        "adapter_parameter_delta_norms": changed,
        "seconds": round(time.monotonic() - started, 2),
        "promotion": {
            "approved": False,
            "reason": "Loss is not detection accuracy. Requires held-out generation review, full app compatibility and a larger independently labeled benchmark.",
        },
    }
    write(args.output / "evaluation.json", report)
    print(
        json.dumps(
            {
                "complete": str(args.output),
                "selected_epoch": best_epoch,
                "test_nll_before": baseline["test"]["mean_example_nll"],
                "test_nll_after": final["test"]["mean_example_nll"],
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
