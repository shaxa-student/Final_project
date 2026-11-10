"""Run with .venv-train/bin/python -m unittest training.android_reverse.test_trainer."""

import tempfile
import unittest
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from safetensors.torch import save_file
from transformers import Qwen3Config, Qwen3ForCausalLM

from scripts.export_android_llm import prepare_export_dtype
from scripts.train_android_llm import FrozenPrefix


class CachedPrefixTest(unittest.TestCase):
    def test_losses_and_adapter_gradients_match_the_full_model(self):
        torch.manual_seed(91)
        torch.set_num_threads(2)
        config = Qwen3Config(
            vocab_size=128,
            hidden_size=32,
            intermediate_size=64,
            num_hidden_layers=3,
            num_attention_heads=2,
            num_key_value_heads=1,
            head_dim=16,
            attention_dropout=0.0,
            tie_word_embeddings=True,
            use_cache=False,
        )
        config._attn_implementation = "sdpa"
        base = Qwen3ForCausalLM(config)
        model = get_peft_model(
            base,
            LoraConfig(
                task_type="CAUSAL_LM",
                r=2,
                lora_alpha=4,
                lora_dropout=0,
                target_modules=["q_proj", "v_proj", "down_proj"],
                layers_to_transform=[2],
            ),
        )
        engine = FrozenPrefix(model, 2)
        ids = torch.tensor([[7, 11, 3, 24, 6, 77, 9]])
        self.assertLess(engine.equivalence(ids), 2e-5)
        labels = ids.clone()
        labels[:, :4] = -100
        model.train()
        full = model(input_ids=ids, labels=labels, use_cache=False).loss
        full.backward()
        gradients = {n: p.grad.clone() for n, p in model.named_parameters() if p.requires_grad}
        model.zero_grad(set_to_none=True)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.safetensors"
            save_file({"hidden": engine.prefix(ids), "tokens": ids}, str(cache))
            cached = engine.loss({"path": str(cache), "prompt_tokens": 4})
            self.assertAlmostEqual(cached.item(), full.item(), places=6)
            cached.backward()
        for name, param in model.named_parameters():
            if param.requires_grad:
                torch.testing.assert_close(param.grad, gradients[name], atol=2e-6, rtol=2e-5)
        self.assertTrue(any(g.abs().sum() > 0 for g in gradients.values()))

    def test_trainable_prefix_is_rejected(self):
        config = Qwen3Config(
            vocab_size=32,
            hidden_size=16,
            intermediate_size=32,
            num_hidden_layers=2,
            num_attention_heads=1,
            num_key_value_heads=1,
            head_dim=16,
        )
        with self.assertRaisesRegex(AssertionError, "must be frozen"):
            FrozenPrefix(Qwen3ForCausalLM(config), 1)

    def test_export_does_not_round_frozen_normalization_weights(self):
        model = torch.nn.Sequential(torch.nn.Linear(16, 16, bias=False), torch.nn.LayerNorm(16))
        with torch.no_grad():
            model[1].weight.fill_(1.0000123)
        original = model[1].weight.detach().clone()
        prepare_export_dtype(model)
        self.assertEqual(model[0].weight.dtype, torch.float16)
        self.assertEqual(model[1].weight.dtype, torch.float32)
        torch.testing.assert_close(model[1].weight, original, rtol=0, atol=0)


if __name__ == "__main__":
    unittest.main()
