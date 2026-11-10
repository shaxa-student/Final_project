"""Match Ollama's non-thinking chat serialization to the actual Qwen SFT inputs.

Creates experimental aliases only. The comparison base receives the same fix,
so a template improvement cannot be attributed to weight training.
"""

import hashlib
import json
import urllib.request
from pathlib import Path

from transformers import AutoTokenizer


def api(path, data):
    request = urllib.request.Request(
        "http://127.0.0.1:11434" + path,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        return json.load(response)


def aligned_template(original):
    old_system = "{{ if .System }}{{ .System }}\n\n{{ end }}"
    old_tail = "<|im_start|>assistant\n<think>\n{{ end }}"
    if original.count(old_system) != 1 or original.count(old_tail) != 1:
        raise ValueError("Unexpected base template; inspect it before changing serialization.")
    template = original.replace(old_system, "{{ if .System }}{{ .System }}{{ end }}", 1)
    return template.replace(
        old_tail,
        "<|im_start|>assistant\n{{ if $.Think }}<think>\n{{ else }}<think>\n\n</think>\n\n{{ end }}{{ end }}",
        1,
    )


def main():
    root = Path("var/llm-training")
    tokenizer = AutoTokenizer.from_pretrained(root / "base", local_files_only=True)
    original = api("/api/show", {"model": "aegis-android-base:pilot-v1"})["template"]
    template = aligned_template(original)
    Path("training/android_reverse/ollama_chat_template.gotmpl").write_text(template)
    models = []
    for source, destination in [
        ("aegis-android-base:pilot-v1", "aegis-android-base:pilot-aligned-v1"),
        ("aegis-android-review:pilot-v1", "aegis-android-review:pilot-aligned-v1"),
    ]:
        api("/api/create", {"model": destination, "from": source, "template": template, "stream": False})
        shown = api("/api/show", {"model": destination})
        assert shown["template"] == template
        models.append(destination)
    rows = [
        json.loads(line)
        for name in ("pilot.jsonl", "full_context_eval.jsonl")
        for line in (Path("training/android_reverse") / name).read_text().splitlines()
    ]
    checks = []
    # Rendering is independent of weights; both aliases have this exact template.
    for row in rows:
        messages = row["messages"][:-1]
        expected = tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
        )
        response = api(
            "/api/chat",
            {
                "model": models[0],
                "messages": messages,
                "think": False,
                "stream": False,
                "_debug_render_only": True,
                "options": {"num_ctx": 4096, "num_thread": 6},
            },
        )
        actual = response["_debug_info"]["rendered_template"]
        if actual != expected:
            (root / "alignment-expected.txt").write_text(expected)
            (root / "alignment-actual.txt").write_text(actual)
            raise RuntimeError(f"Serving/training serialization differs for {row['id']}")
        checks.append({"id": row["id"], "tokens": len(tokenizer.encode(actual, add_special_tokens=False))})
    report = {
        "models": models,
        "template_sha256": hashlib.sha256(template.encode()).hexdigest(),
        "exact_hf_prompt_matches": len(checks),
        "checks": checks,
        "production_configuration_changed": False,
        "scope": "Serving serialization correction, separate from LoRA training.",
    }
    (root / "aligned-template-validation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"models": models, "exact_hf_prompt_matches": len(checks)}), flush=True)


if __name__ == "__main__":
    main()
