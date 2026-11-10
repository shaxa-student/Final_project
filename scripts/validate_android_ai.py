"""Development evaluation of real local AI on APK code, without detector labels in the prompt."""

import argparse
import hashlib
import json
import time
from pathlib import Path
from types import SimpleNamespace

from services.ai.ollama import SYSTEM, Ollama
from services.ai.reverse import INSTRUCTIONS, VERSION, dossier, schema, validate
from services.analysis.android import analyze


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, action="append", required=True)
    parser.add_argument("--family", action="append", default=[])
    parser.add_argument("--output", type=Path, default=Path("var/ai-reverse-evaluation"))
    args = parser.parse_args()
    samples = [sample for manifest in args.manifest for sample in json.loads(manifest.read_text())]
    samples = [s for s in samples if not args.family or s["family"] in args.family]
    if not samples:
        parser.error("No samples matched the selection")
    args.output.mkdir(parents=True, exist_ok=True)
    client = Ollama()
    results = []
    try:
        models = client.models()
        for sample in samples:
            start = time.monotonic()
            path = Path(sample["path"])
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != sample["sha256"]:
                raise ValueError("Sample digest mismatch")
            fact = analyze(path)  # Parsing only; this script never installs or executes the APK.
            record = SimpleNamespace(id="android:" + digest, kind="android", fact=fact)
            context = dossier([record])
            messages = [
                {"role": "system", "content": SYSTEM + "\n" + INSTRUCTIONS},
                {
                    "role": "user",
                    "content": "Review reverse_evidence without antivirus, hash reputation, classifier scores or sample labels. "
                    "Return reverse_hypotheses only.\n" + json.dumps(context),
                },
            ]
            request_schema = {
                "type": "object",
                "properties": {"reverse_hypotheses": schema(context)},
                "required": ["reverse_hypotheses"],
                "additionalProperties": False,
            }
            print(sample["family"], "reviewing", len(context["atoms"]), "excerpts", flush=True)
            raw, usage = client.structured(messages, request_schema)
            review = validate(raw.get("reverse_hypotheses"), context)
            result = {
                "family": sample["family"],
                "label": sample["label"],
                "sha256": digest,
                "review": review,
                "raw": raw,
                "usage": usage,
                "seconds": round(time.monotonic() - start, 2),
                "coverage_warnings": fact.get("coverage_warnings", []),
            }
            results.append(result)
            (args.output / (digest + ".context.json")).write_text(json.dumps(context, indent=2))
            (args.output / "evaluation.json").write_text(
                json.dumps(
                    {
                        "version": VERSION,
                        "models": models,
                        "scope": "Small development regression, not independent accuracy validation. "
                        "Model receives no antivirus/hash/classifier/family labels.",
                        "results": results,
                    },
                    indent=2,
                )
                + "\n"
            )
            print(sample["family"], review["status"], len(review["hypotheses"]), "hypotheses", flush=True)
    finally:
        client.close()


if __name__ == "__main__":
    main()
