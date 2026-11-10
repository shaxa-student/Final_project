"""Compare an Ollama candidate on frozen evidence-review cases, never detection accuracy."""

import argparse
import hashlib
import json
import time
from pathlib import Path

import httpx

from services.ai.reverse import schema, validate


def grade(raw, row):
    """Only structural/provenance/topic checks; prose needs a separate reviewer."""
    if not isinstance(raw, dict):
        raw = {}
    hypotheses = raw.get("reverse_hypotheses")
    checked = validate(hypotheses, row["context"])
    actual = sorted(h["category"] for h in checked["hypotheses"])
    expected = sorted(h["lead_id"].split("@")[0] for h in row["target"]["reverse_hypotheses"])
    structural = isinstance(hypotheses, list) and len(hypotheses) <= 3
    if structural:
        structural = all(
            isinstance(h, dict)
            and set(h) == {"lead_id", "reasoning", "benign_alternative", "verification"}
            and all(isinstance(v, str) for v in h.values())
            and all(0 < len(h[k]) <= 280 for k in ("reasoning", "benign_alternative", "verification"))
            for h in hypotheses
        )
    valid_leads = {lead["lead_id"] for lead in row["context"]["eligible_leads"]}
    schema_valid = structural and set(raw) == {"reverse_hypotheses"}
    source_valid = schema_valid and all(h["lead_id"] in valid_leads for h in hypotheses)
    return {
        "schema_valid": schema_valid,
        "source_valid": source_valid,
        "expected_categories": expected,
        "actual_categories": actual,
        "category_match": source_valid and actual == expected,
        "unwanted_lead": not expected and bool(actual),
        "missed_expected_lead": bool(set(expected) - set(actual)),
        "review": checked,
        "semantic_claims_checked": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--dataset", type=Path, default=Path("training/android_reverse/pilot.jsonl"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--split", choices=["validation", "test"], default="test")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--max-tokens", type=int, default=1024)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("Preserve previous evaluation: choose a new output path.")
    rows = [json.loads(line) for line in args.dataset.read_text().splitlines()]
    rows = [r for r in rows if r["split"] == args.split and (not args.case or r["id"] in args.case)]
    results = []
    options = {
        "temperature": 0,
        "seed": 20261020,
        "num_ctx": 4096,
        "num_predict": args.max_tokens,
        "num_thread": 6,
    }
    with httpx.Client(base_url=args.base_url, timeout=600, trust_env=False) as client:
        tags = client.get("/api/tags").raise_for_status().json()
        model = next(m for m in tags["models"] if m["name"] == args.model)
        for row in rows:
            then = time.monotonic()
            request_schema = {
                "type": "object",
                "properties": {"reverse_hypotheses": schema(row["context"])},
                "required": ["reverse_hypotheses"],
                "additionalProperties": False,
            }
            response = (
                client.post(
                    "/api/chat",
                    json={
                        "model": args.model,
                        "messages": row["messages"][:-1],
                        "stream": False,
                        "think": False,
                        "format": request_schema,
                        "options": options,
                        "keep_alive": "5m",
                    },
                )
                .raise_for_status()
                .json()
            )
            text = response["message"]["content"]
            try:
                raw = json.loads(text)
                parse_error = None
            except json.JSONDecodeError as exc:
                raw, parse_error = None, str(exc)
            result = {
                "id": row["id"],
                "provenance_kind": row["provenance"]["kind"],
                "raw": raw,
                "text": text,
                "parse_error": parse_error,
                "seconds": round(time.monotonic() - then, 2),
                "usage": {k: response.get(k) for k in ("eval_count", "prompt_eval_count", "done_reason")},
                "checks": grade(raw, row),
            }
            results.append(result)
            summary = {
                "cases": len(results),
                **{
                    k: sum(bool(r["checks"][k]) for r in results)
                    for k in (
                        "schema_valid",
                        "source_valid",
                        "category_match",
                        "unwanted_lead",
                        "missed_expected_lead",
                    )
                },
            }
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                json.dumps(
                    {
                        "model": model,
                        "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
                        "split": args.split,
                        "decoding": options,
                        "summary": summary,
                        "results": results,
                        "scope": "Small authored evidence-review regression, not malware detection accuracy. Prose not automatically adjudicated.",
                    },
                    indent=2,
                )
                + "\n"
            )
            print(json.dumps({"id": row["id"], "seconds": result["seconds"], **summary}), flush=True)


if __name__ == "__main__":
    main()
